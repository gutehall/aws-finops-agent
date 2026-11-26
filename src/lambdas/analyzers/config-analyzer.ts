/**
 * AWS Config Analyzer
 * 
 * Analyzes AWS Config recorders and rules for cost optimization opportunities
 */

import {
    ConfigServiceClient,
    DescribeConfigurationRecordersCommand,
    DescribeConfigurationRecorderStatusCommand,
    DescribeConfigRulesCommand,
    DescribeComplianceByConfigRuleCommand,
    type ConfigurationRecorder,
    type ConfigurationRecorderStatus,
    type ConfigRule,
    type ComplianceByConfigRule,
} from '@aws-sdk/client-config-service';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
const configClient = regionalClient(ConfigServiceClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for AWS Config
 */
export async function analyzeConfig(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting AWS Config analysis...');

    try {
        const recommendations: OptimizationRecommendation[] = [];

        // Get configuration recorders and their status
        const [recorders, recorderStatuses, rules] = await Promise.all([
            getConfigurationRecorders(),
            getConfigurationRecorderStatuses(),
            getConfigRules(),
        ]);

        logger.info(`Found ${recorders.length} configuration recorders and ${rules.length} config rules`);

        // Analyze recorders
        for (const recorder of recorders) {
            const status = recorderStatuses.find(s => s.name === recorder.name);
            const recorderRecs = await analyzeConfigurationRecorder(recorder, status);
            recommendations.push(...recorderRecs);
        }

        // Get compliance status for rules
        const complianceResults = await getComplianceByConfigRules();

        // Parallelize analysis of all rules
        const ruleAnalysisPromises = rules.map(async (rule) => {
            try {
                const compliance = complianceResults.find(c => c.ConfigRuleName === rule.ConfigRuleName);
                const ruleRecs = await analyzeConfigRule(rule, compliance);
                return ruleRecs;
            } catch (error) {
                logger.error(`Error analyzing Config rule ${rule.ConfigRuleName}:`, error);
                return [];
            }
        });

        const ruleResults = await Promise.allSettled(ruleAnalysisPromises);
        for (const result of ruleResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        // Analyze overall Config costs
        const overallRecs = await analyzeOverallConfigCosts(recorders, rules);
        recommendations.push(...overallRecs);

        logger.info(`Generated ${recommendations.length} AWS Config recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('AWS Config analysis failed:', error);
        return [];
    }
}

async function getConfigurationRecorders(): Promise<ConfigurationRecorder[]> {
    try {
        const command = new DescribeConfigurationRecordersCommand({});
        const response = await configClient.send(command);
        return response.ConfigurationRecorders || [];
    } catch (error) {
        logger.error('Error listing configuration recorders:', error);
        return [];
    }
}

async function getConfigurationRecorderStatuses(): Promise<ConfigurationRecorderStatus[]> {
    try {
        const command = new DescribeConfigurationRecorderStatusCommand({});
        const response = await configClient.send(command);
        return response.ConfigurationRecordersStatus || [];
    } catch (error) {
        logger.error('Error getting configuration recorder statuses:', error);
        return [];
    }
}

async function getConfigRules(): Promise<ConfigRule[]> {
    const rules: ConfigRule[] = [];
    let nextToken: string | undefined;

    try {
        do {
            const command = new DescribeConfigRulesCommand({
                NextToken: nextToken,
            });
            const response = await configClient.send(command);

            if (response.ConfigRules) {
                for (const rule of response.ConfigRules) {
                    rules.push(rule);
                }
            }

            nextToken = response.NextToken;
        } while (nextToken);
    } catch (error) {
        logger.error('Error listing config rules:', error);
    }

    return rules;
}

async function getComplianceByConfigRules(): Promise<ComplianceByConfigRule[]> {
    const compliance: ComplianceByConfigRule[] = [];
    let nextToken: string | undefined;

    try {
        do {
            const command = new DescribeComplianceByConfigRuleCommand({
                NextToken: nextToken,
            });
            const response = await configClient.send(command);

            if (response.ComplianceByConfigRules) {
                compliance.push(...response.ComplianceByConfigRules);
            }

            nextToken = response.NextToken;
        } while (nextToken);
    } catch (error) {
        logger.error('Error getting compliance by config rules:', error);
    }

    return compliance;
}

async function analyzeConfigurationRecorder(
    recorder: ConfigurationRecorder,
    status: ConfigurationRecorderStatus | undefined
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!recorder.name) return recommendations;

    // Check if recorder is not recording
    if (status && !status.recording) {
        recommendations.push({
            resourceId: recorder.name,
            resourceType: 'CONFIG',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Configuration recorder "${recorder.name}" is not actively recording. Either start recording or remove if not needed.`,
            autoExecutable: false,
            currentConfiguration: { recording: false, lastStatus: status.lastStatus },
            recommendedConfiguration: { action: 'Start recording or remove' },
            tags: {},
        });
    }

    // Check recording group scope
    const recordingGroup = recorder.recordingGroup;
    if (recordingGroup) {
        // Recording all resource types can be expensive
        if (recordingGroup.allSupported && !recordingGroup.resourceTypes?.length) {
            recommendations.push({
                resourceId: recorder.name,
                resourceType: 'CONFIG',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0, // Depends on actual resource count
                confidence: 'LOW',
                reasoning: `Configuration recorder "${recorder.name}" is recording all resource types. Consider limiting to specific resource types to reduce costs.`,
                autoExecutable: false,
                currentConfiguration: { allSupported: true },
                recommendedConfiguration: { action: 'Limit to specific resource types' },
                tags: {},
            });
        }

        // Check if including global resources in multiple regions
        if (recordingGroup.includeGlobalResourceTypes && scanRegion() !== 'us-east-1') {
            recommendations.push({
                resourceId: recorder.name,
                resourceType: 'CONFIG',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 5, // Approximate savings from avoiding duplicate global resource recording
                confidence: 'MEDIUM',
                reasoning: `Configuration recorder "${recorder.name}" is recording global resources in ${scanRegion()}. Global resources should only be recorded in one region (typically us-east-1) to avoid duplicate costs.`,
                autoExecutable: false,
                currentConfiguration: { includeGlobalResourceTypes: true, region: scanRegion() },
                recommendedConfiguration: { includeGlobalResourceTypes: false },
                tags: {},
            });
        }
    }

    return recommendations;
}

async function analyzeConfigRule(
    rule: ConfigRule,
    compliance: ComplianceByConfigRule | undefined
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!rule.ConfigRuleName || !rule.ConfigRuleArn) return recommendations;

    // Check for rules with insufficient data (might not be configured correctly)
    if (compliance?.Compliance?.ComplianceType === 'INSUFFICIENT_DATA') {
        // Config rules cost $1/month for AWS managed rules, $2/month for custom rules
        const isCustomRule = rule.Source?.Owner === 'CUSTOM_LAMBDA';
        const ruleCost = isCustomRule ? 2 : 1;

        recommendations.push({
            resourceId: rule.ConfigRuleArn,
            resourceType: 'CONFIG',
            actionType: 'MODIFY',
            estimatedMonthlySavings: ruleCost,
            confidence: 'MEDIUM',
            reasoning: `Config rule "${rule.ConfigRuleName}" has insufficient data for compliance evaluation. Review the rule scope or remove if not needed.`,
            autoExecutable: false,
            currentConfiguration: { complianceType: 'INSUFFICIENT_DATA', isCustomRule },
            recommendedConfiguration: { action: 'Review rule scope or remove' },
            tags: {},
        });
    }

    // Check for disabled rules
    if (rule.ConfigRuleState === 'DELETING_RESULTS' || rule.ConfigRuleState === 'EVALUATING') {
        // Rule is active, no recommendation
    } else if (rule.ConfigRuleState !== 'ACTIVE') {
        recommendations.push({
            resourceId: rule.ConfigRuleArn,
            resourceType: 'CONFIG',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 1, // Minimum savings
            confidence: 'MEDIUM',
            reasoning: `Config rule "${rule.ConfigRuleName}" is not in ACTIVE state (${rule.ConfigRuleState}). Remove if no longer needed.`,
            autoExecutable: false,
            currentConfiguration: { state: rule.ConfigRuleState },
            recommendedConfiguration: { action: 'Remove inactive rule' },
            tags: {},
        });
    }

    return recommendations;
}

async function analyzeOverallConfigCosts(
    recorders: ConfigurationRecorder[],
    rules: ConfigRule[]
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    // Count rule types
    const customRules = rules.filter(r => r.Source?.Owner === 'CUSTOM_LAMBDA').length;
    const managedRules = rules.length - customRules;

    // Estimate monthly costs
    // Config pricing: $0.003 per configuration item recorded
    // Config rules: $1/month AWS managed, $2/month custom
    const rulesCost = (managedRules * 1) + (customRules * 2);

    if (rules.length > 50) {
        const potentialSavings = rulesCost * 0.2; // Assume 20% could be consolidated

        recommendations.push({
            resourceId: 'AWS Config Rules',
            resourceType: 'CONFIG',
            actionType: 'MODIFY',
            estimatedMonthlySavings: potentialSavings,
            confidence: 'LOW',
            reasoning: `You have ${rules.length} Config rules (${managedRules} managed, ${customRules} custom) costing approximately $${rulesCost}/month. Consider reviewing and consolidating rules.`,
            autoExecutable: false,
            currentConfiguration: { totalRules: rules.length, managedRules, customRules, estimatedMonthlyCost: rulesCost },
            recommendedConfiguration: { action: 'Review and consolidate rules' },
            tags: {},
        });
    }

    // Check for multiple recorders (unusual and potentially misconfigured)
    if (recorders.length > 1) {
        recommendations.push({
            resourceId: 'AWS Config Recorders',
            resourceType: 'CONFIG',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'MEDIUM',
            reasoning: `Found ${recorders.length} configuration recorders. Typically only one recorder is needed per region.`,
            autoExecutable: false,
            currentConfiguration: { recorderCount: recorders.length },
            recommendedConfiguration: { action: 'Consolidate to single recorder' },
            tags: {},
        });
    }

    return recommendations;
}
