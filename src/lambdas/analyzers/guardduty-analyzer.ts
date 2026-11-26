/**
 * GuardDuty Analyzer
 * 
 * Analyzes Amazon GuardDuty detectors for cost optimization opportunities
 */

import {
    GuardDutyClient,
    ListDetectorsCommand,
    GetDetectorCommand,
    GetUsageStatisticsCommand,
    ListMembersCommand,
    type DetectorFeatureConfigurationResult,
} from '@aws-sdk/client-guardduty';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const guarddutyClient = regionalClient(GuardDutyClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for GuardDuty
 */
export async function analyzeGuardDuty(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting GuardDuty analysis...');

    try {
        const recommendations: OptimizationRecommendation[] = [];

        const detectorIds = await getAllDetectors();
        logger.info(`Found ${detectorIds.length} GuardDuty detectors`);

        // Parallelize analysis of all detectors
        const detectorAnalysisPromises = detectorIds.map(async (detectorId) => {
            try {
                const [detectorDetails, usageStats, memberCount] = await Promise.all([
                    getDetectorDetails(detectorId),
                    getUsageStatistics(detectorId),
                    getMemberCount(detectorId),
                ]);
                const rec = await analyzeDetector(detectorId, detectorDetails, usageStats, memberCount);
                return rec || [];
            } catch (error) {
                logger.error(`Error analyzing GuardDuty detector ${detectorId}:`, error);
                return [];
            }
        });

        const detectorResults = await Promise.allSettled(detectorAnalysisPromises);
        for (const result of detectorResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} GuardDuty recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('GuardDuty analysis failed:', error);
        return [];
    }
}

async function getAllDetectors(): Promise<string[]> {
    const detectorIds: string[] = [];
    let nextToken: string | undefined;

    try {
        do {
            const command = new ListDetectorsCommand({
                NextToken: nextToken,
                MaxResults: 50,
            });
            const response = await guarddutyClient.send(command);

            if (response.DetectorIds) {
                detectorIds.push(...response.DetectorIds);
            }

            nextToken = response.NextToken;
        } while (nextToken);
    } catch (error) {
        logger.error('Error listing GuardDuty detectors:', error);
    }

    return detectorIds;
}

interface DetectorDetails {
    status: string;
    findingPublishingFrequency: string;
    features: DetectorFeatureConfigurationResult[];
    dataSources: {
        s3Logs: boolean;
        kubernetes: boolean;
        malwareProtection: boolean;
        rdsLoginEvents: boolean;
        ebs: boolean;
        lambdaNetworkLogs: boolean;
        runtime: boolean;
    };
}

async function getDetectorDetails(detectorId: string): Promise<DetectorDetails | null> {
    try {
        const command = new GetDetectorCommand({ DetectorId: detectorId });
        const response = await guarddutyClient.send(command);

        // Parse features from response
        const features = response.Features || [];
        
        // Map data sources from features
        const dataSources = {
            s3Logs: features.some((f) => f.Name === 'S3_DATA_EVENTS' && f.Status === 'ENABLED'),
            kubernetes: features.some((f) => f.Name === 'EKS_AUDIT_LOGS' && f.Status === 'ENABLED'),
            malwareProtection: features.some((f) => f.Name === 'EBS_MALWARE_PROTECTION' && f.Status === 'ENABLED'),
            rdsLoginEvents: features.some((f) => f.Name === 'RDS_LOGIN_EVENTS' && f.Status === 'ENABLED'),
            ebs: features.some((f) => f.Name === 'EBS_MALWARE_PROTECTION' && f.Status === 'ENABLED'),
            lambdaNetworkLogs: features.some((f) => f.Name === 'LAMBDA_NETWORK_LOGS' && f.Status === 'ENABLED'),
            runtime: features.some((f) => f.Name === 'RUNTIME_MONITORING' && f.Status === 'ENABLED'),
        };

        return {
            status: response.Status || 'UNKNOWN',
            findingPublishingFrequency: response.FindingPublishingFrequency || 'SIX_HOURS',
            features,
            dataSources,
        };
    } catch (error) {
        logger.warn(`Could not get GuardDuty detector details for ${detectorId}:`, error);
        return null;
    }
}

interface UsageStatistics {
    totalCost: number;
    s3LogsCost: number;
    kubernetesCost: number;
    malwareProtectionCost: number;
    cloudTrailCost: number;
    dnsLogsCost: number;
    flowLogsCost: number;
}

async function getUsageStatistics(detectorId: string): Promise<UsageStatistics | null> {
    try {
        const endDate = new Date();
        const startDate = new Date(endDate.getTime() - 30 * 24 * 60 * 60 * 1000); // 30 days

        const command = new GetUsageStatisticsCommand({
            DetectorId: detectorId,
            UsageStatisticType: 'SUM_BY_DATA_SOURCE',
            UsageCriteria: {
                DataSources: [
                    'FLOW_LOGS',
                    'CLOUD_TRAIL',
                    'DNS_LOGS',
                    'S3_LOGS',
                    'KUBERNETES_AUDIT_LOGS',
                    'EC2_MALWARE_SCAN',
                ],
            },
        });
        const response = await guarddutyClient.send(command);

        const usageByDataSource = response.UsageStatistics?.SumByDataSource || [];
        
        let totalCost = 0;
        let s3LogsCost = 0;
        let kubernetesCost = 0;
        let malwareProtectionCost = 0;
        let cloudTrailCost = 0;
        let dnsLogsCost = 0;
        let flowLogsCost = 0;

        for (const usage of usageByDataSource) {
            const cost = usage.Total?.Amount ? parseFloat(usage.Total.Amount) : 0;
            totalCost += cost;

            switch (usage.DataSource) {
                case 'S3_LOGS':
                    s3LogsCost = cost;
                    break;
                case 'KUBERNETES_AUDIT_LOGS':
                    kubernetesCost = cost;
                    break;
                case 'EC2_MALWARE_SCAN':
                    malwareProtectionCost = cost;
                    break;
                case 'CLOUD_TRAIL':
                    cloudTrailCost = cost;
                    break;
                case 'DNS_LOGS':
                    dnsLogsCost = cost;
                    break;
                case 'FLOW_LOGS':
                    flowLogsCost = cost;
                    break;
            }
        }

        return {
            totalCost,
            s3LogsCost,
            kubernetesCost,
            malwareProtectionCost,
            cloudTrailCost,
            dnsLogsCost,
            flowLogsCost,
        };
    } catch (error) {
        logger.warn(`Could not get GuardDuty usage statistics for ${detectorId}:`, error);
        return null;
    }
}

async function getMemberCount(detectorId: string): Promise<number> {
    try {
        const command = new ListMembersCommand({
            DetectorId: detectorId,
            MaxResults: 1,
            OnlyAssociated: 'true',
        });
        const response = await guarddutyClient.send(command);
        // If there are members, we'd need to paginate to get full count
        // For cost analysis, we just need to know if there are any members
        return response.Members?.length || 0;
    } catch (error) {
        logger.warn(`Could not get GuardDuty members for ${detectorId}:`, error);
        return 0;
    }
}

async function analyzeDetector(
    detectorId: string,
    details: DetectorDetails | null,
    usage: UsageStatistics | null,
    memberCount: number
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!details) return recommendations;

    // Check for disabled detector (still incurs minimal cost)
    if (details.status !== 'ENABLED') {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 0,
            confidence: 'MEDIUM',
            reasoning: `GuardDuty detector is ${details.status}. Remove if not needed, or enable for security monitoring.`,
            autoExecutable: false,
            currentConfiguration: { status: details.status },
            recommendedConfiguration: { action: 'Remove or enable' },
            tags: {},
        });
        return recommendations;
    }

    // Analyze S3 protection costs
    if (usage && usage.s3LogsCost > 100) {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: usage.s3LogsCost * 0.3, // Assume 30% could be optimized
            confidence: 'LOW',
            reasoning: `GuardDuty S3 protection is costing $${usage.s3LogsCost.toFixed(2)}/month. Consider disabling for non-critical buckets or using S3 bucket policies for specific buckets.`,
            autoExecutable: false,
            currentConfiguration: { s3ProtectionEnabled: details.dataSources.s3Logs, s3LogsCost: usage.s3LogsCost },
            recommendedConfiguration: { action: 'Review S3 protection scope' },
            tags: {},
        });
    }

    // Analyze Kubernetes protection costs
    if (usage && usage.kubernetesCost > 100) {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: usage.kubernetesCost * 0.2,
            confidence: 'LOW',
            reasoning: `GuardDuty Kubernetes protection is costing $${usage.kubernetesCost.toFixed(2)}/month. Review if all EKS clusters need protection.`,
            autoExecutable: false,
            currentConfiguration: { kubernetesProtectionEnabled: details.dataSources.kubernetes, kubernetesCost: usage.kubernetesCost },
            recommendedConfiguration: { action: 'Review Kubernetes protection scope' },
            tags: {},
        });
    }

    // Analyze Malware protection costs
    if (usage && usage.malwareProtectionCost > 50) {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: usage.malwareProtectionCost * 0.2,
            confidence: 'LOW',
            reasoning: `GuardDuty Malware Protection is costing $${usage.malwareProtectionCost.toFixed(2)}/month. Review scan scope and frequency.`,
            autoExecutable: false,
            currentConfiguration: { malwareProtectionEnabled: details.dataSources.malwareProtection, malwareProtectionCost: usage.malwareProtectionCost },
            recommendedConfiguration: { action: 'Review malware protection scope' },
            tags: {},
        });
    }

    // Check for high overall costs
    if (usage && usage.totalCost > 500) {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: usage.totalCost * 0.1, // Conservative 10% optimization
            confidence: 'MEDIUM',
            reasoning: `GuardDuty total cost is $${usage.totalCost.toFixed(2)}/month. Review enabled features and data sources to optimize costs.`,
            autoExecutable: false,
            currentConfiguration: {
                totalCost: usage.totalCost,
                features: {
                    s3Logs: details.dataSources.s3Logs,
                    kubernetes: details.dataSources.kubernetes,
                    malwareProtection: details.dataSources.malwareProtection,
                    rdsLoginEvents: details.dataSources.rdsLoginEvents,
                    lambdaNetworkLogs: details.dataSources.lambdaNetworkLogs,
                    runtime: details.dataSources.runtime,
                },
            },
            recommendedConfiguration: { action: 'Review all enabled features' },
            tags: {},
        });
    }

    // Check for frequent finding publishing (more frequent = higher API costs)
    if (details.findingPublishingFrequency === 'FIFTEEN_MINUTES') {
        recommendations.push({
            resourceId: detectorId,
            resourceType: 'GUARDDUTY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 5, // Small savings
            confidence: 'LOW',
            reasoning: `GuardDuty is publishing findings every 15 minutes. Consider changing to 1 hour or 6 hours if real-time alerts aren't required.`,
            autoExecutable: false,
            currentConfiguration: { findingPublishingFrequency: 'FIFTEEN_MINUTES' },
            recommendedConfiguration: { findingPublishingFrequency: 'ONE_HOUR' },
            tags: {},
        });
    }

    return recommendations;
}
