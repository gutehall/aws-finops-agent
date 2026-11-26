/**
 * WAF Analyzer
 * 
 * Analyzes AWS WAF WebACLs and rules for cost optimization opportunities
 */

import {
    WAFV2Client,
    ListWebACLsCommand,
    GetWebACLCommand,
    type WebACL,
    type WebACLSummary,
} from '@aws-sdk/client-wafv2';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
const wafClient = regionalClient(WAFV2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for WAF
 */
export async function analyzeWAF(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting WAF analysis...');

    try {
        const recommendations: OptimizationRecommendation[] = [];

        // Analyze both REGIONAL and CLOUDFRONT scopes
        const [regionalWebACLs, cloudfrontWebACLs] = await Promise.all([
            getAllWebACLs('REGIONAL'),
            getAllWebACLs('CLOUDFRONT'),
        ]);

        const allWebACLs = [
            ...regionalWebACLs.map(acl => ({ ...acl, scope: 'REGIONAL' as const })),
            ...cloudfrontWebACLs.map(acl => ({ ...acl, scope: 'CLOUDFRONT' as const })),
        ];

        logger.info(`Found ${allWebACLs.length} WebACLs`);

        // Parallelize analysis of all WebACLs
        const webACLAnalysisPromises = allWebACLs
            .filter(acl => acl.Id && acl.Name)
            .map(async (aclSummary) => {
                try {
                    const [webACL, metrics] = await Promise.all([
                        getWebACLDetails(aclSummary.Id!, aclSummary.Name!, aclSummary.scope),
                        getWAFMetrics(aclSummary.Name!, aclSummary.scope),
                    ]);
                    const rec = await analyzeWebACL(webACL, metrics, aclSummary.scope);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing WebACL ${aclSummary.Name}:`, error);
                    return [];
                }
            });

        const webACLResults = await Promise.allSettled(webACLAnalysisPromises);
        for (const result of webACLResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} WAF recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('WAF analysis failed:', error);
        return [];
    }
}

async function getAllWebACLs(scope: 'REGIONAL' | 'CLOUDFRONT'): Promise<WebACLSummary[]> {
    const webACLs: WebACLSummary[] = [];
    let nextMarker: string | undefined;

    try {
        do {
            const command = new ListWebACLsCommand({
                Scope: scope,
                NextMarker: nextMarker,
                Limit: 100,
            });
            const response = await wafClient.send(command);

            if (response.WebACLs) {
                for (const webACL of response.WebACLs) {
                    webACLs.push(webACL);
                }
            }

            nextMarker = response.NextMarker;
        } while (nextMarker);
    } catch (error) {
        // CloudFront scope requires us-east-1 region
        if (scope === 'CLOUDFRONT') {
            logger.warn('CloudFront WebACLs require us-east-1 region, skipping...');
            return [];
        }
        throw error;
    }

    return webACLs;
}

async function getWebACLDetails(
    id: string,
    name: string,
    scope: 'REGIONAL' | 'CLOUDFRONT'
): Promise<WebACL | null> {
    try {
        const command = new GetWebACLCommand({
            Id: id,
            Name: name,
            Scope: scope,
        });
        const response = await wafClient.send(command);
        return response.WebACL || null;
    } catch (error) {
        logger.warn(`Could not get WebACL details for ${name}:`, error);
        return null;
    }
}

async function getWAFMetrics(
    webACLName: string,
    scope: 'REGIONAL' | 'CLOUDFRONT'
): Promise<{
    requestCount: number;
    blockedRequests: number;
    allowedRequests: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [allowedResponse, blockedResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/WAFV2',
                MetricName: 'AllowedRequests',
                Dimensions: [
                    { Name: 'WebACL', Value: webACLName },
                    { Name: 'Region', Value: scope === 'CLOUDFRONT' ? 'Global' : scanRegion() },
                ],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/WAFV2',
                MetricName: 'BlockedRequests',
                Dimensions: [
                    { Name: 'WebACL', Value: webACLName },
                    { Name: 'Region', Value: scope === 'CLOUDFRONT' ? 'Global' : scanRegion() },
                ],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
        ]);

        const allowedDatapoints = allowedResponse.Datapoints || [];
        const blockedDatapoints = blockedResponse.Datapoints || [];

        const totalAllowed = allowedDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalBlocked = blockedDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

        return {
            requestCount: totalAllowed + totalBlocked,
            blockedRequests: totalBlocked,
            allowedRequests: totalAllowed,
        };
    } catch (error) {
        logger.warn(`Could not fetch WAF metrics for ${webACLName}:`, error);
        return { requestCount: 0, blockedRequests: 0, allowedRequests: 0 };
    }
}

async function analyzeWebACL(
    webACL: WebACL | null,
    metrics: { requestCount: number; blockedRequests: number; allowedRequests: number },
    scope: 'REGIONAL' | 'CLOUDFRONT'
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!webACL || !webACL.ARN || !webACL.Name) return recommendations;

    const ruleCount = webACL.Rules?.length || 0;

    // Check for unused WebACL (no traffic)
    if (metrics.requestCount === 0) {
        // WAF pricing: $5/month per WebACL + $1/month per rule
        const estimatedMonthlyCost = 5 + ruleCount;

        recommendations.push({
            resourceId: webACL.ARN,
            resourceType: 'WAF',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: estimatedMonthlyCost,
            confidence: 'MEDIUM',
            reasoning: `WebACL "${webACL.Name}" has no traffic in the last 7 days. Consider removing if not needed.`,
            autoExecutable: false,
            currentConfiguration: { ruleCount, scope, requestCount: 0 },
            recommendedConfiguration: { action: 'Delete unused WebACL' },
            tags: {},
        });
    }

    // Check for WebACL with no blocked requests (rules might not be effective)
    if (metrics.requestCount > 1000 && metrics.blockedRequests === 0) {
        recommendations.push({
            resourceId: webACL.ARN,
            resourceType: 'WAF',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // No direct savings, but optimization opportunity
            confidence: 'LOW',
            reasoning: `WebACL "${webACL.Name}" processed ${metrics.requestCount.toLocaleString()} requests but blocked none. Review rules to ensure they're configured correctly or remove if not needed.`,
            autoExecutable: false,
            currentConfiguration: { ruleCount, blockedRequests: 0, allowedRequests: metrics.allowedRequests },
            recommendedConfiguration: { action: 'Review rule effectiveness' },
            tags: {},
        });
    }

    // Check for WebACL with many rules (potential cost optimization)
    if (ruleCount > 10) {
        const ruleCost = ruleCount * 1; // $1/month per rule
        const potentialSavings = (ruleCount - 10) * 1 * 0.3; // Assume 30% could be consolidated

        recommendations.push({
            resourceId: webACL.ARN,
            resourceType: 'WAF',
            actionType: 'MODIFY',
            estimatedMonthlySavings: potentialSavings,
            confidence: 'LOW',
            reasoning: `WebACL "${webACL.Name}" has ${ruleCount} rules ($${ruleCost}/month for rules). Consider consolidating or removing unused rules.`,
            autoExecutable: false,
            currentConfiguration: { ruleCount, ruleCost },
            recommendedConfiguration: { action: 'Consolidate rules' },
            tags: {},
        });
    }

    // Check for low block rate (might indicate rules are too permissive or not needed)
    if (metrics.requestCount > 10000 && metrics.blockedRequests > 0) {
        const blockRate = (metrics.blockedRequests / metrics.requestCount) * 100;
        if (blockRate < 0.1) {
            recommendations.push({
                resourceId: webACL.ARN,
                resourceType: 'WAF',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `WebACL "${webACL.Name}" has a very low block rate (${blockRate.toFixed(3)}%). Review if all rules are necessary.`,
                autoExecutable: false,
                currentConfiguration: { blockRate, ruleCount },
                recommendedConfiguration: { action: 'Review rule necessity' },
                tags: {},
            });
        }
    }

    return recommendations;
}
