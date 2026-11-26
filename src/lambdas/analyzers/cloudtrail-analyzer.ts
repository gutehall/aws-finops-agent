/**
 * CloudTrail Analyzer
 * 
 * Analyzes CloudTrail trails for cost optimization opportunities
 */

import {
    CloudTrailClient,
    ListTrailsCommand,
    GetTrailCommand,
    type Trail,
} from '@aws-sdk/client-cloudtrail';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const cloudtrailClient = regionalClient(CloudTrailClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for CloudTrail
 */
export async function analyzeCloudTrail(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting CloudTrail analysis...');

    try {
        const trails = await getAllCloudTrailTrails();
        logger.info(`Found ${trails.length} CloudTrail trails`);

        const recommendations: OptimizationRecommendation[] = [];

        // Parallelize analysis of all trails
        const trailAnalysisPromises = trails
            .filter(trail => trail.TrailARN)
            .map(async (trail) => {
                try {
                    const [trailDetails, metrics] = await Promise.all([
                        getTrailDetails(trail.TrailARN!),
                        getCloudTrailMetrics(trail.TrailARN!)
                    ]);
                    const rec = await analyzeCloudTrailTrail(trailDetails, metrics);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing CloudTrail trail ${trail.TrailARN}:`, error);
                    return [];
                }
            });

        const trailResults = await Promise.allSettled(trailAnalysisPromises);
        for (const result of trailResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} CloudTrail recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('CloudTrail analysis failed:', error);
        return [];
    }
}

async function getAllCloudTrailTrails(): Promise<Trail[]> {
    const trails: Trail[] = [];

    try {
        const command = new ListTrailsCommand({});
        const response = await cloudtrailClient.send(command);

        if (response.Trails) {
            for (const trail of response.Trails) {
                trails.push(trail);
            }
        }
    } catch (error) {
        logger.error('Error listing CloudTrail trails:', error);
    }

    return trails;
}

async function getTrailDetails(trailArn: string): Promise<Trail | null> {
    try {
        const trailName = trailArn.split('/').pop() || '';
        const command = new GetTrailCommand({ Name: trailName });
        const response = await cloudtrailClient.send(command);
        return response.Trail || null;
    } catch (error) {
        logger.warn(`Could not get CloudTrail trail details for ${trailArn}:`, error);
        return null;
    }
}

async function getCloudTrailMetrics(trailArn: string): Promise<{
    eventsLogged: number;
    dataEventsLogged: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days (already optimized)

    try {
        const [eventsResponse, dataEventsResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/CloudTrail',
                MetricName: 'CloudTrailEventCount',
                Dimensions: [{ Name: 'TrailName', Value: trailArn.split('/').pop() || '' }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/CloudTrail',
                MetricName: 'CloudTrailDataEventCount',
                Dimensions: [{ Name: 'TrailName', Value: trailArn.split('/').pop() || '' }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
        ]);

        const eventsDatapoints = eventsResponse.Datapoints || [];
        const dataEventsDatapoints = dataEventsResponse.Datapoints || [];

        const totalEvents = eventsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalDataEvents = dataEventsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

        return {
            eventsLogged: totalEvents,
            dataEventsLogged: totalDataEvents,
        };
    } catch (error) {
        logger.warn(`Could not fetch CloudTrail metrics for ${trailArn}:`, error);
        return { eventsLogged: 0, dataEventsLogged: 0 };
    }
}

async function analyzeCloudTrailTrail(
    trail: Trail | null,
    metrics: { eventsLogged: number; dataEventsLogged: number }
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!trail || !trail.TrailARN || !trail.Name) return recommendations;

    // Check for trails with data events enabled (can be expensive)
    if (trail.HasCustomEventSelectors && metrics.dataEventsLogged > 1000000) {
        // Data events cost $0.10 per 100,000 events
        const estimatedMonthlyCost = (metrics.dataEventsLogged / 100000) * 0.10 * 4.3; // Extrapolate to monthly
        const potentialSavings = estimatedMonthlyCost * 0.3; // Assume 30% reduction from optimization

        recommendations.push({
            resourceId: trail.TrailARN,
            resourceType: 'CLOUDTRAIL',
            actionType: 'MODIFY',
            estimatedMonthlySavings: potentialSavings,
            confidence: 'MEDIUM',
            reasoning: `CloudTrail trail has high data event logging (${metrics.dataEventsLogged.toLocaleString()} events in 7 days). Consider refining event selectors to log only necessary S3/Lambda data events.`,
            autoExecutable: false,
            currentConfiguration: { dataEventsEnabled: true, dataEventsCount: metrics.dataEventsLogged },
            recommendedConfiguration: { optimizeEventSelectors: true, reduceDataEvents: true },
            tags: {},
        });
    }

    // Check for trails logging to CloudWatch Logs (can be expensive)
    if (trail.CloudWatchLogsLogGroupArn && metrics.eventsLogged > 5000000) {
        // CloudWatch Logs ingestion: $0.50/GB, storage: $0.03/GB/month
        const estimatedLogSizeGB = metrics.eventsLogged * 0.000001; // Rough estimate: 1KB per event
        const estimatedMonthlyCost = estimatedLogSizeGB * 0.50 * 4.3; // Extrapolate to monthly
        const potentialSavings = estimatedMonthlyCost * 0.2; // Assume 20% savings from retention policy

        recommendations.push({
            resourceId: trail.TrailARN,
            resourceType: 'CLOUDTRAIL',
            actionType: 'MODIFY',
            estimatedMonthlySavings: potentialSavings,
            confidence: 'LOW',
            reasoning: `CloudTrail trail logs to CloudWatch Logs with high event volume (${metrics.eventsLogged.toLocaleString()} events in 7 days). Ensure CloudWatch Logs retention policy is configured to avoid excessive storage costs.`,
            autoExecutable: false,
            currentConfiguration: { cloudWatchLogsEnabled: true, eventsCount: metrics.eventsLogged },
            recommendedConfiguration: { configureLogRetention: true, retentionDays: 90 },
            tags: {},
        });
    }

    // Check for duplicate trails (multi-region + single-region)
    if (trail.IsMultiRegionTrail && trail.IsOrganizationTrail === false) {
        recommendations.push({
            resourceId: trail.TrailARN,
            resourceType: 'CLOUDTRAIL',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // No direct savings, but optimization
            confidence: 'LOW',
            reasoning: `CloudTrail trail is multi-region but not organization-wide. Consider using organization trail to reduce duplication.`,
            autoExecutable: false,
            currentConfiguration: { isMultiRegion: true, isOrganizationTrail: false },
            recommendedConfiguration: { useOrganizationTrail: true },
            tags: {},
        });
    }

    return recommendations;
}

