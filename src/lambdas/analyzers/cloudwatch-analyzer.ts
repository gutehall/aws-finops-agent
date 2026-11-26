/**
 * CloudWatch Analyzer
 * 
 * Analyzes CloudWatch costs including metrics, logs, alarms, and dashboards
 */

import {
    CloudWatchClient,
    ListMetricsCommand,
    GetMetricStatisticsCommand,
    DescribeAlarmsCommand,
    type Metric,
} from '@aws-sdk/client-cloudwatch';
import {
    CloudWatchLogsClient,
    DescribeLogGroupsCommand,
    type LogGroup,
} from '@aws-sdk/client-cloudwatch-logs';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { getConfig } from '../../config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const cloudwatchClient = regionalClient(CloudWatchClient);
const logsClient = regionalClient(CloudWatchLogsClient);

/**
 * Analyze CloudWatch metrics and alarms
 */
async function analyzeCloudWatchMetrics(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const [metrics, alarms] = await Promise.all([
            getAllCloudWatchMetrics(),
            getAllCloudWatchAlarms(),
        ]);

        logger.info(`Found ${metrics.length} CloudWatch metrics and ${alarms.length} alarms`);

        // Analyze custom metrics (cost more than standard metrics)
        const customMetrics = metrics.filter(m => m.Namespace && !m.Namespace.startsWith('AWS/'));
        if (customMetrics.length > 100) {
            const estimatedMonthlyCost = (customMetrics.length - 100) * 0.30; // $0.30 per custom metric per month

            recommendations.push({
                resourceId: 'CloudWatch Custom Metrics',
                resourceType: 'CLOUDWATCH',
                actionType: 'MODIFY',
                estimatedMonthlySavings: estimatedMonthlyCost,
                confidence: 'MEDIUM',
                reasoning: `High number of custom metrics (${customMetrics.length}). Consider consolidating or removing unused custom metrics. Each custom metric beyond the first 10,000 costs $0.30/month.`,
                autoExecutable: false,
                currentConfiguration: { customMetricsCount: customMetrics.length },
                recommendedConfiguration: { consolidateMetrics: true, targetCount: 100 },
                tags: {},
            });
        }

        // Analyze alarms
        const inactiveAlarms = alarms.filter(a => a.StateValue === 'INSUFFICIENT_DATA' || a.StateValue === 'OK');
        if (inactiveAlarms.length > 50) {
            recommendations.push({
                resourceId: 'CloudWatch Alarms',
                resourceType: 'CLOUDWATCH',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0, // Alarms are free, but cleanup is recommended
                confidence: 'LOW',
                reasoning: `Found ${inactiveAlarms.length} inactive CloudWatch alarms. Consider cleaning up unused alarms to reduce clutter.`,
                autoExecutable: false,
                currentConfiguration: { inactiveAlarmsCount: inactiveAlarms.length },
                recommendedConfiguration: { cleanupInactiveAlarms: true },
                tags: {},
            });
        }
    } catch (error) {
        logger.error('CloudWatch metrics analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze CloudWatch Logs
 */
async function analyzeCloudWatchLogs(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const logGroups = await getAllLogGroups();
        logger.info(`Found ${logGroups.length} CloudWatch Log Groups`);

        for (const logGroup of logGroups) {
            if (!logGroup.logGroupName) continue;

            try {
                const metrics = await getLogGroupMetrics(logGroup.logGroupName);
                const rec = await analyzeLogGroup(logGroup, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing log group ${logGroup.logGroupName}:`, error);
            }
        }
    } catch (error) {
        logger.error('CloudWatch Logs analysis failed:', error);
    }

    return recommendations;
}

/**
 * Main analyzer function for CloudWatch
 */
export async function analyzeCloudWatch(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting CloudWatch analysis...');

    try {
        const [metricsRecs, logsRecs] = await Promise.all([
            analyzeCloudWatchMetrics(),
            analyzeCloudWatchLogs(),
        ]);

        const allRecommendations = [...metricsRecs, ...logsRecs];
        logger.info(`Generated ${allRecommendations.length} CloudWatch recommendations`);

        return allRecommendations;
    } catch (error) {
        logger.error('CloudWatch analysis failed:', error);
        return [];
    }
}

// Helper Functions
async function getAllCloudWatchMetrics(): Promise<Metric[]> {
    const metrics: Metric[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListMetricsCommand({ NextToken: nextToken });
        const response = await cloudwatchClient.send(command);

        if (response.Metrics) {
            metrics.push(...response.Metrics);
        }

        nextToken = response.NextToken;
    } while (nextToken && metrics.length < 10000); // Limit to avoid excessive API calls

    return metrics;
}

async function getAllCloudWatchAlarms(): Promise<any[]> {
    const alarms: any[] = [];
    let nextToken: string | undefined;

    do {
        const command = new DescribeAlarmsCommand({ NextToken: nextToken, MaxRecords: 100 });
        const response = await cloudwatchClient.send(command);

        if (response.MetricAlarms) {
            alarms.push(...response.MetricAlarms);
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return alarms;
}

async function getAllLogGroups(): Promise<LogGroup[]> {
    const logGroups: LogGroup[] = [];
    let nextToken: string | undefined;

    do {
        const command = new DescribeLogGroupsCommand({ nextToken, limit: 50 });
        const response = await logsClient.send(command);

        if (response.logGroups) {
            for (const logGroup of response.logGroups) {
                logGroups.push(logGroup);
            }
        }

        nextToken = response.nextToken;
    } while (nextToken);

    return logGroups;
}

async function getLogGroupMetrics(logGroupName: string): Promise<{
    sizeBytes: number;
    ingestedBytes: number;
    storedBytes: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [sizeResponse, ingestedResponse, storedResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Logs',
                MetricName: 'IncomingBytes',
                Dimensions: [{ Name: 'LogGroupName', Value: logGroupName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Logs',
                MetricName: 'IncomingBytes',
                Dimensions: [{ Name: 'LogGroupName', Value: logGroupName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Logs',
                MetricName: 'StoredBytes',
                Dimensions: [{ Name: 'LogGroupName', Value: logGroupName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })),
        ]);

        const sizeDatapoints = sizeResponse.Datapoints || [];
        const ingestedDatapoints = ingestedResponse.Datapoints || [];
        const storedDatapoints = storedResponse.Datapoints || [];

        const totalSize = sizeDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalIngested = ingestedDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const avgStored = storedDatapoints.length > 0
            ? storedDatapoints[storedDatapoints.length - 1]!.Average || 0
            : 0;

        return {
            sizeBytes: totalSize,
            ingestedBytes: totalIngested,
            storedBytes: avgStored,
        };
    } catch (error) {
        logger.warn(`Could not fetch CloudWatch Logs metrics for ${logGroupName}:`, error);
        return { sizeBytes: 0, ingestedBytes: 0, storedBytes: 0 };
    }
}

async function analyzeLogGroup(
    logGroup: LogGroup,
    metrics: { sizeBytes: number; ingestedBytes: number; storedBytes: number }
): Promise<OptimizationRecommendation | null> {
    if (!logGroup.logGroupName) return null;

    const storedGB = metrics.storedBytes / (1024 * 1024 * 1024);
    const ingestedGB = metrics.ingestedBytes / (1024 * 1024 * 1024);

    // Check for log groups without retention policy
    if (!logGroup.retentionInDays && storedGB > 1) {
        const estimatedMonthlyCost = storedGB * 0.50; // $0.50 per GB/month for CloudWatch Logs

        return {
            resourceId: logGroup.logGroupName,
            resourceType: 'CLOUDWATCH',
            actionType: 'MODIFY',
            estimatedMonthlySavings: estimatedMonthlyCost * 0.5, // Assume 50% reduction with retention
            confidence: 'HIGH',
            reasoning: `CloudWatch Log Group has no retention policy and ${storedGB.toFixed(2)} GB stored. Set a retention policy (e.g., 30 days) to automatically delete old logs and reduce costs.`,
            autoExecutable: false,
            currentConfiguration: { retentionInDays: 'Never', storedGB },
            recommendedConfiguration: { retentionInDays: 30 },
            tags: {},
        };
    }

    // Check for log groups with very long retention
    if (logGroup.retentionInDays && logGroup.retentionInDays > 90 && storedGB > 10) {
        const estimatedMonthlyCost = storedGB * 0.50;
        const potentialSavings = estimatedMonthlyCost * 0.3; // Assume 30% savings with shorter retention

        return {
            resourceId: logGroup.logGroupName,
            resourceType: 'CLOUDWATCH',
            actionType: 'MODIFY',
            estimatedMonthlySavings: potentialSavings,
            confidence: 'MEDIUM',
            reasoning: `CloudWatch Log Group has long retention (${logGroup.retentionInDays} days) and ${storedGB.toFixed(2)} GB stored. Consider reducing retention period to 30-90 days unless compliance requires longer retention.`,
            autoExecutable: false,
            currentConfiguration: { retentionInDays: logGroup.retentionInDays, storedGB },
            recommendedConfiguration: { retentionInDays: 30 },
            tags: {},
        };
    }

    // Check for unused log groups (no ingestion)
    if (metrics.ingestedBytes === 0 && storedGB < 0.1) {
        return {
            resourceId: logGroup.logGroupName,
            resourceType: 'CLOUDWATCH',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 0, // No cost if no data, but cleanup recommended
            confidence: 'MEDIUM',
            reasoning: `CloudWatch Log Group has no recent log ingestion. Consider deleting if unused.`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    return null;
}

