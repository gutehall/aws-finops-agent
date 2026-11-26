/**
 * MSK (Managed Streaming for Apache Kafka) Analyzer
 * 
 * Analyzes MSK clusters for cost optimization opportunities
 */

import {
    KafkaClient,
    ListClustersCommand,
    DescribeClusterCommand,
    type ClusterInfo,
} from '@aws-sdk/client-kafka';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const kafkaClient = regionalClient(KafkaClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for MSK
 */
export async function analyzeMSKClusters(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting MSK analysis...');

    try {
        const clusters = await getAllMSKClusters();
        logger.info(`Found ${clusters.length} MSK clusters`);

        const recommendations: OptimizationRecommendation[] = [];

        // Parallelize analysis of all clusters
        const clusterAnalysisPromises = clusters
            .filter(cluster => cluster.ClusterArn)
            .map(async (cluster) => {
                try {
                    const [clusterDetails, metrics] = await Promise.all([
                        getClusterDetails(cluster.ClusterArn!),
                        getMSKMetrics(cluster.ClusterArn!)
                    ]);
                    const rec = await analyzeMSKCluster(clusterDetails, metrics);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing MSK cluster ${cluster.ClusterArn}:`, error);
                    return [];
                }
            });

        const clusterResults = await Promise.allSettled(clusterAnalysisPromises);
        for (const result of clusterResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} MSK recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('MSK analysis failed:', error);
        return [];
    }
}

async function getAllMSKClusters(): Promise<ClusterInfo[]> {
    const clusters: ClusterInfo[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListClustersCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await kafkaClient.send(command);

        if (response.ClusterInfoList) {
            for (const cluster of response.ClusterInfoList) {
                if (cluster.ClusterArn) {
                    clusters.push(cluster);
                }
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return clusters;
}

async function getClusterDetails(clusterArn: string): Promise<ClusterInfo | null> {
    try {
        const command = new DescribeClusterCommand({ ClusterArn: clusterArn });
        const response = await kafkaClient.send(command);
        return response.ClusterInfo || null;
    } catch (error) {
        logger.warn(`Could not get MSK cluster details for ${clusterArn}:`, error);
        return null;
    }
}

async function getMSKMetrics(clusterArn: string): Promise<{
    bytesInPerSec: number;
    bytesOutPerSec: number;
    messagesInPerSec: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [bytesInResponse, bytesOutResponse, messagesInResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kafka',
                MetricName: 'BytesInPerSec',
                Dimensions: [{ Name: 'Cluster Name', Value: clusterArn.split('/').pop() || '' }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kafka',
                MetricName: 'BytesOutPerSec',
                Dimensions: [{ Name: 'Cluster Name', Value: clusterArn.split('/').pop() || '' }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kafka',
                MetricName: 'MessagesInPerSec',
                Dimensions: [{ Name: 'Cluster Name', Value: clusterArn.split('/').pop() || '' }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
        ]);

        const bytesInDatapoints = bytesInResponse.Datapoints || [];
        const bytesOutDatapoints = bytesOutResponse.Datapoints || [];
        const messagesInDatapoints = messagesInResponse.Datapoints || [];

        const avgBytesIn = bytesInDatapoints.length > 0
            ? bytesInDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / bytesInDatapoints.length
            : 0;

        const avgBytesOut = bytesOutDatapoints.length > 0
            ? bytesOutDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / bytesOutDatapoints.length
            : 0;

        const avgMessagesIn = messagesInDatapoints.length > 0
            ? messagesInDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / messagesInDatapoints.length
            : 0;

        return {
            bytesInPerSec: avgBytesIn,
            bytesOutPerSec: avgBytesOut,
            messagesInPerSec: avgMessagesIn,
        };
    } catch (error) {
        logger.warn(`Could not fetch MSK metrics for ${clusterArn}:`, error);
        return { bytesInPerSec: 0, bytesOutPerSec: 0, messagesInPerSec: 0 };
    }
}

async function analyzeMSKCluster(
    cluster: ClusterInfo | null,
    metrics: { bytesInPerSec: number; bytesOutPerSec: number; messagesInPerSec: number }
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!cluster || !cluster.ClusterArn || !cluster.ClusterName) return recommendations;

    // Check for idle MSK cluster
    if (metrics.bytesInPerSec === 0 && metrics.bytesOutPerSec === 0 && metrics.messagesInPerSec === 0) {
        const brokerCount = cluster.NumberOfBrokerNodes || 1;
        const estimatedMonthlyCost = brokerCount * 100; // Approximate $100/month per broker

        recommendations.push({
            resourceId: cluster.ClusterArn,
            resourceType: 'MSK',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: estimatedMonthlyCost,
            confidence: 'HIGH',
            reasoning: `MSK cluster appears idle (no message traffic). Cluster with ${brokerCount} broker(s) is incurring costs.`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        });
    }

    // Check for right-sizing opportunity (low utilization)
    const brokerCount = cluster.NumberOfBrokerNodes || 1;
    const avgThroughputMBps = (metrics.bytesInPerSec + metrics.bytesOutPerSec) / (1024 * 1024);

    if (brokerCount > 1 && avgThroughputMBps < 10) {
        const recommendedBrokers = Math.max(1, Math.ceil(brokerCount / 2));
        const savings = (brokerCount - recommendedBrokers) * 100;

        if (savings > 50) {
            recommendations.push({
                resourceId: cluster.ClusterArn,
                resourceType: 'MSK',
                actionType: 'RESIZE',
                estimatedMonthlySavings: savings,
                confidence: 'MEDIUM',
                reasoning: `MSK cluster has low throughput (${avgThroughputMBps.toFixed(2)} MB/s) with ${brokerCount} brokers. Consider reducing to ${recommendedBrokers} broker(s).`,
                autoExecutable: false,
                currentConfiguration: { brokerCount, throughputMBps: avgThroughputMBps },
                recommendedConfiguration: { brokerCount: recommendedBrokers },
                tags: {},
            });
        }
    }

    // Check for storage optimization (simplified - would need to get broker node group info separately)
    // MSK storage is managed, so this is a lower priority check
    if (metrics.messagesInPerSec < 100) {
        recommendations.push({
            resourceId: cluster.ClusterArn,
            resourceType: 'MSK',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // Storage optimization would require additional API calls
            confidence: 'LOW',
            reasoning: `MSK cluster has low message throughput (${metrics.messagesInPerSec.toFixed(2)} messages/sec). Consider reviewing storage and broker configuration.`,
            autoExecutable: false,
            currentConfiguration: { messagesPerSec: metrics.messagesInPerSec },
            recommendedConfiguration: { reviewStorageRequirements: true },
            tags: {},
        });
    }

    return recommendations;
}

