/**
 * DocumentDB Analyzer
 * 
 * Analyzes Amazon DocumentDB clusters for cost optimization opportunities
 */

import {
    DocDBClient,
    DescribeDBClustersCommand,
    DescribeDBInstancesCommand,
    type DBCluster,
    type DBInstance,
} from '@aws-sdk/client-docdb';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
const docdbClient = regionalClient(DocDBClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for DocumentDB
 */
export async function analyzeDocumentDB(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting DocumentDB analysis...');

    try {
        const clusters = await getAllDocumentDBClusters();
        logger.info(`Found ${clusters.length} DocumentDB clusters`);

        const recommendations: OptimizationRecommendation[] = [];

        // Parallelize analysis of all clusters
        const clusterAnalysisPromises = clusters
            .filter(cluster => cluster.DBClusterIdentifier)
            .map(async (cluster) => {
                try {
                    const [instances, metrics] = await Promise.all([
                        getClusterInstances(cluster.DBClusterIdentifier!),
                        getDocumentDBMetrics(cluster.DBClusterIdentifier!)
                    ]);
                    const rec = await analyzeDocumentDBCluster(cluster, instances, metrics);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing DocumentDB cluster ${cluster.DBClusterIdentifier}:`, error);
                    return [];
                }
            });

        const clusterResults = await Promise.allSettled(clusterAnalysisPromises);
        for (const result of clusterResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} DocumentDB recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('DocumentDB analysis failed:', error);
        return [];
    }
}

async function getAllDocumentDBClusters(): Promise<DBCluster[]> {
    const clusters: DBCluster[] = [];
    let marker: string | undefined;

    do {
        const command = new DescribeDBClustersCommand({ Marker: marker, MaxRecords: 100 });
        const response = await docdbClient.send(command);

        if (response.DBClusters) {
            for (const cluster of response.DBClusters) {
                clusters.push(cluster);
            }
        }

        marker = response.Marker;
    } while (marker);

    return clusters;
}

async function getClusterInstances(clusterIdentifier: string): Promise<DBInstance[]> {
    const instances: DBInstance[] = [];
    let marker: string | undefined;

    do {
        const command = new DescribeDBInstancesCommand({
            Filters: [
                {
                    Name: 'db-cluster-id',
                    Values: [clusterIdentifier],
                },
            ],
            Marker: marker,
            MaxRecords: 100,
        });
        const response = await docdbClient.send(command);

        if (response.DBInstances) {
            instances.push(...response.DBInstances);
        }

        marker = response.Marker;
    } while (marker);

    return instances;
}

async function getDocumentDBMetrics(clusterIdentifier: string): Promise<{
    cpuUtilization: number;
    connections: number;
    readLatency: number;
    writeLatency: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [cpuResponse, connectionsResponse, readLatencyResponse, writeLatencyResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DocDB',
                MetricName: 'CPUUtilization',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DocDB',
                MetricName: 'DatabaseConnections',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DocDB',
                MetricName: 'ReadLatency',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DocDB',
                MetricName: 'WriteLatency',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
        ]);

        const cpuDatapoints = cpuResponse.Datapoints || [];
        const connectionsDatapoints = connectionsResponse.Datapoints || [];
        const readLatencyDatapoints = readLatencyResponse.Datapoints || [];
        const writeLatencyDatapoints = writeLatencyResponse.Datapoints || [];

        const avgCpu = cpuDatapoints.length > 0
            ? cpuDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / cpuDatapoints.length
            : 0;

        const avgConnections = connectionsDatapoints.length > 0
            ? connectionsDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / connectionsDatapoints.length
            : 0;

        const avgReadLatency = readLatencyDatapoints.length > 0
            ? readLatencyDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / readLatencyDatapoints.length
            : 0;

        const avgWriteLatency = writeLatencyDatapoints.length > 0
            ? writeLatencyDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / writeLatencyDatapoints.length
            : 0;

        return {
            cpuUtilization: avgCpu,
            connections: avgConnections,
            readLatency: avgReadLatency,
            writeLatency: avgWriteLatency,
        };
    } catch (error) {
        logger.warn(`Could not fetch DocumentDB metrics for ${clusterIdentifier}:`, error);
        return { cpuUtilization: 0, connections: 0, readLatency: 0, writeLatency: 0 };
    }
}

async function analyzeDocumentDBCluster(
    cluster: DBCluster,
    instances: DBInstance[],
    metrics: { cpuUtilization: number; connections: number; readLatency: number; writeLatency: number }
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!cluster.DBClusterIdentifier) return recommendations;

    // Check for idle DocumentDB cluster
    if (metrics.cpuUtilization < 5 && metrics.connections < 1) {
        const instanceCount = instances.length || 1;
        const estimatedMonthlyCost = instanceCount * 150; // Approximate minimum DocumentDB cost

        recommendations.push({
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'DOCUMENTDB',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: estimatedMonthlyCost,
            confidence: 'HIGH',
            reasoning: `DocumentDB cluster appears idle (CPU: ${metrics.cpuUtilization.toFixed(1)}%, Connections: ${metrics.connections.toFixed(0)})`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        });
    }

    // Check for right-sizing opportunity
    if (metrics.cpuUtilization < 20 && instances.length > 0) {
        const instanceClass = instances[0]!.DBInstanceClass || '';
        const region = cluster.AvailabilityZones?.[0]?.slice(0, -1) || scanRegion();

        recommendations.push({
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'DOCUMENTDB',
            actionType: 'RESIZE',
            estimatedMonthlySavings: 50, // Approximate savings from downsizing
            confidence: 'MEDIUM',
            reasoning: `DocumentDB cluster has low CPU utilization (${metrics.cpuUtilization.toFixed(1)}%). Consider downsizing instance class.`,
            autoExecutable: false,
            currentConfiguration: { instanceClass, cpuUtilization: metrics.cpuUtilization },
            recommendedConfiguration: { downsizeInstanceClass: true },
            tags: {},
        });
    }

    // Check for storage optimization
    // Note: DocumentDB storage is managed at cluster level, not directly available in DBInstance
    // Use a simplified check based on instance count and CPU utilization
    const instanceCount = instances.length;
    if (instanceCount > 0 && metrics.cpuUtilization < 10) {
        recommendations.push({
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'DOCUMENTDB',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // Storage optimization would require additional API calls
            confidence: 'LOW',
            reasoning: `DocumentDB cluster has low CPU utilization (${metrics.cpuUtilization.toFixed(1)}%) with ${instanceCount} instance(s). Consider reviewing storage and instance configuration.`,
            autoExecutable: false,
            currentConfiguration: { instanceCount, cpuUtilization: metrics.cpuUtilization },
            recommendedConfiguration: { reviewStorageRequirements: true },
            tags: {},
        });
    }

    // Check for backup optimization
    if (cluster.BackupRetentionPeriod && cluster.BackupRetentionPeriod > 7) {
        // Estimate storage based on instance count (simplified)
        const estimatedStorageGB = instanceCount * 100; // Rough estimate: 100GB per instance
        const backupCost = estimatedStorageGB * 0.095 * (cluster.BackupRetentionPeriod - 7); // $0.095/GB-month for backups
        if (backupCost > 50) {
            recommendations.push({
                resourceId: cluster.DBClusterIdentifier,
                resourceType: 'DOCUMENTDB',
                actionType: 'MODIFY',
                estimatedMonthlySavings: backupCost * 0.3, // Assume 30% savings from reducing retention
                confidence: 'MEDIUM',
                reasoning: `DocumentDB cluster has long backup retention (${cluster.BackupRetentionPeriod} days). Consider reducing to 7 days unless compliance requires longer retention.`,
                autoExecutable: false,
                currentConfiguration: { backupRetentionDays: cluster.BackupRetentionPeriod },
                recommendedConfiguration: { backupRetentionDays: 7 },
                tags: {},
            });
        }
    }

    return recommendations;
}

