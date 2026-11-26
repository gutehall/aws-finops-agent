/**
 * Database Services Analyzer
 *
 * Analyzes Aurora and Neptune for cost optimization opportunities
 */

import {
    RDSClient,
    DescribeDBClustersCommand,
    type DBCluster,
} from '@aws-sdk/client-rds';
import {
    NeptuneClient,
    DescribeDBClustersCommand as NeptuneDescribeDBClustersCommand,
    type DBCluster as NeptuneDBCluster,
} from '@aws-sdk/client-neptune';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, getPricingService } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const rdsClient = regionalClient(RDSClient);
const neptuneClient = regionalClient(NeptuneClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = getPricingService();

/**
 * Analyze Aurora clusters
 */
async function analyzeAuroraClusters(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const clusters = await getAllAuroraClusters();
        logger.info(`Found ${clusters.length} Aurora clusters`);

        for (const cluster of clusters) {
            if (!cluster.DBClusterIdentifier) continue;

            try {
                const metrics = await getAuroraMetrics(cluster.DBClusterIdentifier);
                const rec = await analyzeAuroraCluster(cluster, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Aurora cluster ${cluster.DBClusterIdentifier}:`, error);
            }
        }
    } catch (error) {
        logger.error('Aurora analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze Neptune clusters
 */
async function analyzeNeptuneClusters(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const clusters = await getAllNeptuneClusters();
        logger.info(`Found ${clusters.length} Neptune clusters`);

        for (const cluster of clusters) {
            if (!cluster.DBClusterIdentifier) continue;

            try {
                const metrics = await getNeptuneMetrics(cluster.DBClusterIdentifier);
                const rec = await analyzeNeptuneCluster(cluster, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Neptune cluster ${cluster.DBClusterIdentifier}:`, error);
            }
        }
    } catch (error) {
        logger.error('Neptune analysis failed:', error);
    }

    return recommendations;
}

/**
 * Main analyzer function for all database services
 */
export async function analyzeDatabaseServices(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting database services analysis (Aurora, Neptune)...');

    try {
        const [auroraRecs, neptuneRecs] = await Promise.all([
            analyzeAuroraClusters(),
            analyzeNeptuneClusters(),
        ]);

        const allRecommendations = [...auroraRecs, ...neptuneRecs];
        logger.info(`Generated ${allRecommendations.length} database service recommendations`);

        return allRecommendations;
    } catch (error) {
        logger.error('Database services analysis failed:', error);
        return [];
    }
}

// Aurora Helper Functions
async function getAllAuroraClusters(): Promise<DBCluster[]> {
    const clusters: DBCluster[] = [];
    let marker: string | undefined;

    do {
        const command = new DescribeDBClustersCommand({ Marker: marker, MaxRecords: 100 });
        const response = await rdsClient.send(command);

        if (response.DBClusters) {
            for (const cluster of response.DBClusters) {
                if (cluster.Engine?.includes('aurora')) {
                    clusters.push(cluster);
                }
            }
        }

        marker = response.Marker;
    } while (marker);

    return clusters;
}

async function getAuroraMetrics(clusterIdentifier: string): Promise<{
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
                Namespace: 'AWS/RDS',
                MetricName: 'CPUUtilization',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/RDS',
                MetricName: 'DatabaseConnections',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/RDS',
                MetricName: 'ReadLatency',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/RDS',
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
        logger.warn(`Could not fetch Aurora metrics for ${clusterIdentifier}:`, error);
        return { cpuUtilization: 0, connections: 0, readLatency: 0, writeLatency: 0 };
    }
}

async function analyzeAuroraCluster(
    cluster: DBCluster,
    metrics: { cpuUtilization: number; connections: number; readLatency: number; writeLatency: number }
): Promise<OptimizationRecommendation | null> {
    if (!cluster.DBClusterIdentifier) return null;

    // Check for idle Aurora cluster
    if (metrics.cpuUtilization < 5 && metrics.connections < 1) {
        return {
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'AURORA',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 100, // Approximate minimum Aurora cost
            confidence: 'HIGH',
            reasoning: `Aurora cluster appears idle (CPU: ${metrics.cpuUtilization.toFixed(1)}%, Connections: ${metrics.connections.toFixed(0)})`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    // Check for right-sizing opportunity
    if (metrics.cpuUtilization < 20) {
        return {
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'AURORA',
            actionType: 'RESIZE',
            estimatedMonthlySavings: 50, // Approximate savings from downsizing
            confidence: 'MEDIUM',
            reasoning: `Aurora cluster has low CPU utilization (${metrics.cpuUtilization.toFixed(1)}%). Consider downsizing instance class.`,
            autoExecutable: false,
            currentConfiguration: { cpuUtilization: metrics.cpuUtilization },
            recommendedConfiguration: { downsizeInstanceClass: true },
            tags: {},
        };
    }

    // Check for serverless v2 recommendation
    if (cluster.EngineMode === 'provisioned' && metrics.cpuUtilization < 30) {
        return {
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'AURORA',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 30, // Approximate savings from serverless v2
            confidence: 'LOW',
            reasoning: `Aurora cluster with low utilization. Consider migrating to Aurora Serverless v2 for better cost efficiency.`,
            autoExecutable: false,
            currentConfiguration: { engineMode: 'provisioned' },
            recommendedConfiguration: { engineMode: 'serverless-v2' },
            tags: {},
        };
    }

    return null;
}

// Neptune Helper Functions
async function getAllNeptuneClusters(): Promise<NeptuneDBCluster[]> {
    const clusters: NeptuneDBCluster[] = [];
    let marker: string | undefined;

    do {
        const command = new NeptuneDescribeDBClustersCommand({ Marker: marker, MaxRecords: 100 });
        const response = await neptuneClient.send(command);

        if (response.DBClusters) {
            for (const cluster of response.DBClusters) {
                clusters.push(cluster);
            }
        }

        marker = response.Marker;
    } while (marker);

    return clusters;
}

async function getNeptuneMetrics(clusterIdentifier: string): Promise<{
    cpuUtilization: number;
    connections: number;
    queryLatency: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);

    try {
        const [cpuResponse, connectionsResponse, queryLatencyResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Neptune',
                MetricName: 'CPUUtilization',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Neptune',
                MetricName: 'DatabaseConnections',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Neptune',
                MetricName: 'SparqlQueryLatency',
                Dimensions: [{ Name: 'DBClusterIdentifier', Value: clusterIdentifier }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
        ]);

        const cpuDatapoints = cpuResponse.Datapoints || [];
        const connectionsDatapoints = connectionsResponse.Datapoints || [];
        const queryLatencyDatapoints = queryLatencyResponse.Datapoints || [];

        const avgCpu = cpuDatapoints.length > 0
            ? cpuDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / cpuDatapoints.length
            : 0;

        const avgConnections = connectionsDatapoints.length > 0
            ? connectionsDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / connectionsDatapoints.length
            : 0;

        const avgQueryLatency = queryLatencyDatapoints.length > 0
            ? queryLatencyDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / queryLatencyDatapoints.length
            : 0;

        return {
            cpuUtilization: avgCpu,
            connections: avgConnections,
            queryLatency: avgQueryLatency,
        };
    } catch (error) {
        logger.warn(`Could not fetch Neptune metrics for ${clusterIdentifier}:`, error);
        return { cpuUtilization: 0, connections: 0, queryLatency: 0 };
    }
}

async function analyzeNeptuneCluster(
    cluster: NeptuneDBCluster,
    metrics: { cpuUtilization: number; connections: number; queryLatency: number }
): Promise<OptimizationRecommendation | null> {
    if (!cluster.DBClusterIdentifier) return null;

    // Check for idle Neptune cluster
    if (metrics.cpuUtilization < 5 && metrics.connections < 1) {
        return {
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'NEPTUNE',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 200, // Approximate minimum Neptune cost
            confidence: 'HIGH',
            reasoning: `Neptune cluster appears idle (CPU: ${metrics.cpuUtilization.toFixed(1)}%, Connections: ${metrics.connections.toFixed(0)})`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    // Check for right-sizing opportunity
    if (metrics.cpuUtilization < 20) {
        return {
            resourceId: cluster.DBClusterIdentifier,
            resourceType: 'NEPTUNE',
            actionType: 'RESIZE',
            estimatedMonthlySavings: 100, // Approximate savings from downsizing
            confidence: 'MEDIUM',
            reasoning: `Neptune cluster has low CPU utilization (${metrics.cpuUtilization.toFixed(1)}%). Consider downsizing instance class.`,
            autoExecutable: false,
            currentConfiguration: { cpuUtilization: metrics.cpuUtilization },
            recommendedConfiguration: { downsizeInstanceClass: true },
            tags: {},
        };
    }

    return null;
}

