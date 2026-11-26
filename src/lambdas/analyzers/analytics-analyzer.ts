/**
 * Analytics Services Analyzer
 * 
 * Analyzes EMR, Glue, and Kinesis for cost optimization opportunities.
 * Athena work groups are left out because the scan does not call Athena.
 */

import {
    EMRClient,
    ListClustersCommand,
    DescribeClusterCommand,
    type ClusterSummary,
} from '@aws-sdk/client-emr';
import {
    GlueClient,
    GetDatabasesCommand,
    ListCrawlersCommand,
    GetCrawlerCommand,
    type Database,
    type Crawler,
} from '@aws-sdk/client-glue';
import {
    KinesisClient,
    ListStreamsCommand,
    DescribeStreamCommand,
    type StreamDescription,
} from '@aws-sdk/client-kinesis';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { getConfig } from '../../config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const emrClient = regionalClient(EMRClient);
const glueClient = regionalClient(GlueClient);
const kinesisClient = regionalClient(KinesisClient);
const cloudwatchClient = regionalClient(CloudWatchClient);


/**
 * Analyze EMR clusters
 */
async function analyzeEMRClusters(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const clusters = await getAllEMRClusters();
        logger.info(`Found ${clusters.length} EMR clusters`);

        for (const cluster of clusters) {
            if (!cluster.Id) continue;

            try {
                const rec = await analyzeEMRCluster(cluster);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing EMR cluster ${cluster.Id}:`, error);
            }
        }
    } catch (error) {
        logger.error('EMR analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze Glue databases and crawlers
 */
async function analyzeGlueResources(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const [databases, crawlers] = await Promise.all([
            getAllGlueDatabases(),
            getAllGlueCrawlers(),
        ]);

        logger.info(`Found ${databases.length} Glue databases and ${crawlers.length} Glue crawlers`);

        for (const database of databases) {
            try {
                const rec = await analyzeGlueDatabase(database);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Glue database ${database.Name}:`, error);
            }
        }

        for (const crawler of crawlers) {
            try {
                const rec = await analyzeGlueCrawler(crawler);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Glue crawler ${crawler.Name}:`, error);
            }
        }
    } catch (error) {
        logger.error('Glue analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze Kinesis streams
 */
async function analyzeKinesisStreams(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const streams = await getAllKinesisStreams();
        logger.info(`Found ${streams.length} Kinesis streams`);

        for (const stream of streams) {
            if (!stream.StreamName) continue;

            try {
                const metrics = await getKinesisMetrics(stream.StreamName);
                const rec = await analyzeKinesisStream(stream, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Kinesis stream ${stream.StreamName}:`, error);
            }
        }
    } catch (error) {
        logger.error('Kinesis analysis failed:', error);
    }

    return recommendations;
}

/**
 * Main analyzer function for all analytics services
 */
export async function analyzeAnalyticsServices(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting analytics services analysis (EMR, Glue, Kinesis)...');

    try {
        const [emrRecs, glueRecs, kinesisRecs] = await Promise.all([
            analyzeEMRClusters(),
            analyzeGlueResources(),
            analyzeKinesisStreams(),
        ]);

        const allRecommendations = [...emrRecs, ...glueRecs, ...kinesisRecs];
        logger.info(`Generated ${allRecommendations.length} analytics service recommendations`);

        return allRecommendations;
    } catch (error) {
        logger.error('Analytics services analysis failed:', error);
        return [];
    }
}

// EMR Helper Functions
async function getAllEMRClusters(): Promise<ClusterSummary[]> {
    const clusters: ClusterSummary[] = [];
    let marker: string | undefined;

    do {
        const command = new ListClustersCommand({ Marker: marker });
        const response = await emrClient.send(command);

        if (response.Clusters) {
            for (const cluster of response.Clusters) {
                if (cluster.Status?.State !== 'TERMINATED') {
                    clusters.push(cluster);
                }
            }
        }

        marker = response.Marker;
    } while (marker);

    return clusters;
}

async function analyzeEMRCluster(cluster: ClusterSummary): Promise<OptimizationRecommendation | null> {
    if (!cluster.Id) return null;

    // Check for long-running EMR clusters (should be terminated after job completion)
    if (cluster.Status?.State === 'RUNNING' && cluster.Status?.Timeline?.CreationDateTime) {
        const creationTime = cluster.Status.Timeline.CreationDateTime;
        const now = new Date();
        const hoursRunning = (now.getTime() - creationTime.getTime()) / (1000 * 60 * 60);

        if (hoursRunning > 24) {
            // Estimate cost based on instance count (simplified)
            const instanceCount = 3; // Default estimate
            const estimatedHourlyCost = instanceCount * 0.50; // Approximate EMR instance cost
            const estimatedMonthlyCost = estimatedHourlyCost * 730;

            return {
                resourceId: cluster.Id,
                resourceType: 'EMR',
                actionType: 'TERMINATE',
                estimatedMonthlySavings: estimatedMonthlyCost,
                confidence: 'HIGH',
                reasoning: `EMR cluster has been running for ${hoursRunning.toFixed(1)} hours. EMR clusters should be terminated after job completion to avoid unnecessary costs.`,
                autoExecutable: false,
                currentConfiguration: {},
                recommendedConfiguration: {},
                tags: {},
            };
        }
    }

    // Check for clusters in WAITING state (idle)
    if (cluster.Status?.State === 'WAITING') {
        return {
            resourceId: cluster.Id,
            resourceType: 'EMR',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 100, // Approximate cost for waiting cluster
            confidence: 'MEDIUM',
            reasoning: `EMR cluster is in WAITING state. Consider terminating if no jobs are scheduled.`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    return null;
}

// Glue Helper Functions
async function getAllGlueDatabases(): Promise<Database[]> {
    const databases: Database[] = [];
    let nextToken: string | undefined;

    do {
        const command = new GetDatabasesCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await glueClient.send(command);

        if (response.DatabaseList) {
            for (const db of response.DatabaseList) {
                databases.push(db);
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return databases;
}

async function getAllGlueCrawlers(): Promise<Crawler[]> {
    const crawlers: Crawler[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListCrawlersCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await glueClient.send(command);

        if (response.CrawlerNames) {
            for (const crawlerName of response.CrawlerNames) {
                try {
                    const getCommand = new GetCrawlerCommand({ Name: crawlerName });
                    const getResponse = await glueClient.send(getCommand);
                    if (getResponse.Crawler) {
                        crawlers.push(getResponse.Crawler);
                    }
                } catch (error) {
                    logger.warn(`Could not get details for Glue crawler ${crawlerName}:`, error);
                }
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return crawlers;
}

async function analyzeGlueDatabase(database: Database): Promise<OptimizationRecommendation | null> {
    if (!database.Name) return null;

    // Check for empty databases (simplified check - would need additional API call to get tables)
    // For now, we'll skip this check as it requires additional permissions
    return null;
}

async function analyzeGlueCrawler(crawler: Crawler): Promise<OptimizationRecommendation | null> {
    if (!crawler.Name) return null;

    // Check for crawlers that haven't run recently
    // Note: LastCrawl structure is complex, simplified check
    // In production, would need proper handling of LastCrawl.LastUpdateTime
    return null;

    return null;
}

// Kinesis Helper Functions
async function getAllKinesisStreams(): Promise<StreamDescription[]> {
    const streams: StreamDescription[] = [];
    let nextToken: string | undefined;

    do {
        const listCommand = new ListStreamsCommand({ NextToken: nextToken, Limit: 100 });
        const listResponse = await kinesisClient.send(listCommand);

        if (listResponse.StreamNames) {
            for (const streamName of listResponse.StreamNames) {
                try {
                    const describeCommand = new DescribeStreamCommand({ StreamName: streamName });
                    const describeResponse = await kinesisClient.send(describeCommand);

                    if (describeResponse.StreamDescription) {
                        streams.push(describeResponse.StreamDescription);
                    }
                } catch (error) {
                    logger.warn(`Could not describe Kinesis stream ${streamName}:`, error);
                }
            }
        }

        nextToken = listResponse.NextToken;
    } while (nextToken);

    return streams;
}

async function getKinesisMetrics(streamName: string): Promise<{
    incomingRecords: number;
    outgoingRecords: number;
    incomingBytes: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [incomingRecordsResponse, outgoingRecordsResponse, incomingBytesResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kinesis',
                MetricName: 'IncomingRecords',
                Dimensions: [{ Name: 'StreamName', Value: streamName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kinesis',
                MetricName: 'OutgoingRecords',
                Dimensions: [{ Name: 'StreamName', Value: streamName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Kinesis',
                MetricName: 'IncomingBytes',
                Dimensions: [{ Name: 'StreamName', Value: streamName }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Sum'],
            })),
        ]);

        const incomingRecordsDatapoints = incomingRecordsResponse.Datapoints || [];
        const outgoingRecordsDatapoints = outgoingRecordsResponse.Datapoints || [];
        const incomingBytesDatapoints = incomingBytesResponse.Datapoints || [];

        const totalIncomingRecords = incomingRecordsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalOutgoingRecords = outgoingRecordsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalIncomingBytes = incomingBytesDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

        return {
            incomingRecords: totalIncomingRecords,
            outgoingRecords: totalOutgoingRecords,
            incomingBytes: totalIncomingBytes,
        };
    } catch (error) {
        logger.warn(`Could not fetch Kinesis metrics for ${streamName}:`, error);
        return { incomingRecords: 0, outgoingRecords: 0, incomingBytes: 0 };
    }
}

async function analyzeKinesisStream(
    stream: StreamDescription,
    metrics: { incomingRecords: number; outgoingRecords: number; incomingBytes: number }
): Promise<OptimizationRecommendation | null> {
    if (!stream.StreamName) return null;

    // Check for unused stream
    if (metrics.incomingRecords === 0 && metrics.outgoingRecords === 0) {
        const shardCount = stream.Shards?.length || 1;
        const estimatedMonthlyCost = shardCount * 0.015 * 730; // $0.015 per shard-hour

        return {
            resourceId: stream.StreamName,
            resourceType: 'KINESIS',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: estimatedMonthlyCost,
            confidence: 'HIGH',
            reasoning: `Kinesis stream has no incoming or outgoing records. Stream with ${shardCount} shard(s) is incurring costs.`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    // Check for right-sizing opportunity (too many shards)
    const shardCount = stream.Shards?.length || 1;
    const recordsPerShardPerDay = metrics.incomingRecords / (shardCount * 7); // Average per shard per day

    if (shardCount > 1 && recordsPerShardPerDay < 1000) {
        const recommendedShards = Math.max(1, Math.ceil(shardCount / 2));
        const savings = (shardCount - recommendedShards) * 0.015 * 730;

        if (savings > 5) {
            return {
                resourceId: stream.StreamName,
                resourceType: 'KINESIS',
                actionType: 'RESIZE',
                estimatedMonthlySavings: savings,
                confidence: 'MEDIUM',
                reasoning: `Kinesis stream has ${shardCount} shards but low throughput (${recordsPerShardPerDay.toFixed(0)} records/shard/day). Consider reducing to ${recommendedShards} shard(s).`,
                autoExecutable: false,
                currentConfiguration: { shardCount },
                recommendedConfiguration: { shardCount: recommendedShards },
                tags: {},
            };
        }
    }

    return null;
}

