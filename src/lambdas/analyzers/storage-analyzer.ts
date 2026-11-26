/**
 * Storage Services Analyzer
 * 
 * Analyzes EFS, FSx, and Glacier for cost optimization opportunities
 */

import {
    EFSClient,
    DescribeFileSystemsCommand,
    type FileSystemDescription,
} from '@aws-sdk/client-efs';
import {
    FSxClient,
    DescribeFileSystemsCommand as FSxDescribeFileSystemsCommand,
    type FileSystem,
} from '@aws-sdk/client-fsx';
import {
    S3Client,
    ListBucketsCommand,
    GetBucketLocationCommand,
} from '@aws-sdk/client-s3';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, getPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';

const efsClient = regionalClient(EFSClient);
const fsxClient = regionalClient(FSxClient);
const s3Client = regionalClient(S3Client);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = getPricingService();

/**
 * Analyze EFS file systems
 */
async function analyzeEFSFileSystems(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const fileSystems = await getAllEFSFileSystems();
        logger.info(`Found ${fileSystems.length} EFS file systems`);

        for (const fs of fileSystems) {
            if (!fs.FileSystemId) continue;

            try {
                const metrics = await getEFSMetrics(fs.FileSystemId);
                const rec = await analyzeEFSFileSystem(fs, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing EFS ${fs.FileSystemId}:`, error);
            }
        }
    } catch (error) {
        logger.error('EFS analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze FSx file systems
 */
async function analyzeFSxFileSystems(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const fileSystems = await getAllFSxFileSystems();
        logger.info(`Found ${fileSystems.length} FSx file systems`);

        for (const fs of fileSystems) {
            if (!fs.FileSystemId) continue;

            try {
                const metrics = await getFSxMetrics(fs.FileSystemId);
                const rec = await analyzeFSxFileSystem(fs, metrics);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing FSx ${fs.FileSystemId}:`, error);
            }
        }
    } catch (error) {
        logger.error('FSx analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze Glacier vaults and S3 Glacier storage
 */
async function analyzeGlacierStorage(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        // Analyze S3 buckets with Glacier storage class
        const buckets = await getAllS3Buckets();
        logger.info(`Found ${buckets.length} S3 buckets to check for Glacier usage`);

        for (const bucket of buckets) {
            if (!bucket.Name) continue;

            try {
                const rec = await analyzeGlacierBucket(bucket.Name);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Glacier bucket ${bucket.Name}:`, error);
            }
        }
    } catch (error) {
        logger.error('Glacier analysis failed:', error);
    }

    return recommendations;
}

/**
 * Main analyzer function for all storage services
 */
export async function analyzeStorageServices(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting storage services analysis (EFS, FSx, Glacier)...');

    try {
        const [efsRecs, fsxRecs, glacierRecs] = await Promise.all([
            analyzeEFSFileSystems(),
            analyzeFSxFileSystems(),
            analyzeGlacierStorage(),
        ]);

        const allRecommendations = [...efsRecs, ...fsxRecs, ...glacierRecs];
        logger.info(`Generated ${allRecommendations.length} storage service recommendations`);

        return allRecommendations;
    } catch (error) {
        logger.error('Storage services analysis failed:', error);
        return [];
    }
}

// EFS Helper Functions
async function getAllEFSFileSystems(): Promise<FileSystemDescription[]> {
    const fileSystems: FileSystemDescription[] = [];
    let marker: string | undefined;

    do {
        const command = new DescribeFileSystemsCommand({ Marker: marker, MaxItems: 100 });
        const response = await efsClient.send(command);

        if (response.FileSystems) {
            for (const fs of response.FileSystems) {
                fileSystems.push(fs);
            }
        }

        marker = response.NextMarker;
    } while (marker);

    return fileSystems;
}

async function getEFSMetrics(fileSystemId: string): Promise<{
    sizeBytes: number;
    iops: number;
    throughputMBps: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days // 30 days

    try {
        const [sizeResponse, iopsResponse, throughputResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/EFS',
                MetricName: 'StorageBytes',
                Dimensions: [{ Name: 'FileSystemId', Value: fileSystemId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/EFS',
                MetricName: 'ClientConnections',
                Dimensions: [{ Name: 'FileSystemId', Value: fileSystemId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/EFS',
                MetricName: 'PercentIOLimit',
                Dimensions: [{ Name: 'FileSystemId', Value: fileSystemId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })),
        ]);

        const sizeDatapoints = sizeResponse.Datapoints || [];
        const iopsDatapoints = iopsResponse.Datapoints || [];
        const throughputDatapoints = throughputResponse.Datapoints || [];

        const avgSize = sizeDatapoints.length > 0
            ? sizeDatapoints[sizeDatapoints.length - 1]!.Average || 0
            : 0;

        const avgIops = iopsDatapoints.length > 0
            ? iopsDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / iopsDatapoints.length
            : 0;

        const avgThroughput = throughputDatapoints.length > 0
            ? throughputDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / throughputDatapoints.length
            : 0;

        return {
            sizeBytes: avgSize,
            iops: avgIops,
            throughputMBps: avgThroughput,
        };
    } catch (error) {
        logger.warn(`Could not fetch EFS metrics for ${fileSystemId}:`, error);
        return { sizeBytes: 0, iops: 0, throughputMBps: 0 };
    }
}

async function analyzeEFSFileSystem(
    fs: FileSystemDescription,
    metrics: { sizeBytes: number; iops: number; throughputMBps: number }
): Promise<OptimizationRecommendation | null> {
    if (!fs.FileSystemId) return null;

    const sizeGB = metrics.sizeBytes / (1024 * 1024 * 1024);
    const region = fs.AvailabilityZoneName?.slice(0, -1) || scanRegion();

    // Check for unused EFS (no connections)
    if (metrics.iops === 0 && sizeGB < 1) {
        return {
            resourceId: fs.FileSystemId,
            resourceType: 'EFS',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: sizeGB * 0.30, // EFS Standard pricing ~$0.30/GB-month
            priceSource: 'legacy-table',
            confidence: 'HIGH',
            reasoning: `EFS file system appears unused (no I/O activity, ${sizeGB.toFixed(2)} GB)`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    // Check for lifecycle policy recommendation
    if (sizeGB > 100 && !fs.LifeCycleState?.includes('transitioning')) {
        const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
        const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

        let standardPrice = 0.30; // Default EFS Standard price
        let iaPrice = 0.025; // Default EFS Infrequent Access price
        let priceSource: PriceSource = 'legacy-table';

        if (useDynamicPricing) {
            try {
                const standardQuote = await pricingService.quoteOnDemandPrice('AmazonEFS', 'Standard', region);
                const iaQuote = await pricingService.quoteOnDemandPrice('AmazonEFS', 'Infrequent Access', region);
                standardPrice = standardQuote.price || 0.30;
                iaPrice = iaQuote.price || 0.025;
                if (standardQuote.price && iaQuote.price) priceSource = combinedSource(standardQuote, iaQuote);
            } catch (error) {
                logger.warn('Failed to get dynamic EFS pricing, using defaults');
            }
        }

        const potentialSavings = sizeGB * (standardPrice - iaPrice) * 0.5; // Assume 50% can move to IA

        if (potentialSavings > 10) {
            return {
                resourceId: fs.FileSystemId,
                resourceType: 'EFS',
                actionType: 'MODIFY',
                estimatedMonthlySavings: potentialSavings,
                priceSource: priceSource,
                confidence: 'MEDIUM',
                reasoning: `Large EFS file system (${sizeGB.toFixed(2)} GB). Enable lifecycle management to automatically move infrequently accessed files to EFS-IA for cost savings.`,
                autoExecutable: false,
                currentConfiguration: { sizeGB, storageClass: 'Standard' },
                recommendedConfiguration: { enableLifecycleManagement: true, targetStorageClass: 'InfrequentAccess' },
                tags: {},
            };
        }
    }

    return null;
}

// FSx Helper Functions
async function getAllFSxFileSystems(): Promise<FileSystem[]> {
    const fileSystems: FileSystem[] = [];
    let nextToken: string | undefined;

    do {
        const command = new FSxDescribeFileSystemsCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await fsxClient.send(command);

        if (response.FileSystems) {
            for (const fs of response.FileSystems) {
                fileSystems.push(fs);
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return fileSystems;
}

async function getFSxMetrics(fileSystemId: string): Promise<{
    sizeBytes: number;
    iops: number;
    throughputMBps: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [sizeResponse, iopsResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/FSx',
                MetricName: 'StorageBytes',
                Dimensions: [{ Name: 'FileSystemId', Value: fileSystemId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/FSx',
                MetricName: 'DataReadBytes',
                Dimensions: [{ Name: 'FileSystemId', Value: fileSystemId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            })),
        ]);

        const sizeDatapoints = sizeResponse.Datapoints || [];
        const iopsDatapoints = iopsResponse.Datapoints || [];

        const avgSize = sizeDatapoints.length > 0
            ? sizeDatapoints[sizeDatapoints.length - 1]!.Average || 0
            : 0;

        const totalIO = iopsDatapoints.length > 0
            ? iopsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0)
            : 0;

        return {
            sizeBytes: avgSize,
            iops: totalIO / (30 * 24 * 60 * 60), // Average IOPS
            throughputMBps: totalIO / (1024 * 1024) / (30 * 24 * 60 * 60), // MB/s
        };
    } catch (error) {
        logger.warn(`Could not fetch FSx metrics for ${fileSystemId}:`, error);
        return { sizeBytes: 0, iops: 0, throughputMBps: 0 };
    }
}

async function analyzeFSxFileSystem(
    fs: FileSystem,
    metrics: { sizeBytes: number; iops: number; throughputMBps: number }
): Promise<OptimizationRecommendation | null> {
    if (!fs.FileSystemId) return null;

    const sizeGB = metrics.sizeBytes / (1024 * 1024 * 1024);
    const region = scanRegion();

    // Check for unused FSx
    if (metrics.iops === 0 && sizeGB < 1) {
        return {
            resourceId: fs.FileSystemId,
            resourceType: 'FSX',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: sizeGB * 0.20, // Approximate FSx pricing
            priceSource: 'legacy-table',
            confidence: 'HIGH',
            reasoning: `FSx file system appears unused (no I/O activity, ${sizeGB.toFixed(2)} GB)`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        };
    }

    // Check for right-sizing opportunities based on throughput
    if (fs.FileSystemType === 'LUSTRE' && metrics.throughputMBps < 100 && sizeGB > 1000) {
        return {
            resourceId: fs.FileSystemId,
            resourceType: 'FSX',
            actionType: 'RESIZE',
            estimatedMonthlySavings: sizeGB * 0.05, // Approximate savings from right-sizing
            priceSource: 'legacy-table',
            confidence: 'MEDIUM',
            reasoning: `FSx Lustre file system has low throughput (${metrics.throughputMBps.toFixed(2)} MB/s) for its size. Consider right-sizing to match actual usage.`,
            autoExecutable: false,
            currentConfiguration: { sizeGB, throughputMBps: metrics.throughputMBps },
            recommendedConfiguration: { optimizeForSize: true },
            tags: {},
        };
    }

    return null;
}

// Glacier Helper Functions
async function getAllS3Buckets() {
    const command = new ListBucketsCommand({});
    const response = await s3Client.send(command);
    return response.Buckets || [];
}

async function analyzeGlacierBucket(bucketName: string): Promise<OptimizationRecommendation | null> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        // Get Glacier storage metrics
        const glacierResponse = await cloudwatchClient.send(new GetMetricStatisticsCommand({
            Namespace: 'AWS/S3',
            MetricName: 'BucketSizeBytes',
            Dimensions: [
                { Name: 'BucketName', Value: bucketName },
                { Name: 'StorageType', Value: 'GlacierStorage' },
            ],
            StartTime: startTime,
            EndTime: endTime,
            Period: 86400,
            Statistics: ['Average'],
        }));

        const datapoints = glacierResponse.Datapoints || [];
        if (datapoints.length === 0) return null;

        const sizeBytes = datapoints[datapoints.length - 1]!.Average || 0;
        const sizeGB = sizeBytes / (1024 * 1024 * 1024);

        if (sizeGB > 100) {
            // Check if data should be moved to Deep Archive for long-term storage
            const locationResponse = await s3Client.send(
                new GetBucketLocationCommand({ Bucket: bucketName })
            );
            const region = locationResponse.LocationConstraint || 'us-east-1';

            const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
            const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

            let glacierPrice = 0.0036; // Default Glacier Flexible Retrieval
            let deepArchivePrice = 0.00099; // Default Glacier Deep Archive
            let priceSource: PriceSource = 'legacy-table';

            if (useDynamicPricing) {
                try {
                    const glacierQuote = await pricingService.quoteOnDemandPrice('AmazonS3', 'Glacier Flexible Retrieval', region);
                    const deepArchiveQuote = await pricingService.quoteOnDemandPrice('AmazonS3', 'Glacier Deep Archive', region);
                    glacierPrice = glacierQuote.price || 0.0036;
                    deepArchivePrice = deepArchiveQuote.price || 0.00099;
                    if (glacierQuote.price && deepArchiveQuote.price) priceSource = combinedSource(glacierQuote, deepArchiveQuote);
                } catch (error) {
                    logger.warn('Failed to get dynamic Glacier pricing, using defaults');
                }
            }

            const potentialSavings = sizeGB * (glacierPrice - deepArchivePrice);

            if (potentialSavings > 5) {
                return {
                    resourceId: bucketName,
                    resourceType: 'GLACIER',
                    actionType: 'MODIFY',
                    estimatedMonthlySavings: potentialSavings,
                    priceSource,
                    confidence: 'MEDIUM',
                    reasoning: `Large Glacier storage (${sizeGB.toFixed(2)} GB). Consider moving rarely accessed data to Glacier Deep Archive for additional cost savings.`,
                    autoExecutable: false,
                    currentConfiguration: { storageClass: 'Glacier', sizeGB },
                    recommendedConfiguration: { storageClass: 'Glacier Deep Archive' },
                    tags: {},
                };
            }
        }
    } catch (error) {
        // Bucket may not have Glacier storage or metrics may not be available
        return null;
    }

    return null;
}

