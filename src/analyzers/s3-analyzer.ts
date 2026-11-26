/**
 * S3 Analyzer
 * 
 * Analyzes S3 buckets for cost optimization opportunities
 */

import {
  S3Client,
  ListBucketsCommand,
  GetBucketLocationCommand,
  GetBucketTaggingCommand,
  GetBucketVersioningCommand,
  GetBucketLifecycleConfigurationCommand,
  GetBucketIntelligentTieringConfigurationCommand,
  GetBucketReplicationCommand,
  GetBucketAccelerateConfigurationCommand,
} from '@aws-sdk/client-s3';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import {
  CloudFrontClient,
  ListDistributionsCommand,
} from '@aws-sdk/client-cloudfront';
import {
  CostExplorerClient,
  GetCostAndUsageCommand,
} from '@aws-sdk/client-cost-explorer';
import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type WasteDetectionResult,
  type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote } from '../services/aws-pricing-service.js';
import { logger } from '../utils/logger.js';
import { getConfig } from '../config.js';
import { globalClient, regionalClient, scanRegion } from '../aws/scan-scope.js';
import { GLOBAL, recordIdentity } from '../identity.js';

const s3Client = regionalClient(S3Client);
const cloudwatchClient = regionalClient(CloudWatchClient);
const cloudfrontClient = globalClient(CloudFrontClient); // CloudFront is global
const costExplorerClient = globalClient(CostExplorerClient); // Cost Explorer requires us-east-1
const pricingService = new AWSPricingService();

// Legacy S3 pricing per GB/month (Standard storage) - fallback only
const LEGACY_S3_PRICING = {
  standard: 0.023, // First 50 TB
  standardIA: 0.0125, // Infrequent Access
  glacierInstantRetrieval: 0.004,
  glacier: 0.0036,
  glacierDeepArchive: 0.00099,
};

// S3 Data Transfer Pricing
const S3_DATA_TRANSFER_PRICING = {
  internetEgress: 0.09, // Per GB to internet (first 10TB)
  crossRegionTransfer: 0.02, // Per GB for cross-region transfer
  cloudFrontEgress: 0.085, // CloudFront to internet (first 10TB)
  transferAcceleration: 0.04, // Additional cost per GB (varies by region)
};

// Thresholds for data transfer recommendations
const DATA_TRANSFER_THRESHOLDS = {
  highEgressGB: 100, // GB/month - recommend CloudFront
  highUploadGB: 50, // GB/month - consider Transfer Acceleration
  highReplicationGB: 100, // GB/month - review replication costs
};

export class S3Analyzer implements ServiceAnalyzer {
  serviceName = 'S3';
  version = '1.0.0';
  enabled = true;
  priority = 3;

  /**
   * Get S3 storage pricing with dynamic pricing support
   */
  private async getS3StoragePricing(storageClass: string, region: string): Promise<PriceQuote> {
    const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

    if (useDynamicPricing) {
      try {
        // Map storage class to pricing filter
        const storageTypeMap: Record<string, string> = {
          'standard': 'Standard',
          'standardIA': 'Standard - Infrequent Access',
          'glacierInstantRetrieval': 'Glacier Instant Retrieval',
          'glacier': 'Glacier Flexible Retrieval',
          'glacierDeepArchive': 'Glacier Deep Archive',
        };

        const storageType = storageTypeMap[storageClass] || 'Standard';
        const quote = await pricingService.quoteOnDemandPrice('AmazonS3', storageType, region);
        const price = quote.price;
        logger.info(`✓ Dynamic S3 pricing: ${storageClass} in ${region} = $${price.toFixed(4)}/GB-month`);
        return quote;
      } catch (error) {
        logger.warn(`Failed to fetch dynamic S3 pricing, using legacy: ${String(error)}`);
        return legacyPrice(LEGACY_S3_PRICING[storageClass as keyof typeof LEGACY_S3_PRICING] || LEGACY_S3_PRICING.standard);
      }
    }

    return legacyPrice(LEGACY_S3_PRICING[storageClass as keyof typeof LEGACY_S3_PRICING] || LEGACY_S3_PRICING.standard);
  }

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('🪣 Analyzing S3 buckets...');
    const startTime = Date.now();

    try {
      const buckets = await this.getAllBuckets();
      logger.info(`Found ${buckets.length} S3 buckets`);

      const recommendations: RightSizingRecommendation[] = [];
      const wasteDetected: WasteDetectionResult[] = [];
      let totalCost = 0;

      for (const bucket of buckets) {
        if (!bucket.Name) continue;

        try {
          const bucketInfo = await this.analyzeBucket(bucket.Name);
          totalCost += bucketInfo.estimatedCost;

          if (bucketInfo.waste) {
            wasteDetected.push(bucketInfo.waste);
          }

          if (bucketInfo.recommendation) {
            recommendations.push(bucketInfo.recommendation);
          }

          // Add data transfer recommendations
          if (bucketInfo.dataTransferRecommendations && bucketInfo.dataTransferRecommendations.length > 0) {
            recommendations.push(...bucketInfo.dataTransferRecommendations);
          }
        } catch (error) {
          const reason = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
          logger.warn(`Skipping bucket ${bucket.Name} (${reason})`);
        }
      }

      const analysisTime = Date.now() - startTime;

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: buckets.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected,
        metrics: {
          idleResources: wasteDetected.filter(w => w.wasteType === 'unused').length,
        },
        analysisTime,
      };
    } catch (error) {
      logger.error('Error analyzing S3:', error);
      return {
        serviceName: this.serviceName,
        analyzed: false,
        resourceCount: 0,
        totalMonthlyCost: 0,
        recommendations: [],
        wasteDetected: [],
        metrics: {},
        analysisTime: Date.now() - startTime,
        error: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  async detectWaste(): Promise<WasteDetectionResult[]> {
    const buckets = await this.getAllBuckets();
    const wasteResults: WasteDetectionResult[] = [];

    for (const bucket of buckets) {
      if (!bucket.Name) continue;

      try {
        const bucketInfo = await this.analyzeBucket(bucket.Name);
        if (bucketInfo.waste) {
          wasteResults.push(bucketInfo.waste);
        }
      } catch (error) {
        const reason = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
        logger.warn(`Skipping bucket ${bucket.Name} during waste detection (${reason})`);
      }
    }

    return wasteResults;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    const buckets = await this.getAllBuckets();
    const recommendations: RightSizingRecommendation[] = [];

    for (const bucket of buckets) {
      if (!bucket.Name) continue;

      try {
        const bucketInfo = await this.analyzeBucket(bucket.Name);
        if (bucketInfo.recommendation) {
          recommendations.push(bucketInfo.recommendation);
        }
        // Add data transfer recommendations
        if (bucketInfo.dataTransferRecommendations && bucketInfo.dataTransferRecommendations.length > 0) {
          recommendations.push(...bucketInfo.dataTransferRecommendations);
        }
      } catch (error) {
        const reason = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
        logger.warn(`Skipping bucket ${bucket.Name} during recommendations (${reason})`);
      }
    }

    return recommendations;
  }

  private async getAllBuckets(): Promise<{ Name?: string; CreationDate?: Date }[]> {
    const buckets: { Name?: string; CreationDate?: Date }[] = [];
    let continuationToken: string | undefined;

    do {
      const command = new ListBucketsCommand(
        continuationToken ? { ContinuationToken: continuationToken } : {}
      );
      const response = await s3Client.send(command);
      if (response.Buckets) {
        buckets.push(...response.Buckets);
      }
      continuationToken = response.ContinuationToken;
    } while (continuationToken);

    return buckets;
  }

  private async analyzeBucket(bucketName: string): Promise<{
    estimatedCost: number;
    waste: WasteDetectionResult | null;
    recommendation: RightSizingRecommendation | null;
    dataTransferRecommendations: RightSizingRecommendation[];
  }> {
    // Get bucket location/region
    let bucketRegion = scanRegion();
    try {
      const locationResponse = await s3Client.send(
        new GetBucketLocationCommand({ Bucket: bucketName })
      );
      bucketRegion = locationResponse.LocationConstraint || 'us-east-1';
      // ListBuckets carries no tags: record the bucket's region; tags come from the join fallback.
      recordIdentity({ id: bucketName, region: bucketRegion });
    } catch (error) {
      // Use default region if unable to determine
      recordIdentity({ id: bucketName, region: GLOBAL });
    }

    // Get bucket metrics
    const metrics = await this.getBucketMetrics(bucketName);
    const sizeGB = metrics.bucketSizeBytes / (1024 * 1024 * 1024);

    // Get dynamic pricing for S3 Standard storage
    const standardQuote = await this.getS3StoragePricing('standard', bucketRegion);
    const standardPrice = standardQuote.price;
    const estimatedCost = sizeGB * standardPrice;

    // Check for lifecycle policies
    let hasLifecyclePolicy = false;
    try {
      await s3Client.send(
        new GetBucketLifecycleConfigurationCommand({ Bucket: bucketName })
      );
      hasLifecyclePolicy = true;
    } catch (error) {
      // No lifecycle policy configured
    }

    // Check for versioning
    let hasVersioning = false;
    try {
      const versioningResponse = await s3Client.send(
        new GetBucketVersioningCommand({ Bucket: bucketName })
      );
      hasVersioning = versioningResponse.Status === 'Enabled';
    } catch (error) {
      // Error getting versioning status
    }

    // === NEW: Data Transfer Analysis ===
    let dataTransferRecommendations: RightSizingRecommendation[] = [];
    try {
      // Get data transfer metrics
      const transferMetrics = await this.getDataTransferMetrics(bucketName);

      // Check CloudFront usage
      const cloudFrontUsage = await this.checkCloudFrontUsage(bucketName);

      // Check replication configuration
      const replicationConfig = await this.checkReplicationConfig(bucketName);

      // Check Transfer Acceleration
      const hasTransferAcceleration = await this.checkTransferAcceleration(bucketName);

      // Generate data transfer recommendations
      dataTransferRecommendations = await this.generateDataTransferRecommendations(
        bucketName,
        bucketRegion,
        transferMetrics,
        cloudFrontUsage,
        replicationConfig,
        hasTransferAcceleration
      );
    } catch (error) {
      logger.warn(`Error analyzing data transfer for bucket ${bucketName}:`, error);
    }
    // === END: Data Transfer Analysis ===

    // Detect waste
    let waste: WasteDetectionResult | null = null;

    // Empty or nearly empty buckets
    if (metrics.numberOfObjects === 0) {
      waste = {
        resourceId: bucketName,
        resourceType: 'S3 Bucket',
        wasteType: 'unused',
        severity: 'low',
        estimatedMonthlyCost: 0,
        description: 'Empty S3 bucket with no objects',
        recommendation: 'Delete bucket if no longer needed',
        autoRemediable: true,
      };
    }
    // Buckets with versioning but no lifecycle policy
    else if (hasVersioning && !hasLifecyclePolicy && sizeGB > 10) {
      waste = {
        resourceId: bucketName,
        resourceType: 'S3 Bucket',
        wasteType: 'unused',
        severity: 'medium',
        estimatedMonthlyCost: estimatedCost * 0.3, // Estimate 30% is old versions
        priceSource: standardQuote.source,
        description: 'Versioning enabled without lifecycle policy to clean up old versions',
        recommendation: 'Add lifecycle policy to expire old versions after 30-90 days',
        autoRemediable: false,
      };
    }

    // Generate recommendation
    let recommendation: RightSizingRecommendation | null = null;

    // Recommend lifecycle policy for large buckets
    if (!hasLifecyclePolicy && sizeGB > 50) {
      const tierQuote = await this.getS3StoragePricing('standardIA', bucketRegion);
      const intelligentTieringPrice = tierQuote.price;
      const potentialSavings = sizeGB * (standardPrice - intelligentTieringPrice);

      recommendation = {
        resourceId: bucketName,
        resourceType: 'S3 Bucket',
        currentConfiguration: 'S3 Standard',
        recommendedConfiguration: 'S3 Intelligent-Tiering',
        estimatedMonthlySavings: potentialSavings,
        priceSource: combinedSource(standardQuote, tierQuote),
        confidence: 'medium',
        reasoning: `Large bucket (${sizeGB.toFixed(1)} GB) without lifecycle policy. Enable Intelligent-Tiering to automatically move infrequently accessed data to cheaper storage.`,
        metrics: {
          sizeGB: sizeGB,
          numberOfObjects: metrics.numberOfObjects,
        },
      };
    }
    // Recommend Standard-IA for infrequently accessed data
    else if (metrics.requestsPerDay < 10 && sizeGB > 5) {
      const tierQuote = await this.getS3StoragePricing('standardIA', bucketRegion);
      const standardIAPrice = tierQuote.price;
      const savingsPerGB = standardPrice - standardIAPrice;
      const potentialSavings = sizeGB * savingsPerGB;

      recommendation = {
        resourceId: bucketName,
        resourceType: 'S3 Bucket',
        currentConfiguration: 'S3 Standard',
        recommendedConfiguration: 'S3 Standard-IA',
        estimatedMonthlySavings: potentialSavings,
        priceSource: combinedSource(standardQuote, tierQuote),
        confidence: 'high',
        reasoning: `Low access frequency (${metrics.requestsPerDay} requests/day). Consider Standard-IA for ${(savingsPerGB / standardPrice * 100).toFixed(0)}% cost savings.`,
        metrics: {
          requestsPerDay: metrics.requestsPerDay,
          sizeGB: sizeGB,
        },
      };
    }

    return {
      estimatedCost,
      waste,
      recommendation,
      dataTransferRecommendations,
    };
  }

  private async getBucketMetrics(bucketName: string): Promise<{
    bucketSizeBytes: number;
    numberOfObjects: number;
    requestsPerDay: number;
  }> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000);

    try {
      // Get bucket size
      const sizeCommand = new GetMetricStatisticsCommand({
        Namespace: 'AWS/S3',
        MetricName: 'BucketSizeBytes',
        Dimensions: [
          { Name: 'BucketName', Value: bucketName },
          { Name: 'StorageType', Value: 'StandardStorage' },
        ],
        StartTime: startTime,
        EndTime: endTime,
        Period: 86400, // 1 day
        Statistics: ['Average'],
      });

      const sizeResponse = await cloudwatchClient.send(sizeCommand);
      const sizeDatapoints = sizeResponse.Datapoints || [];
      const bucketSizeBytes = sizeDatapoints.length > 0
        ? sizeDatapoints[sizeDatapoints.length - 1]!.Average || 0
        : 0;

      // Get number of objects
      const objectsCommand = new GetMetricStatisticsCommand({
        Namespace: 'AWS/S3',
        MetricName: 'NumberOfObjects',
        Dimensions: [
          { Name: 'BucketName', Value: bucketName },
          { Name: 'StorageType', Value: 'AllStorageTypes' },
        ],
        StartTime: startTime,
        EndTime: endTime,
        Period: 86400,
        Statistics: ['Average'],
      });

      const objectsResponse = await cloudwatchClient.send(objectsCommand);
      const objectsDatapoints = objectsResponse.Datapoints || [];
      const numberOfObjects = objectsDatapoints.length > 0
        ? objectsDatapoints[objectsDatapoints.length - 1]!.Average || 0
        : 0;

      // Get request metrics
      const requestsCommand = new GetMetricStatisticsCommand({
        Namespace: 'AWS/S3',
        MetricName: 'AllRequests',
        Dimensions: [
          { Name: 'BucketName', Value: bucketName },
        ],
        StartTime: startTime,
        EndTime: endTime,
        Period: 86400,
        Statistics: ['Sum'],
      });

      const requestsResponse = await cloudwatchClient.send(requestsCommand);
      const requestsDatapoints = requestsResponse.Datapoints || [];
      const totalRequests = requestsDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
      const requestsPerDay = requestsDatapoints.length > 0 ? totalRequests / requestsDatapoints.length : 0;

      return {
        bucketSizeBytes,
        numberOfObjects,
        requestsPerDay,
      };
    } catch (error) {
      logger.warn(`Could not fetch metrics for bucket ${bucketName}:`, error);
      return {
        bucketSizeBytes: 0,
        numberOfObjects: 0,
        requestsPerDay: 0,
      };
    }
  }

  /**
   * Get data transfer metrics for a bucket (BytesDownloaded and BytesUploaded)
   */
  private async getDataTransferMetrics(bucketName: string): Promise<{
    bytesDownloadedTotal: number;
    bytesUploadedTotal: number;
    bytesDownloadedPerDay: number;
    bytesUploadedPerDay: number;
  }> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 30 * 24 * 60 * 60 * 1000); // Last 30 days

    try {
      // Get BytesDownloaded (egress)
      const downloadCommand = new GetMetricStatisticsCommand({
        Namespace: 'AWS/S3',
        MetricName: 'BytesDownloaded',
        Dimensions: [
          { Name: 'BucketName', Value: bucketName },
        ],
        StartTime: startTime,
        EndTime: endTime,
        Period: 86400, // 1 day
        Statistics: ['Sum'],
      });

      const downloadResponse = await cloudwatchClient.send(downloadCommand);
      const downloadDatapoints = downloadResponse.Datapoints || [];
      const bytesDownloadedTotal = downloadDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
      const bytesDownloadedPerDay = downloadDatapoints.length > 0 ? bytesDownloadedTotal / downloadDatapoints.length : 0;

      // Get BytesUploaded (ingress)
      const uploadCommand = new GetMetricStatisticsCommand({
        Namespace: 'AWS/S3',
        MetricName: 'BytesUploaded',
        Dimensions: [
          { Name: 'BucketName', Value: bucketName },
        ],
        StartTime: startTime,
        EndTime: endTime,
        Period: 86400,
        Statistics: ['Sum'],
      });

      const uploadResponse = await cloudwatchClient.send(uploadCommand);
      const uploadDatapoints = uploadResponse.Datapoints || [];
      const bytesUploadedTotal = uploadDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
      const bytesUploadedPerDay = uploadDatapoints.length > 0 ? bytesUploadedTotal / uploadDatapoints.length : 0;

      return {
        bytesDownloadedTotal,
        bytesUploadedTotal,
        bytesDownloadedPerDay,
        bytesUploadedPerDay,
      };
    } catch (error) {
      logger.warn(`Could not fetch data transfer metrics for bucket ${bucketName}:`, error);
      return {
        bytesDownloadedTotal: 0,
        bytesUploadedTotal: 0,
        bytesDownloadedPerDay: 0,
        bytesUploadedPerDay: 0,
      };
    }
  }

  /**
   * Check if bucket is used as a CloudFront origin
   */
  private async checkCloudFrontUsage(bucketName: string): Promise<{
    isCloudFrontOrigin: boolean;
    distributionIds: string[];
  }> {
    try {
      const distributions: string[] = [];
      let marker: string | undefined;

      do {
        const command = new ListDistributionsCommand({
          Marker: marker,
          MaxItems: 100,
        });

        const response = await cloudfrontClient.send(command);

        if (response.DistributionList?.Items) {
          for (const dist of response.DistributionList.Items) {
            // Check if any origin matches this bucket
            const origins = (dist as any).Origins?.Items || [];
            for (const origin of origins) {
              const domainName = origin.DomainName || '';
              // Match bucket name in S3 origin domain
              if (domainName.includes(bucketName)) {
                distributions.push(dist.Id || '');
                break;
              }
            }
          }
        }

        marker = response.DistributionList?.NextMarker;
      } while (marker);

      return {
        isCloudFrontOrigin: distributions.length > 0,
        distributionIds: distributions,
      };
    } catch (error) {
      logger.warn(`Could not check CloudFront usage for bucket ${bucketName}:`, error);
      return {
        isCloudFrontOrigin: false,
        distributionIds: [],
      };
    }
  }

  /**
   * Check bucket replication configuration
   */
  private async checkReplicationConfig(bucketName: string): Promise<{
    hasReplication: boolean;
    isCrossRegion: boolean;
    destinationRegions: string[];
  }> {
    try {
      const command = new GetBucketReplicationCommand({ Bucket: bucketName });
      const response = await s3Client.send(command);

      if (!response.ReplicationConfiguration?.Rules || response.ReplicationConfiguration.Rules.length === 0) {
        return {
          hasReplication: false,
          isCrossRegion: false,
          destinationRegions: [],
        };
      }

      const destinationRegions: string[] = [];
      let isCrossRegion = false;

      // Get bucket's own region for comparison
      let bucketRegion = 'us-east-1';
      try {
        const locationResponse = await s3Client.send(
          new GetBucketLocationCommand({ Bucket: bucketName })
        );
        bucketRegion = locationResponse.LocationConstraint || 'us-east-1';
      } catch (error) {
        // Use default
      }

      for (const rule of response.ReplicationConfiguration.Rules) {
        if (rule.Status === 'Enabled' && rule.Destination?.Bucket) {
          // Extract region from destination bucket ARN
          const destBucketArn = rule.Destination.Bucket;
          const destRegionMatch = destBucketArn.match(/arn:aws:s3:::([^:]+)/);

          if (destRegionMatch) {
            // Check if destination is in different region
            // Note: We'd need to query the destination bucket's region
            // For simplicity, assume cross-region if replication exists
            destinationRegions.push('cross-region');
            isCrossRegion = true;
          }
        }
      }

      return {
        hasReplication: true,
        isCrossRegion,
        destinationRegions,
      };
    } catch (error) {
      // No replication configured or error
      return {
        hasReplication: false,
        isCrossRegion: false,
        destinationRegions: [],
      };
    }
  }

  /**
   * Check if Transfer Acceleration is enabled
   */
  private async checkTransferAcceleration(bucketName: string): Promise<boolean> {
    try {
      const command = new GetBucketAccelerateConfigurationCommand({ Bucket: bucketName });
      const response = await s3Client.send(command);
      return response.Status === 'Enabled';
    } catch (error) {
      // Not enabled or error
      return false;
    }
  }

  /**
   * Analyze data transfer costs from Cost Explorer (approximate, bucket-level may not be available)
   */
  private async analyzeDataTransferCosts(bucketName: string, region: string): Promise<number> {
    try {
      const endDate = new Date();
      const startDate = new Date(endDate.getTime() - 30 * 24 * 60 * 60 * 1000);

      const command = new GetCostAndUsageCommand({
        TimePeriod: {
          Start: startDate.toISOString().split('T')[0],
          End: endDate.toISOString().split('T')[0],
        },
        Granularity: 'MONTHLY',
        Metrics: ['UnblendedCost'],
        Filter: {
          And: [
            {
              Dimensions: {
                Key: 'SERVICE',
                Values: ['Amazon Simple Storage Service'],
              },
            },
            {
              Dimensions: {
                Key: 'USAGE_TYPE_GROUP',
                Values: ['S3: Data Transfer - Internet (Out)', 'S3: Data Transfer'],
              },
            },
          ],
        },
      });

      const response = await costExplorerClient.send(command);

      if (response.ResultsByTime && response.ResultsByTime.length > 0) {
        const total = response.ResultsByTime[0]!.Total;
        if (total && total.UnblendedCost) {
          return parseFloat(total.UnblendedCost.Amount || '0');
        }
      }

      return 0;
    } catch (error) {
      logger.warn(`Could not fetch data transfer costs for bucket ${bucketName}:`, error);
      return 0;
    }
  }

  /**
   * Generate data transfer recommendations based on analysis
   */
  private async generateDataTransferRecommendations(
    bucketName: string,
    bucketRegion: string,
    transferMetrics: {
      bytesDownloadedTotal: number;
      bytesUploadedTotal: number;
      bytesDownloadedPerDay: number;
      bytesUploadedPerDay: number;
    },
    cloudFrontUsage: {
      isCloudFrontOrigin: boolean;
      distributionIds: string[];
    },
    replicationConfig: {
      hasReplication: boolean;
      isCrossRegion: boolean;
      destinationRegions: string[];
    },
    hasTransferAcceleration: boolean
  ): Promise<RightSizingRecommendation[]> {
    const recommendations: RightSizingRecommendation[] = [];

    // Convert bytes to GB
    const downloadedGB = transferMetrics.bytesDownloadedTotal / (1024 * 1024 * 1024);
    const uploadedGB = transferMetrics.bytesUploadedTotal / (1024 * 1024 * 1024);
    const monthlyDownloadedGB = (transferMetrics.bytesDownloadedPerDay * 30) / (1024 * 1024 * 1024);
    const monthlyUploadedGB = (transferMetrics.bytesUploadedPerDay * 30) / (1024 * 1024 * 1024);

    // 1. CloudFront Integration Recommendation
    if (monthlyDownloadedGB >= DATA_TRANSFER_THRESHOLDS.highEgressGB && !cloudFrontUsage.isCloudFrontOrigin) {
      const currentEgressCost = monthlyDownloadedGB * S3_DATA_TRANSFER_PRICING.internetEgress;
      const cloudFrontCost = monthlyDownloadedGB * S3_DATA_TRANSFER_PRICING.cloudFrontEgress;
      const savings = currentEgressCost - cloudFrontCost;

      recommendations.push({
        resourceId: bucketName,
        resourceType: 'S3 Bucket - Data Transfer',
        currentConfiguration: `Direct S3 egress: ${monthlyDownloadedGB.toFixed(1)} GB/month`,
        recommendedConfiguration: 'Use CloudFront distribution',
        estimatedMonthlySavings: savings,
        priceSource: 'legacy-table',
        confidence: 'high',
        reasoning: `High egress traffic detected (${monthlyDownloadedGB.toFixed(1)} GB/month, ~$${currentEgressCost.toFixed(2)}). Use CloudFront to reduce costs—S3 to CloudFront transfer is free, and CloudFront egress is cheaper. Estimated savings: $${savings.toFixed(2)}/month.`,
        metrics: {
          downloadedGB: monthlyDownloadedGB,
          currentEgressCost,
          cloudFrontCost,
        },
      });
    }

    // 2. Transfer Acceleration Recommendation
    if (monthlyUploadedGB >= DATA_TRANSFER_THRESHOLDS.highUploadGB && !hasTransferAcceleration) {
      recommendations.push({
        resourceId: bucketName,
        resourceType: 'S3 Bucket - Data Transfer',
        currentConfiguration: `Standard uploads: ${monthlyUploadedGB.toFixed(1)} GB/month`,
        recommendedConfiguration: 'Enable S3 Transfer Acceleration',
        estimatedMonthlySavings: 0, // Performance benefit, not direct cost savings
        confidence: 'medium',
        reasoning: `High upload volume detected (${monthlyUploadedGB.toFixed(1)} GB/month). Enable Transfer Acceleration for faster uploads from distant locations. Note: Adds $0.04-0.08/GB but improves performance and reliability.`,
        metrics: {
          uploadedGB: monthlyUploadedGB,
        },
      });
    }

    // 3. Cross-Region Replication Cost Awareness
    if (replicationConfig.hasReplication && replicationConfig.isCrossRegion) {
      const estimatedReplicationCost = monthlyDownloadedGB * S3_DATA_TRANSFER_PRICING.crossRegionTransfer;

      if (estimatedReplicationCost > 10) { // Only flag if significant cost
        recommendations.push({
          resourceId: bucketName,
          resourceType: 'S3 Bucket - Data Transfer',
          currentConfiguration: `Cross-region replication enabled`,
          recommendedConfiguration: 'Review replication necessity',
          estimatedMonthlySavings: estimatedReplicationCost * 0.5, // Assume 50% could be optimized
          priceSource: 'legacy-table',
          confidence: 'medium',
          reasoning: `Cross-region replication is expensive (~$0.02/GB). Estimated replication cost: $${estimatedReplicationCost.toFixed(2)}/month. Consider same-region replication, evaluate if all replicas are necessary, or use S3 Batch Replication for one-time copies.`,
          metrics: {
            estimatedReplicationCost,
            isCrossRegion: replicationConfig.isCrossRegion ? 1 : 0,
          },
        });
      }
    }

    // 4. Egress Pattern Optimization (general recommendation for high egress)
    if (monthlyDownloadedGB >= DATA_TRANSFER_THRESHOLDS.highEgressGB && cloudFrontUsage.isCloudFrontOrigin) {
      // Already using CloudFront, but still high egress - suggest reviewing access patterns
      const egressCost = monthlyDownloadedGB * S3_DATA_TRANSFER_PRICING.cloudFrontEgress;

      recommendations.push({
        resourceId: bucketName,
        resourceType: 'S3 Bucket - Data Transfer',
        currentConfiguration: `CloudFront-fronted, ${monthlyDownloadedGB.toFixed(1)} GB/month egress`,
        recommendedConfiguration: 'Optimize caching and access patterns',
        estimatedMonthlySavings: egressCost * 0.2, // Assume 20% reduction possible
        priceSource: 'legacy-table',
        confidence: 'low',
        reasoning: `High data egress detected (${monthlyDownloadedGB.toFixed(1)} GB/month, ~$${egressCost.toFixed(2)}). Already using CloudFront. Consider: increasing CloudFront cache TTL, optimizing object sizes, implementing compression, or reviewing access patterns.`,
        metrics: {
          downloadedGB: monthlyDownloadedGB,
          egressCost,
          hasCloudFront: 1,
        },
      });
    }

    return recommendations;
  }
}
