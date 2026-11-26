import {
  RDSClient,
  DescribeDBInstancesCommand,
  type DBInstance,
  DescribeDBClustersCommand,
  type DBCluster
} from '@aws-sdk/client-rds';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, getPricingService, combinedSource, legacyPrice, type PriceQuote } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded, recordIdentity, tagMap } from '../../identity.js';

const rdsClient = regionalClient(RDSClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = getPricingService();

// Legacy RDS pricing (single-AZ hourly rates) - eu-west-1 MySQL/PostgreSQL, updated 2026-03
// Multi-AZ instances cost 2× the single-AZ rate; apply multiAzMultiplier() at call sites.
const RDS_PRICING_LEGACY: Record<string, { compute: number; storage: number }> = {
  'db.t3.micro': { compute: 0.020, storage: 0.131 },
  'db.t3.small': { compute: 0.040, storage: 0.131 },
  'db.t3.medium': { compute: 0.080, storage: 0.131 },
  'db.t3.large': { compute: 0.160, storage: 0.131 },
  'db.t3.xlarge': { compute: 0.320, storage: 0.131 },
  'db.m5.large': { compute: 0.214, storage: 0.131 },
  'db.m5.xlarge': { compute: 0.428, storage: 0.131 },
  'db.m5.2xlarge': { compute: 0.856, storage: 0.131 },
  'db.r5.large': { compute: 0.300, storage: 0.131 },
  'db.r5.xlarge': { compute: 0.600, storage: 0.131 },
};

/**
 * Get RDS instance pricing with dynamic pricing support.
 * @param multiAZ - When true, applies the ×2 multi-AZ cost multiplier to the compute charge.
 */
async function getRDSInstancePrice(instanceClass: string, region: string, multiAZ = false): Promise<PriceQuote> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';
  const multiAzMultiplier = multiAZ ? 2 : 1;

  if (useDynamicPricing) {
    try {
      const quote = await pricingService.quoteOnDemandPrice('AmazonRDS', instanceClass, region);
      const price = quote.price;
      logger.info(`✓ Dynamic pricing: ${instanceClass} in ${region} (multiAZ=${multiAZ}) = $${(price * multiAzMultiplier).toFixed(2)}/month`);
      return { price: price * multiAzMultiplier, source: quote.source };
    } catch (error) {
      logger.warn(`Failed to get dynamic pricing for ${instanceClass}, falling back to legacy`);
      const legacy = RDS_PRICING_LEGACY[instanceClass];
      return legacyPrice(legacy ? (legacy.compute * 730 * multiAzMultiplier) : 0);
    }
  }

  // Use legacy pricing (hourly * 730 hours/month), doubled for multi-AZ
  const legacy = RDS_PRICING_LEGACY[instanceClass];
  return legacyPrice(legacy ? (legacy.compute * 730 * multiAzMultiplier) : 0);
}

export async function analyzeRDSInstances(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting RDS cost analysis...');

  try {
    const instances = await getAllRDSInstances();
    logger.info(`Found ${instances.length} RDS instances to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const instance of instances) {
      if (!instance.DBInstanceIdentifier) continue;

      try {
        const recommendation = await analyzeRDSInstance(instance);
        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing RDS instance ${instance.DBInstanceIdentifier}:`, error);
      }
    }

    return recommendations;
  } catch (error) {
    logger.error('RDS analysis failed:', error);
    throw error;
  }
}

async function getAllRDSInstances(): Promise<DBInstance[]> {
  const instances: DBInstance[] = [];
  let marker: string | undefined;

  do {
    const command = new DescribeDBInstancesCommand({
      Marker: marker,
      MaxRecords: 100
    });

    const response = await rdsClient.send(command);
    marker = response.Marker;

    if (response.DBInstances) {
      const filteredInstances = response.DBInstances.filter(instance =>
        instance.DBInstanceIdentifier
      );
      instances.push(...filteredInstances);
    }
  } while (marker);

  return instances;
}

async function analyzeRDSInstance(instance: DBInstance): Promise<OptimizationRecommendation | null> {
  if (!instance.DBInstanceIdentifier || !instance.DBInstanceClass) return null;

  // Skip instances with exclusion tags
  const tags = instance.TagList || [];
  recordIdentity({ id: instance.DBInstanceIdentifier, tags });
  const hasExclusionTag = isExcluded(tagMap(tags));

  if (hasExclusionTag) {
    logger.info(`Skipping RDS instance ${instance.DBInstanceIdentifier} - has exclusion tag`);
    return null;
  }

  // Get CloudWatch metrics for the last 14 days
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const cpuMetrics = await getRDSMetrics(instance.DBInstanceIdentifier, 'CPUUtilization', startTime, endTime);
  const connectionMetrics = await getRDSMetrics(instance.DBInstanceIdentifier, 'DatabaseConnections', startTime, endTime);
  const readIOPSMetrics = await getRDSMetrics(instance.DBInstanceIdentifier, 'ReadIOPS', startTime, endTime);
  const writeIOPSMetrics = await getRDSMetrics(instance.DBInstanceIdentifier, 'WriteIOPS', startTime, endTime);

  const avgCpu = calculateAverage(cpuMetrics);
  const maxCpu = Math.max(...cpuMetrics.map(m => m.Average || 0));
  const avgConnections = calculateAverage(connectionMetrics);
  const avgReadIOPS = calculateAverage(readIOPSMetrics);
  const avgWriteIOPS = calculateAverage(writeIOPSMetrics);

  // Generate recommendation based on utilization
  const recommendation = await generateRDSRecommendation(
    instance.DBInstanceIdentifier,
    instance.DBInstanceClass,
    instance.Engine || 'unknown',
    instance.AllocatedStorage || 0,
    {
      avgCpuUtilization: avgCpu,
      maxCpuUtilization: maxCpu,
      avgConnections,
      avgReadIOPS,
      avgWriteIOPS,
      status: instance.DBInstanceStatus || 'unknown',
      multiAZ: instance.MultiAZ ?? false,
    },
    tags
  );

  return recommendation;
}

async function getRDSMetrics(
  dbInstanceId: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/RDS',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'DBInstanceIdentifier',
        Value: dbInstanceId
      }
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Average', 'Maximum']
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}

function calculateAverage(datapoints: Datapoint[]): number {
  if (datapoints.length === 0) return 0;
  const sum = datapoints.reduce((acc, point) => acc + (point.Average || 0), 0);
  return sum / datapoints.length;
}

async function generateRDSRecommendation(
  dbInstanceId: string,
  currentClass: string,
  engine: string,
  storageGB: number,
  metrics: {
    avgCpuUtilization: number;
    maxCpuUtilization: number;
    avgConnections: number;
    avgReadIOPS: number;
    avgWriteIOPS: number;
    status: string;
    multiAZ: boolean;
  },
  tags: any[]
): Promise<OptimizationRecommendation | null> {
  // Get region from environment
  const region = scanRegion();

  // RDS GP2 storage pricing per GB/month (eu-west-1)
  const storagePricePerGB = 0.131;

  let recommendedClass = currentClass;
  let reasoning = '';
  let confidence: 'HIGH' | 'MEDIUM' | 'LOW' = 'MEDIUM';
  let actionType: 'RESIZE' | 'TERMINATE' | 'SCHEDULE' | 'MODIFY' = 'RESIZE';

  // Check if instance is unused (very low activity)
  if (metrics.avgConnections < 1 && metrics.avgCpuUtilization < 5) {
    reasoning = `Potentially unused: avg ${metrics.avgConnections.toFixed(1)} connections, ${metrics.avgCpuUtilization.toFixed(1)}% CPU`;
    actionType = 'TERMINATE';
    confidence = 'HIGH';
  }
  // Check for right-sizing opportunities
  else if (metrics.avgCpuUtilization < 20 && metrics.maxCpuUtilization < 40) {
    // Suggest smaller instance class
    if (currentClass === 'db.m5.xlarge') recommendedClass = 'db.m5.large';
    else if (currentClass === 'db.m5.large') recommendedClass = 'db.t3.large';
    else if (currentClass === 'db.t3.large') recommendedClass = 'db.t3.medium';
    else if (currentClass === 'db.t3.medium') recommendedClass = 'db.t3.small';
    else if (currentClass === 'db.r5.xlarge') recommendedClass = 'db.r5.large';

    if (recommendedClass !== currentClass) {
      reasoning = `Low utilization: avg ${metrics.avgCpuUtilization.toFixed(1)}% CPU, max ${metrics.maxCpuUtilization.toFixed(1)}%`;
      confidence = 'HIGH';
    }
  }
  // Check for over-provisioning
  else if (metrics.avgCpuUtilization > 80 && metrics.maxCpuUtilization > 90) {
    // Suggest larger instance class
    if (currentClass === 'db.t3.small') recommendedClass = 'db.t3.medium';
    else if (currentClass === 'db.t3.medium') recommendedClass = 'db.t3.large';
    else if (currentClass === 'db.t3.large') recommendedClass = 'db.m5.large';
    else if (currentClass === 'db.m5.large') recommendedClass = 'db.m5.xlarge';

    if (recommendedClass !== currentClass) {
      reasoning = `High utilization: avg ${metrics.avgCpuUtilization.toFixed(1)}% CPU, max ${metrics.maxCpuUtilization.toFixed(1)}%`;
      confidence = 'MEDIUM';
      actionType = 'RESIZE';
    }
  }

  if (recommendedClass === currentClass && actionType !== 'TERMINATE') {
    return null; // No recommendation needed
  }

  // Get dynamic pricing for current and recommended instance classes (multi-AZ doubles compute)
  const currentQuote = await getRDSInstancePrice(currentClass, region, metrics.multiAZ);
  const recommendedQuote = actionType === 'TERMINATE' ? null :
    await getRDSInstancePrice(recommendedClass, region, metrics.multiAZ);
  const currentComputeCost = currentQuote.price;
  const recommendedComputeCost = recommendedQuote?.price ?? 0;

  const currentMonthlyCost = currentComputeCost + (storagePricePerGB * storageGB);
  const recommendedMonthlyCost = recommendedComputeCost + (actionType === 'TERMINATE' ? 0 : storagePricePerGB * storageGB);
  const monthlySavings = currentMonthlyCost - recommendedMonthlyCost;

  if (monthlySavings <= 0 && actionType !== 'TERMINATE') {
    return null; // No savings
  }

  return {
    resourceId: dbInstanceId,
    resourceType: 'RDS',
    currentConfiguration: {
      dbInstanceClass: currentClass,
      engine: engine,
      storage: storageGB,
      status: metrics.status
    },
    recommendedConfiguration: actionType === 'TERMINATE' ? {} : {
      dbInstanceClass: recommendedClass,
      engine: engine,
      storage: storageGB
    },
    estimatedMonthlySavings: Math.max(monthlySavings, 0),
    confidence,
    actionType,
    reasoning,
    autoExecutable: false, // RDS changes require careful planning
    priceSource: recommendedQuote ? combinedSource(currentQuote, recommendedQuote) : currentQuote.source,
    tags: tags.reduce((acc: Record<string, string>, tag) => {
      if (tag.Key && tag.Value) {
        acc[tag.Key] = tag.Value;
      }
      return acc;
    }, {})
  };
}