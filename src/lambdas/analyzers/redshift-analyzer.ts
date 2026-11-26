import {
  RedshiftClient,
  DescribeClustersCommand,
  type Cluster,
} from '@aws-sdk/client-redshift';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { AWSPricingService, getPricingService, type PriceSource } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { logger } from '../../utils/logger.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded, recordIdentity } from '../../identity.js';

const redshiftClient = regionalClient(RedshiftClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = getPricingService();

export async function analyzeRedshiftClusters(): Promise<OptimizationRecommendation[]> {
try {
    const clusters = await getAllRedshiftClusters();
const recommendations: OptimizationRecommendation[] = [];

    for (const cluster of clusters) {
      if (!cluster.ClusterIdentifier) continue;

      try {
        const clusterRecommendations = await analyzeRedshiftCluster(cluster);
        recommendations.push(...clusterRecommendations);
      } catch (error) {
        logger.error(`Error analyzing Redshift cluster ${cluster.ClusterIdentifier}`, error);
      }
    }

    return recommendations;
  } catch (error) {
    logger.error('Redshift analysis failed', error);
    throw error;
  }
}

async function getAllRedshiftClusters(): Promise<Cluster[]> {
  const clusters: Cluster[] = [];
  let marker: string | undefined;

  do {
    const command = new DescribeClustersCommand({
      Marker: marker,
      MaxRecords: 100,
    });

    const response = await redshiftClient.send(command);

    if (response.Clusters) {
      const filtered = response.Clusters.filter((cluster: any) =>
        cluster.ClusterIdentifier
      );
      clusters.push(...filtered);
    }

    marker = response.Marker;
  } while (marker);

  return clusters;
}

async function analyzeRedshiftCluster(cluster: Cluster): Promise<OptimizationRecommendation[]> {
  if (!cluster.ClusterIdentifier || !cluster.NodeType) return [];

  const recommendations: OptimizationRecommendation[] = [];

  // Check for exclusion tags
  const tags = cluster.Tags || [];
  recordIdentity({ id: cluster.ClusterIdentifier, tags });
  const tagMap: Record<string, string> = {};
  tags.forEach((tag: { Key?: string; Value?: string }) => {
    if (tag.Key && tag.Value) {
      tagMap[tag.Key] = tag.Value;
    }
  });

  if (isExcluded(tagMap)) {
    return [];
  }

  // Get metrics for the last 14 days
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [cpuMetrics, databaseConnections, queryDuration] = await Promise.all([
    getRedshiftMetric(cluster.ClusterIdentifier, 'CPUUtilization', startTime, endTime),
    getRedshiftMetric(cluster.ClusterIdentifier, 'DatabaseConnections', startTime, endTime),
    getRedshiftMetric(cluster.ClusterIdentifier, 'QueryDuration', startTime, endTime),
  ]);

  const avgCpu = calculateAverage(cpuMetrics);
  const avgConnections = calculateAverage(databaseConnections);
  const avgQueryDuration = calculateAverage(queryDuration);

  // Calculate actual monthly cost using AWS Pricing Service
  const nodeCount = cluster.NumberOfNodes || 1;
  const nodeType = cluster.NodeType || 'unknown';
  const region = scanRegion();

  let estimatedMonthlyCost: number;
  let priceSource: PriceSource = 'legacy-table';
  try {
    const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

    if (useDynamicPricing && nodeType !== 'unknown') {
      // Redshift pricing uses format like "dc2.large", "ra3.xlplus", etc.
      const quote = await pricingService.quoteOnDemandPrice('AmazonRedshift', nodeType, region);
      const pricePerNode = quote.price;
      estimatedMonthlyCost = pricePerNode * nodeCount;
      priceSource = quote.source;
} else {
      // Fallback to estimated pricing based on node type
      const nodeTypePricing: Record<string, number> = {
        'dc2.large': 180,
        'dc2.8xlarge': 1440,
        'ra3.xlplus': 1095,
        'ra3.4xlarge': 4380,
        'ra3.16xlarge': 17520,
      };
      const pricePerNode = nodeTypePricing[nodeType.toLowerCase()] || 500;
      estimatedMonthlyCost = pricePerNode * nodeCount;
    }
  } catch (error) {
    logger.warn(`Failed to get Redshift pricing for ${nodeType}, using estimate`, error);
    estimatedMonthlyCost = nodeCount * 500; // Fallback estimate
  }

  // Check for paused cluster
  if (cluster.ClusterStatus === 'paused') {
    recommendations.push({
      resourceId: cluster.ClusterIdentifier,
      resourceType: 'REDSHIFT',
      currentConfiguration: {
        nodeType: cluster.NodeType,
        nodeCount,
        status: cluster.ClusterStatus,
        monthlyCost: estimatedMonthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: estimatedMonthlyCost,
      priceSource: priceSource,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `Redshift cluster is paused. Consider terminating if no longer needed.`,
      autoExecutable: false,
      tags: tagMap,
    });
    return recommendations;
  }

  // Check for idle cluster
  if (avgCpu < 5 && avgConnections < 1) {
    recommendations.push({
      resourceId: cluster.ClusterIdentifier,
      resourceType: 'REDSHIFT',
      currentConfiguration: {
        nodeType: cluster.NodeType,
        nodeCount,
        avgCpuUtilization: avgCpu.toFixed(2) + '%',
        avgConnections: avgConnections.toFixed(2),
        monthlyCost: estimatedMonthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: estimatedMonthlyCost,
      priceSource: priceSource,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `Redshift cluster has very low utilization (CPU: ${avgCpu.toFixed(2)}%, Connections: ${avgConnections.toFixed(2)}). Consider pausing or terminating if not needed.`,
      autoExecutable: false,
      tags: tagMap,
    });
  }

  // Check for oversized cluster with sophisticated right-sizing
  if (avgCpu < 30 && nodeCount > 1) {
    // Calculate optimal node count based on CPU utilization with 30% headroom
    const recommendedNodes = Math.max(1, Math.ceil(nodeCount * (avgCpu / 100) * 1.3));

    // Calculate actual savings using real pricing
    const pricePerNode = estimatedMonthlyCost / nodeCount;
    const recommendedCost = recommendedNodes * pricePerNode;
    const savings = estimatedMonthlyCost - recommendedCost;

    if (savings > 100 && recommendedNodes < nodeCount) {
      recommendations.push({
        resourceId: cluster.ClusterIdentifier,
        resourceType: 'REDSHIFT',
        currentConfiguration: {
          nodeType: cluster.NodeType,
          nodeCount,
          avgCpuUtilization: avgCpu.toFixed(2) + '%',
          avgConnections: avgConnections.toFixed(2),
          monthlyCost: estimatedMonthlyCost,
        },
        recommendedConfiguration: {
          nodeCount: recommendedNodes,
          estimatedMonthlyCost: recommendedCost,
        },
        estimatedMonthlySavings: savings,
        priceSource: priceSource,
        confidence: avgCpu < 20 ? 'HIGH' : 'MEDIUM',
        actionType: 'SCALE',
        reasoning: `Redshift cluster is oversized with low CPU utilization (${avgCpu.toFixed(2)}%). Right-sizing from ${nodeCount} to ${recommendedNodes} nodes would save $${savings.toFixed(2)}/month.`,
        autoExecutable: false,
        tags: tagMap,
      });
    }
  }

  // Check for long-running queries (potential optimization opportunity)
  if (avgQueryDuration > 300000) { // > 5 minutes
    recommendations.push({
      resourceId: cluster.ClusterIdentifier,
      resourceType: 'REDSHIFT',
      currentConfiguration: {
        avgQueryDuration: (avgQueryDuration / 1000).toFixed(2) + ' seconds',
        monthlyCost: estimatedMonthlyCost,
      },
      recommendedConfiguration: {
        suggestion: 'Optimize queries and review table design',
      },
      estimatedMonthlySavings: 0, // Indirect savings
      confidence: 'LOW',
      actionType: 'MODIFY',
      reasoning: `Redshift cluster has long-running queries (avg ${(avgQueryDuration / 1000).toFixed(2)}s). Consider optimizing queries and reviewing table design for better performance.`,
      autoExecutable: false,
      tags: tagMap,
    });
  }

  return recommendations;
}

async function getRedshiftMetric(
  clusterIdentifier: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/Redshift',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'ClusterIdentifier',
        Value: clusterIdentifier,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Average', 'Sum'],
  });

  try {
    const response = await cloudwatchClient.send(command);
    return response.Datapoints || [];
  } catch (error) {
    logger.warn(`Error getting Redshift metrics for ${clusterIdentifier}`, error);
    return [];
  }
}

function calculateAverage(datapoints: Datapoint[]): number {
  if (datapoints.length === 0) return 0;
  const sum = datapoints.reduce((acc, dp) => acc + (dp.Average || 0), 0);
  return sum / datapoints.length;
}

