import {
  ElasticLoadBalancingV2Client,
  DescribeLoadBalancersCommand,
  DescribeTargetHealthCommand,
  DescribeTargetGroupsCommand,
  type LoadBalancer,
  type TargetGroup,
} from '@aws-sdk/client-elastic-load-balancing-v2';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
import { isExcluded, recordIdentity } from '../../identity.js';

const elbClient = regionalClient(ElasticLoadBalancingV2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);

// ELB pricing (approximate)
const ELB_PRICING = {
  APPLICATION_LOAD_BALANCER_HOUR: 0.0225, // $0.0225 per hour
  NETWORK_LOAD_BALANCER_HOUR: 0.0225, // $0.0225 per hour
  CLASSIC_LOAD_BALANCER_HOUR: 0.025, // $0.025 per hour
  LCU_HOUR: 0.008, // $0.008 per LCU-hour (Application/NLB)
};

export async function analyzeLoadBalancers(): Promise<OptimizationRecommendation[]> {
try {
    const loadBalancers = await getAllLoadBalancers();
const recommendations: OptimizationRecommendation[] = [];

    for (const lb of loadBalancers) {
      if (!lb.LoadBalancerArn) continue;

      try {
        const lbRecommendations = await analyzeLoadBalancer(lb);
        recommendations.push(...lbRecommendations);
      } catch (error) {
        logger.error(`Error analyzing load balancer ${lb.LoadBalancerName}`, error);
      }
    }

    return recommendations;
  } catch (error) {
    logger.error('ELB analysis failed', error);
    throw error;
  }
}

async function getAllLoadBalancers(): Promise<LoadBalancer[]> {
  const loadBalancers: LoadBalancer[] = [];
  let marker: string | undefined;

  do {
    const command = new DescribeLoadBalancersCommand({
      Marker: marker,
      PageSize: 100,
    });

    const response = await elbClient.send(command);

    if (response.LoadBalancers) {
      const filtered = response.LoadBalancers.filter((lb: any) =>
        lb.LoadBalancerName
      );
      loadBalancers.push(...filtered);
    }

    marker = response.NextMarker;
  } while (marker);

  return loadBalancers;
}

async function analyzeLoadBalancer(lb: LoadBalancer): Promise<OptimizationRecommendation[]> {
  if (!lb.LoadBalancerArn || !lb.LoadBalancerName) return [];

  const recommendations: OptimizationRecommendation[] = [];

  // Check for exclusion tags
  // Note: LoadBalancer type doesn't include Tags, but we'll handle it gracefully
  const tags = (lb as any).Tags || [];
  // DescribeLoadBalancers has no tags; when absent they stay unknown for the join fallback.
  recordIdentity({ id: lb.LoadBalancerName, tags: (lb as any).Tags });
  const tagMap: Record<string, string> = {};
  tags.forEach((tag: { Key?: string; Value?: string }) => {
    if (tag.Key && tag.Value) {
      tagMap[tag.Key] = tag.Value;
    }
  });

  if (isExcluded(tagMap)) {
    return [];
  }

  // Get target groups
  const targetGroups = await getTargetGroups(lb.LoadBalancerArn);
  const healthyTargets = await getHealthyTargetsCount(lb.LoadBalancerArn, targetGroups);

  // Get metrics for the last 14 days
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [activeConnections, processedBytes] = await Promise.all([
    getELBMetric(lb.LoadBalancerArn, 'ActiveConnectionCount', startTime, endTime),
    getELBMetric(lb.LoadBalancerArn, 'ProcessedBytes', startTime, endTime),
  ]);

  const avgActiveConnections = calculateAverage(activeConnections);
  const totalProcessedBytes = processedBytes.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

  // Estimate monthly cost
  const lbType = lb.Type || 'application';
  const hourlyCost = lbType === 'network'
    ? ELB_PRICING.NETWORK_LOAD_BALANCER_HOUR
    : ELB_PRICING.APPLICATION_LOAD_BALANCER_HOUR;
  const monthlyBaseCost = hourlyCost * 730;

  // Estimate LCU costs (simplified)
  const estimatedLCUCost = (totalProcessedBytes / (1024 * 1024 * 1024)) * ELB_PRICING.LCU_HOUR * 730 * 0.1; // Rough estimate
  const estimatedMonthlyCost = monthlyBaseCost + estimatedLCUCost;

  // Check for load balancer with no healthy targets
  if (healthyTargets === 0 && targetGroups.length > 0) {
    recommendations.push({
      resourceId: lb.LoadBalancerName,
      resourceType: 'ELB',
      currentConfiguration: {
        loadBalancerType: lbType,
        targetGroups: targetGroups.length,
        healthyTargets: 0,
        monthlyCost: estimatedMonthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: estimatedMonthlyCost,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `Load balancer has no healthy targets. Consider terminating if not needed.`,
      autoExecutable: false,
      tags: tagMap,
    });
  }

  // Check for idle load balancer
  if (avgActiveConnections < 1 && totalProcessedBytes < 1024 * 1024) { // Less than 1MB processed
    recommendations.push({
      resourceId: lb.LoadBalancerName,
      resourceType: 'ELB',
      currentConfiguration: {
        loadBalancerType: lbType,
        avgActiveConnections: avgActiveConnections.toFixed(2),
        processedBytes: (totalProcessedBytes / (1024 * 1024)).toFixed(2) + ' MB',
        monthlyCost: estimatedMonthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: estimatedMonthlyCost,
      confidence: 'MEDIUM',
      actionType: 'TERMINATE',
      reasoning: `Load balancer has very low usage (${avgActiveConnections.toFixed(2)} avg connections, ${(totalProcessedBytes / (1024 * 1024)).toFixed(2)} MB processed in 14 days). Consider removing if not needed.`,
      autoExecutable: false,
      tags: tagMap,
    });
  }

  return recommendations;
}

async function getTargetGroups(loadBalancerArn: string): Promise<TargetGroup[]> {
  const targetGroups: TargetGroup[] = [];
  let marker: string | undefined;

  do {
    const command = new DescribeTargetGroupsCommand({
      LoadBalancerArn: loadBalancerArn,
      Marker: marker,
      PageSize: 100,
    });

    const response = await elbClient.send(command);
    if (response.TargetGroups) {
      targetGroups.push(...response.TargetGroups);
    }
    marker = response.NextMarker;
  } while (marker);

  return targetGroups;
}

async function getHealthyTargetsCount(loadBalancerArn: string, targetGroups: TargetGroup[]): Promise<number> {
  let healthyCount = 0;

  for (const tg of targetGroups) {
    if (!tg.TargetGroupArn) continue;

    try {
      const command = new DescribeTargetHealthCommand({
        TargetGroupArn: tg.TargetGroupArn,
      });
      const response = await elbClient.send(command);

      if (response.TargetHealthDescriptions) {
        healthyCount += response.TargetHealthDescriptions.filter(
          desc => desc.TargetHealth?.State === 'healthy'
        ).length;
      }
    } catch (error) {
      logger.warn(`Error getting target health for ${tg.TargetGroupArn}`, error);
    }
  }

  return healthyCount;
}

async function getELBMetric(
  loadBalancerArn: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  // Extract load balancer name from ARN for metric dimensions
  const lbName = loadBalancerArn.split('/').pop() || '';

  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/ApplicationELB', // Adjust based on LB type
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'LoadBalancer',
        Value: lbName,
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
    logger.warn(`Error getting ELB metrics for ${lbName}`, error);
    return [];
  }
}

function calculateAverage(datapoints: Datapoint[]): number {
  if (datapoints.length === 0) return 0;
  const sum = datapoints.reduce((acc, dp) => acc + (dp.Average || 0), 0);
  return sum / datapoints.length;
}

