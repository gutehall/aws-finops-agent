import {
  ECSClient,
  ListClustersCommand,
  ListTasksCommand,
  DescribeTasksCommand,
  DescribeTaskDefinitionCommand,
  type Task,
  type TaskDefinition
} from '@aws-sdk/client-ecs';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded, tagMap } from '../../identity.js';

const ecsClient = regionalClient(ECSClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

/**
 * Get Fargate per-hour pricing for vCPU or memory.
 * Uses getFargatePrice() which returns an hourly rate (not monthly).
 * Supports x86_64 (default) and arm64 (Graviton2, ~20% cheaper).
 */
async function getFargatePricing(
  pricingType: 'vcpu' | 'memory',
  region: string,
  architecture: 'x86_64' | 'arm64' = 'x86_64'
): Promise<PriceQuote> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

  if (useDynamicPricing) {
    try {
      const quote = await pricingService.quoteFargatePrice(pricingType, region, architecture);
      logger.info(`Dynamic Fargate pricing: ${pricingType} ${architecture} in ${region} = $${quote.price}/hour`);
      return quote;
    } catch (error) {
      logger.warn(`Failed to fetch dynamic Fargate pricing, using embedded fallback: ${String(error)}`);
    }
  }

  // Embedded fallback prices (per-hour, updated 2026-03)
  const fallback: Record<'vcpu' | 'memory', Record<'x86_64' | 'arm64', number>> = {
    vcpu: { x86_64: 0.04048, arm64: 0.03238 },
    memory: { x86_64: 0.004445, arm64: 0.003560 },
  };
  return legacyPrice(fallback[pricingType][architecture]);
}

export async function analyzeFargateTasks(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Fargate cost analysis...');

  try {
    const fargateTasks = await getAllFargateTasks();
    logger.info(`Found ${fargateTasks.length} Fargate tasks to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const task of fargateTasks) {
      if (!task.taskArn) continue;

      try {
        const recommendation = await analyzeFargateTask(task);
        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing Fargate task ${task.taskArn}:`, error);
      }
    }

    return recommendations;
  } catch (error) {
    logger.error('Fargate analysis failed:', error);
    throw error;
  }
}

async function getAllFargateTasks(): Promise<Task[]> {
  const tasks: Task[] = [];

  // Get all clusters
  const listClustersCommand = new ListClustersCommand({ maxResults: 100 });
  const clustersResponse = await ecsClient.send(listClustersCommand);

  if (!clustersResponse.clusterArns) {
    return tasks;
  }

  // Get Fargate tasks from each cluster
  for (const clusterArn of clustersResponse.clusterArns) {
    try {
      const listTasksCommand = new ListTasksCommand({
        cluster: clusterArn,
        launchType: 'FARGATE',
        maxResults: 100
      });

      const tasksResponse = await ecsClient.send(listTasksCommand);

      if (tasksResponse.taskArns && tasksResponse.taskArns.length > 0) {
        const describeTasksCommand = new DescribeTasksCommand({
          cluster: clusterArn,
          tasks: tasksResponse.taskArns,
          include: ['TAGS']
        });

        const describedTasks = await ecsClient.send(describeTasksCommand);
        if (describedTasks.tasks) {
          tasks.push(...describedTasks.tasks);
        }
      }
    } catch (error) {
      logger.error(`Error getting tasks from cluster ${clusterArn}:`, error);
    }
  }

  return tasks;
}

async function analyzeFargateTask(task: Task): Promise<OptimizationRecommendation | null> {
  if (!task.taskArn || !task.taskDefinitionArn) return null;

  // Skip tasks with exclusion tags
  const hasExclusionTag = isExcluded(tagMap(task.tags));

  if (hasExclusionTag) {
    logger.info(`Skipping Fargate task ${task.taskArn} - has exclusion tag`);
    return null;
  }

  // Get task definition to understand resource allocation
  const taskDefinition = await getTaskDefinition(task.taskDefinitionArn);
  if (!taskDefinition) return null;

  // Get CloudWatch metrics for the task
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const taskId = extractTaskId(task.taskArn);
  const clusterName = extractClusterName(task.clusterArn || '');

  if (!taskId || !clusterName) return null;

  const cpuMetrics = await getFargateTaskMetrics(clusterName, taskId, 'CPUUtilization', startTime, endTime);
  const memoryMetrics = await getFargateTaskMetrics(clusterName, taskId, 'MemoryUtilization', startTime, endTime);

  const avgCpu = calculateAverage(cpuMetrics);
  const maxCpu = Math.max(...cpuMetrics.map(m => m.Average || 0));
  const avgMemory = calculateAverage(memoryMetrics);
  const maxMemory = Math.max(...memoryMetrics.map(m => m.Average || 0));

  // Generate recommendation based on utilization and task definition
  const recommendation = await generateFargateRecommendation(
    task.taskArn,
    task.clusterArn || '',
    taskDefinition,
    {
      avgCpuUtilization: avgCpu,
      maxCpuUtilization: maxCpu,
      avgMemoryUtilization: avgMemory,
      maxMemoryUtilization: maxMemory,
      taskStatus: task.lastStatus || 'unknown',
      createdAt: task.createdAt
    },
    task.tags || []
  );

  return recommendation;
}

async function getTaskDefinition(taskDefinitionArn: string): Promise<TaskDefinition | null> {
  try {
    const command = new DescribeTaskDefinitionCommand({
      taskDefinition: taskDefinitionArn
    });

    const response = await ecsClient.send(command);
    return response.taskDefinition || null;
  } catch (error) {
    logger.error(`Error getting task definition ${taskDefinitionArn}:`, error);
    return null;
  }
}

async function getFargateTaskMetrics(
  clusterName: string,
  taskId: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/ECS',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'ServiceName',
        Value: clusterName
      },
      {
        Name: 'ClusterName',
        Value: clusterName
      }
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Average', 'Maximum']
  });

  try {
    const response = await cloudwatchClient.send(command);
    return response.Datapoints || [];
  } catch (error) {
    // CloudWatch metrics might not be available for short-lived tasks
    logger.warn(`No metrics available for task ${taskId}:`, error);
    return [];
  }
}

function extractTaskId(taskArn: string): string | null {
  const parts = taskArn.split('/');
  return parts.length > 0 ? parts[parts.length - 1]! : null;
}

function extractClusterName(clusterArn: string): string | null {
  const parts = clusterArn.split('/');
  return parts.length > 0 ? parts[parts.length - 1]! : null;
}

function calculateAverage(datapoints: Datapoint[]): number {
  if (datapoints.length === 0) return 0;
  const sum = datapoints.reduce((acc, point) => acc + (point.Average || 0), 0);
  return sum / datapoints.length;
}

async function generateFargateRecommendation(
  taskArn: string,
  clusterArn: string,
  taskDefinition: TaskDefinition,
  metrics: {
    avgCpuUtilization: number;
    maxCpuUtilization: number;
    avgMemoryUtilization: number;
    maxMemoryUtilization: number;
    taskStatus: string;
    createdAt?: Date;
  },
  tags: any[]
): Promise<OptimizationRecommendation | null> {
  const currentCpu = parseInt(taskDefinition.cpu || '0');
  const currentMemoryMB = parseInt(taskDefinition.memory || '0');
  const currentMemoryGB = currentMemoryMB / 1024;

  if (!currentCpu || !currentMemoryGB) return null;

  let recommendedCpu = currentCpu;
  let recommendedMemoryGB = currentMemoryGB;
  let reasoning = '';
  let confidence: 'HIGH' | 'MEDIUM' | 'LOW' = 'MEDIUM';
  let actionType: 'RESIZE' | 'TERMINATE' | 'SCHEDULE' | 'MODIFY' = 'RESIZE';

  // Check for over-provisioned CPU
  if (metrics.avgCpuUtilization > 0 && metrics.avgCpuUtilization < 25 && metrics.maxCpuUtilization < 50) {
    // Suggest smaller CPU allocation
    if (currentCpu === 1024) recommendedCpu = 512;      // 1 vCPU -> 0.5 vCPU
    else if (currentCpu === 2048) recommendedCpu = 1024; // 2 vCPU -> 1 vCPU
    else if (currentCpu === 4096) recommendedCpu = 2048; // 4 vCPU -> 2 vCPU

    if (recommendedCpu !== currentCpu) {
      reasoning = `CPU over-provisioned: avg ${metrics.avgCpuUtilization.toFixed(1)}% utilization`;
      confidence = 'HIGH';
    }
  }

  // Check for over-provisioned memory
  if (metrics.avgMemoryUtilization > 0 && metrics.avgMemoryUtilization < 25 && metrics.maxMemoryUtilization < 50) {
    // Suggest smaller memory allocation (keeping valid Fargate combinations)
    const memoryReduction = Math.floor(currentMemoryGB * 0.5);
    if (memoryReduction >= 0.5) { // Minimum 0.5GB for Fargate
      recommendedMemoryGB = Math.max(0.5, memoryReduction);

      if (recommendedMemoryGB !== currentMemoryGB) {
        const memoryReason = `Memory over-provisioned: avg ${metrics.avgMemoryUtilization.toFixed(1)}% utilization`;
        reasoning = reasoning ? `${reasoning}, ${memoryReason}` : memoryReason;
        confidence = 'HIGH';
      }
    }
  }

  // Check for long-running tasks that might be better on EC2
  if (metrics.createdAt) {
    const hoursRunning = (Date.now() - metrics.createdAt.getTime()) / (1000 * 60 * 60);
    if (hoursRunning > 24 * 30) { // Running for more than 30 days
      reasoning = `Long-running task (${Math.floor(hoursRunning / 24)} days) - consider EC2 for cost savings`;
      actionType = 'MODIFY';
      confidence = 'MEDIUM';
    }
  }

  // Check for tasks with no metrics (possibly short-lived or unused)
  if (metrics.avgCpuUtilization === 0 && metrics.avgMemoryUtilization === 0) {
    reasoning = `No utilization metrics available - possibly unused or very short-lived task`;
    actionType = 'TERMINATE';
    confidence = 'MEDIUM';
  }

  if (recommendedCpu === currentCpu && recommendedMemoryGB === currentMemoryGB && actionType === 'RESIZE') {
    return null; // No optimization needed
  }

  // Get dynamic pricing for cost calculations (Graviton2/ARM64 is ~20% cheaper)
  const taskRegion = scanRegion();
  const cpuArchitecture =
    (taskDefinition.runtimePlatform?.cpuArchitecture ?? 'X86_64').toUpperCase() === 'ARM64'
      ? 'arm64' as const
      : 'x86_64' as const;
  const vcpuPriceQuote = await getFargatePricing('vcpu', taskRegion, cpuArchitecture);
  const vcpuPrice = vcpuPriceQuote.price;
  const memoryPriceQuote = await getFargatePricing('memory', taskRegion, cpuArchitecture);
  const memoryPrice = memoryPriceQuote.price;

  // Recalculate with dynamic pricing
  const currentHourlyCostDynamic = (currentCpu / 1024) * vcpuPrice + currentMemoryGB * memoryPrice;
  const recommendedHourlyCostDynamic = actionType === 'TERMINATE' ? 0 :
    (recommendedCpu / 1024) * vcpuPrice + recommendedMemoryGB * memoryPrice;

  const hourlySavingsDynamic = currentHourlyCostDynamic - recommendedHourlyCostDynamic;
  const monthlySavingsDynamic = hourlySavingsDynamic * 24 * 30;

  if (monthlySavingsDynamic <= 0) {
    return null;
  }

  return {
    resourceId: extractTaskId(taskArn) || taskArn,
    resourceType: 'FARGATE',
    currentConfiguration: {
      taskArn,
      clusterArn,
      cpu: `${currentCpu} (${currentCpu / 1024} vCPU)`,
      memory: `${currentMemoryMB}MB (${currentMemoryGB}GB)`,
      taskDefinitionArn: taskDefinition.taskDefinitionArn,
      status: metrics.taskStatus
    },
    recommendedConfiguration: actionType === 'TERMINATE' ? {} : {
      cpu: `${recommendedCpu} (${recommendedCpu / 1024} vCPU)`,
      memory: `${Math.round(recommendedMemoryGB * 1024)}MB (${recommendedMemoryGB}GB)`
    },
    estimatedMonthlySavings: monthlySavingsDynamic,
    priceSource: combinedSource(vcpuPriceQuote, memoryPriceQuote),
    confidence,
    actionType,
    reasoning,
    autoExecutable: false, // Fargate changes require task definition updates
    tags: tags.reduce((acc: Record<string, string>, tag) => {
      if (tag.key && tag.value) {
        acc[tag.key] = tag.value;
      }
      return acc;
    }, {})
  };
}