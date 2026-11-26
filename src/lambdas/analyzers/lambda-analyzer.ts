import {
  LambdaClient,
  ListFunctionsCommand,
  GetFunctionCommand,
  type FunctionConfiguration,
} from '@aws-sdk/client-lambda';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation, type LambdaFunctionMetrics } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { getConfig } from '../../config.js';
import { regionalClient } from '../../aws/scan-scope.js';
import { isExcluded, recordIdentity } from '../../identity.js';

const lambdaClient = regionalClient(LambdaClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

// Legacy Lambda pricing data (per 1M requests and GB-second) - kept for backward compatibility
const LAMBDA_PRICING_LEGACY = {
  REQUEST_COST: 0.0000002, // $0.20 per 1M requests
  DURATION_COST_X86: 0.0000166667, // $0.0000166667 per GB-second for x86
  DURATION_COST_ARM: 0.0000133334, // $0.0000133334 per GB-second for ARM (Graviton2)
};

/**
 * Get Lambda pricing - currently uses static pricing as Lambda pricing is consistent globally
 * Future: Could be extended to fetch from AWS Pricing API for regional variations
 */
async function getLambdaPricing(): Promise<typeof LAMBDA_PRICING_LEGACY> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

  if (useDynamicPricing) {
    // Lambda pricing is relatively consistent, but log that we're using it
    logger.info('✓ Using Lambda pricing (consistent across regions)');
  }

  // Lambda pricing is consistent, so return standard rates
  // In the future, this could fetch from Pricing API for exact regional variations
  return LAMBDA_PRICING_LEGACY;
}

export async function analyzeLambdaFunctions(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Lambda functions analysis...');

  try {
    const functions = await getAllLambdaFunctions();
    logger.info(`Found ${functions.length} Lambda functions to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const func of functions) {
      if (!func.FunctionName) continue;

      try {
        const metrics = await getLambdaMetrics(func);
        const recommendation = await analyzeLambdaFunction(func, metrics);

        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing Lambda function ${func.FunctionName}:`, error);
      }
    }

    logger.info(`Generated ${recommendations.length} Lambda optimization recommendations`);
    return recommendations;

  } catch (error) {
    logger.error('Lambda analysis failed:', error);
    return [];
  }
}

async function getAllLambdaFunctions(): Promise<FunctionConfiguration[]> {
  const functions: FunctionConfiguration[] = [];
  let marker: string | undefined;

  do {
    const command = new ListFunctionsCommand({
      Marker: marker,
      MaxItems: 50,
    });

    const response = await lambdaClient.send(command);

    if (response.Functions) {
      const filteredFunctions = response.Functions.filter(func =>
        func.FunctionName
      );
      functions.push(...filteredFunctions);
    }

    marker = response.NextMarker;
  } while (marker);

  return functions;
}

async function getLambdaMetrics(func: FunctionConfiguration): Promise<LambdaFunctionMetrics> {
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [
    invocations,
    duration,
    errors,
    throttles,
    concurrentExecutions,
    deadLetterErrors,
  ] = await Promise.all([
    getLambdaMetric(func.FunctionName!, 'Invocations', startTime, endTime),
    getLambdaMetric(func.FunctionName!, 'Duration', startTime, endTime),
    getLambdaMetric(func.FunctionName!, 'Errors', startTime, endTime),
    getLambdaMetric(func.FunctionName!, 'Throttles', startTime, endTime),
    getLambdaMetric(func.FunctionName!, 'ConcurrentExecutions', startTime, endTime),
    getLambdaMetric(func.FunctionName!, 'DeadLetterErrors', startTime, endTime),
  ]);

  const totalInvocations = invocations.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const avgDuration = duration.length > 0 ?
    duration.reduce((sum, dp) => sum + (dp.Average || 0), 0) / duration.length : 0;
  const totalErrors = errors.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalThrottles = throttles.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const maxConcurrentExecutions = Math.max(...concurrentExecutions.map(dp => dp.Maximum || 0));
  const totalDeadLetterErrors = deadLetterErrors.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

  // Calculate estimated monthly cost
  const pricing = await getLambdaPricing();
  const memoryGB = (func.MemorySize || 128) / 1024;
  const durationSeconds = avgDuration / 1000;
  const gbSeconds = memoryGB * durationSeconds * totalInvocations;

  const requestCost = totalInvocations * pricing.REQUEST_COST;
  const durationCost = gbSeconds * pricing.DURATION_COST_X86;
  const monthlyCost = (requestCost + durationCost) * 2; // Extrapolate to monthly

  // Get function tags
  const tags: Record<string, string> = {};
  try {
    const funcDetails = await lambdaClient.send(
      new GetFunctionCommand({ FunctionName: func.FunctionName })
    );
    if (funcDetails.Tags) {
      Object.assign(tags, funcDetails.Tags);
    }
    // GetFunction returns every tag; no Tags means none.
    recordIdentity({ id: func.FunctionName, tags: funcDetails.Tags ?? {} });
  } catch (error) {
    logger.warn(`Could not get tags for function ${func.FunctionName}`);
  }

  return {
    functionName: func.FunctionName!,
    functionArn: func.FunctionArn!,
    runtime: func.Runtime || 'unknown',
    memorySize: func.MemorySize || 128,
    timeout: func.Timeout || 3,
    codeSize: func.CodeSize || 0,
    lastModified: func.LastModified || '',
    averageDuration: avgDuration,
    averageMemoryUtilized: 0, // Would need X-Ray tracing to get actual memory usage
    invocationCount: totalInvocations,
    errorCount: totalErrors,
    throttleCount: totalThrottles,
    concurrentExecutions: maxConcurrentExecutions,
    deadLetterErrors: totalDeadLetterErrors,
    tags,
    monthlyCost,
    analysisDate: new Date().toISOString(),
  };
}

async function getLambdaMetric(
  functionName: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/Lambda',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'FunctionName',
        Value: functionName,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Sum', 'Average', 'Maximum'],
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}

async function analyzeLambdaFunction(
  func: FunctionConfiguration,
  metrics: LambdaFunctionMetrics
): Promise<OptimizationRecommendation | null> {
  const recommendations: OptimizationRecommendation[] = [];

  // Skip functions with exclusion tags
  if (isExcluded(metrics.tags)) {
    return null;
  }

  // Memory optimization - if function consistently uses less memory
  if (shouldOptimizeMemory(metrics)) {
    const recommendedMemory = getRecommendedMemory(metrics);
    const currentCost = metrics.monthlyCost;
    const newCost = await calculateCostWithNewMemory(metrics, recommendedMemory);
    const savings = currentCost - newCost;

    if (savings > 0.1) { // Only recommend if savings > $0.10/month
      recommendations.push({
        resourceId: metrics.functionName,
        resourceType: 'LAMBDA',
        currentConfiguration: {
          memorySize: metrics.memorySize,
          timeout: metrics.timeout,
          monthlyCost: currentCost,
        },
        recommendedConfiguration: {
          memorySize: recommendedMemory,
          timeout: metrics.timeout,
        },
        estimatedMonthlySavings: savings,
        confidence: metrics.averageDuration > 0 ? 'HIGH' : 'LOW',
        actionType: 'OPTIMIZE_MEMORY',
        reasoning: `Function averages ${metrics.averageDuration.toFixed(0)}ms execution time with ${metrics.memorySize}MB memory. Reducing to ${recommendedMemory}MB could maintain performance while reducing costs.`,
        autoExecutable: false,
        tags: metrics.tags,
      });
    }
  }

  // Timeout optimization - if function never approaches timeout
  if (shouldOptimizeTimeout(metrics)) {
    const recommendedTimeout = getRecommendedTimeout(metrics);

    recommendations.push({
      resourceId: metrics.functionName,
      resourceType: 'LAMBDA',
      currentConfiguration: {
        memorySize: metrics.memorySize,
        timeout: metrics.timeout,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        memorySize: metrics.memorySize,
        timeout: recommendedTimeout,
      },
      estimatedMonthlySavings: 0, // Timeout doesn't directly affect cost but reduces blast radius
      confidence: 'MEDIUM',
      actionType: 'REDUCE_TIMEOUT',
      reasoning: `Function averages ${metrics.averageDuration.toFixed(0)}ms but has ${metrics.timeout}s timeout. Reducing timeout to ${recommendedTimeout}s improves reliability without affecting performance.`,
      autoExecutable: false,
      tags: metrics.tags,
    });
  }

  // Dead function detection - hasn't been invoked recently
  if (isDeadFunction(metrics)) {
    recommendations.push({
      resourceId: metrics.functionName,
      resourceType: 'LAMBDA',
      currentConfiguration: {
        memorySize: metrics.memorySize,
        timeout: metrics.timeout,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: metrics.monthlyCost,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `Function has had ${metrics.invocationCount} invocations in the last 14 days. Consider removing if no longer needed.`,
      autoExecutable: false,
      tags: metrics.tags,
    });
  }

  return recommendations.length > 0 ? recommendations[0]! : null;
}

function shouldOptimizeMemory(metrics: LambdaFunctionMetrics): boolean {
  // If we had X-Ray data, we could check actual memory utilization
  // For now, use heuristics based on duration and memory size

  // If function is very fast, it might not need much memory
  if (metrics.averageDuration < 1000 && metrics.memorySize > 256) {
    return true;
  }

  // If function has consistent low duration relative to memory allocation
  const durationToMemoryRatio = metrics.averageDuration / metrics.memorySize;
  if (durationToMemoryRatio < 10 && metrics.memorySize > 512) { // Less than 10ms per MB
    return true;
  }

  return false;
}

function getRecommendedMemory(metrics: LambdaFunctionMetrics): number {
  const current = metrics.memorySize;

  // Conservative reduction based on execution patterns
  if (metrics.averageDuration < 500) {
    return Math.max(128, Math.floor(current * 0.5));
  } else if (metrics.averageDuration < 2000) {
    return Math.max(128, Math.floor(current * 0.75));
  }

  return Math.max(128, Math.floor(current * 0.9));
}

async function calculateCostWithNewMemory(metrics: LambdaFunctionMetrics, newMemory: number): Promise<number> {
  const pricing = await getLambdaPricing();
  const memoryRatio = newMemory / metrics.memorySize;

  // Assume duration might increase slightly with less memory
  const estimatedNewDuration = metrics.averageDuration * (1 + (1 - memoryRatio) * 0.1);

  const memoryGB = newMemory / 1024;
  const durationSeconds = estimatedNewDuration / 1000;
  const gbSeconds = memoryGB * durationSeconds * metrics.invocationCount;

  const requestCost = metrics.invocationCount * pricing.REQUEST_COST;
  const durationCost = gbSeconds * pricing.DURATION_COST_X86;

  return (requestCost + durationCost) * 2; // Extrapolate to monthly
}

function shouldOptimizeTimeout(metrics: LambdaFunctionMetrics): boolean {
  // If average duration is much less than timeout
  const avgDurationSeconds = metrics.averageDuration / 1000;
  const timeoutBuffer = metrics.timeout - avgDurationSeconds;

  // Recommend timeout optimization if timeout is more than 5x average duration
  return timeoutBuffer > avgDurationSeconds * 4 && metrics.timeout > 30;
}

function getRecommendedTimeout(metrics: LambdaFunctionMetrics): number {
  const avgDurationSeconds = metrics.averageDuration / 1000;

  // Set timeout to 3x average duration, minimum 3 seconds, maximum 900 seconds
  return Math.max(3, Math.min(900, Math.ceil(avgDurationSeconds * 3)));
}

function isDeadFunction(metrics: LambdaFunctionMetrics): boolean {
  // Consider function dead if no invocations in the analysis period
  return metrics.invocationCount === 0;
}