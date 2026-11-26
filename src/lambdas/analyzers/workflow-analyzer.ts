import {
  SFNClient,
  ListStateMachinesCommand,
  DescribeStateMachineCommand,
  type StateMachineListItem,
} from '@aws-sdk/client-sfn';
import {
  EventBridgeClient,
  ListRulesCommand,
  DescribeRuleCommand,
  type Rule,
} from '@aws-sdk/client-eventbridge';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation, type StepFunctionMetrics, type EventBridgeMetrics } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
import { isExcluded } from '../../identity.js';
const sfnClient = regionalClient(SFNClient);
const eventBridgeClient = regionalClient(EventBridgeClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

// Step Functions and EventBridge pricing data
const WORKFLOW_PRICING = {
  STEP_FUNCTIONS_STATE_TRANSITION_STANDARD: 0.000025, // $0.025 per 1,000 state transitions
  STEP_FUNCTIONS_STATE_TRANSITION_EXPRESS: 0.000001, // $0.001 per 1,000 state transitions
  EVENTBRIDGE_REQUESTS: 0.000001, // $1.00 per million requests
  EVENTBRIDGE_CUSTOM_BUS_INGESTION: 0.000001, // $1.00 per million events ingested
  EVENTBRIDGE_THIRD_PARTY_EVENTS: 0.000002, // $2.00 per million events from third-party SaaS
};

export async function analyzeWorkflowServices(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Step Functions and EventBridge analysis...');

  try {
    const [stepFunctionRecommendations, eventBridgeRecommendations] = await Promise.all([
      analyzeStepFunctions(),
      analyzeEventBridgeRules(),
    ]);

    const allRecommendations = [...stepFunctionRecommendations, ...eventBridgeRecommendations];
    logger.info(`Generated ${allRecommendations.length} workflow service optimization recommendations`);

    return allRecommendations;

  } catch (error) {
    logger.error('Workflow services analysis failed:', error);
    return [];
  }
}

async function analyzeStepFunctions(): Promise<OptimizationRecommendation[]> {
  logger.info('Analyzing Step Functions state machines...');

  try {
    const stateMachines = await getAllStateMachines();
    logger.info(`Found ${stateMachines.length} state machines to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const stateMachine of stateMachines) {
      if (!stateMachine.stateMachineArn) continue;

      try {
        const metrics = await getStepFunctionMetrics(stateMachine);
        const recommendation = await analyzeStepFunction(metrics);

        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing Step Function ${stateMachine.name}:`, error);
      }
    }

    return recommendations;

  } catch (error) {
    logger.error('Step Functions analysis failed:', error);
    return [];
  }
}

async function analyzeEventBridgeRules(): Promise<OptimizationRecommendation[]> {
  logger.info('Analyzing EventBridge rules...');

  try {
    const rules = await getAllEventBridgeRules();
    logger.info(`Found ${rules.length} EventBridge rules to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const rule of rules) {
      if (!rule.Name) continue;

      try {
        const metrics = await getEventBridgeMetrics(rule);
        const recommendation = await analyzeEventBridgeRule(metrics);

        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing EventBridge rule ${rule.Name}:`, error);
      }
    }

    return recommendations;

  } catch (error) {
    logger.error('EventBridge analysis failed:', error);
    return [];
  }
}

async function getAllStateMachines(): Promise<StateMachineListItem[]> {
  const stateMachines: StateMachineListItem[] = [];
  let nextToken: string | undefined;

  do {
    const command = new ListStateMachinesCommand({
      nextToken,
      maxResults: 100,
    });

    const response = await sfnClient.send(command);

    if (response.stateMachines) {
      stateMachines.push(...response.stateMachines);
    }

    nextToken = response.nextToken;
  } while (nextToken);

  return stateMachines;
}

async function getAllEventBridgeRules(): Promise<Rule[]> {
  const rules: Rule[] = [];
  let nextToken: string | undefined;

  do {
    const command = new ListRulesCommand({
      NextToken: nextToken,
      Limit: 50,
    });

    const response = await eventBridgeClient.send(command);

    if (response.Rules) {
      rules.push(...response.Rules);
    }

    nextToken = response.NextToken;
  } while (nextToken);

  return rules;
}

async function getStepFunctionMetrics(stateMachine: StateMachineListItem): Promise<StepFunctionMetrics> {
  const stateMachineName = stateMachine.name!;

  // Get state machine details
  const detailsResponse = await sfnClient.send(new DescribeStateMachineCommand({
    stateMachineArn: stateMachine.stateMachineArn,
  }));

  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [
    executionsStarted,
    executionsSucceeded,
    executionsFailed,
    executionsAborted,
    executionsTimedOut,
    executionTime,
  ] = await Promise.all([
    getStepFunctionMetric(stateMachineName, 'ExecutionsStarted', startTime, endTime),
    getStepFunctionMetric(stateMachineName, 'ExecutionsSucceeded', startTime, endTime),
    getStepFunctionMetric(stateMachineName, 'ExecutionsFailed', startTime, endTime),
    getStepFunctionMetric(stateMachineName, 'ExecutionsAborted', startTime, endTime),
    getStepFunctionMetric(stateMachineName, 'ExecutionsTimedOut', startTime, endTime),
    getStepFunctionMetric(stateMachineName, 'ExecutionTime', startTime, endTime),
  ]);

  const totalStarted = executionsStarted.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalSucceeded = executionsSucceeded.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalFailed = executionsFailed.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalAborted = executionsAborted.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalTimedOut = executionsTimedOut.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const avgExecutionTime = executionTime.length > 0
    ? executionTime.reduce((sum, dp) => sum + (dp.Average || 0), 0) / executionTime.length
    : 0;

  // Estimate state transitions (simplified - actual would need definition analysis)
  const estimatedStatesPerExecution = 5; // Conservative estimate
  const totalStateTransitions = totalStarted * estimatedStatesPerExecution;

  // Calculate estimated monthly cost
  const isExpress = detailsResponse.type === 'EXPRESS';
  const transitionCost = totalStateTransitions *
    (isExpress ? WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_EXPRESS : WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_STANDARD);
  const monthlyCost = transitionCost * 2; // Extrapolate to monthly

  return {
    stateMachineArn: stateMachine.stateMachineArn!,
    stateMachineName,
    stateMachineType: detailsResponse.type || 'STANDARD',
    executionsStarted: totalStarted,
    executionsSucceeded: totalSucceeded,
    executionsFailed: totalFailed,
    executionsAborted: totalAborted,
    executionsTimedOut: totalTimedOut,
    averageExecutionTime: avgExecutionTime,
    stateTransitions: totalStateTransitions,
    tags: {}, // Tags would need ListTagsForResource API call
    monthlyCost,
    analysisDate: new Date().toISOString(),
  };
}

async function getEventBridgeMetrics(rule: Rule): Promise<EventBridgeMetrics> {
  const ruleName = rule.Name!;

  // Get rule details
  const detailsResponse = await eventBridgeClient.send(new DescribeRuleCommand({
    Name: ruleName,
  }));

  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [
    invocations,
    matchedEvents,
    failedInvocations,
  ] = await Promise.all([
    getEventBridgeMetric(ruleName, 'Invocations', startTime, endTime),
    getEventBridgeMetric(ruleName, 'MatchedEvents', startTime, endTime),
    getEventBridgeMetric(ruleName, 'FailedInvocations', startTime, endTime),
  ]);

  const totalInvocations = invocations.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalMatchedEvents = matchedEvents.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalFailedInvocations = failedInvocations.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

  // Calculate estimated monthly cost
  const requestCost = totalMatchedEvents * WORKFLOW_PRICING.EVENTBRIDGE_REQUESTS;
  const monthlyCost = requestCost * 2; // Extrapolate to monthly

  // Count targets (simplified)
  const targetsCount = detailsResponse.State === 'ENABLED' ? 1 : 0; // Would need ListTargetsByRule for accurate count

  return {
    ruleName,
    ruleArn: rule.Arn!,
    eventBusName: rule.EventBusName || 'default',
    state: (detailsResponse.State as 'ENABLED' | 'DISABLED') || 'DISABLED',
    invocations: totalInvocations,
    matchedEvents: totalMatchedEvents,
    failedInvocations: totalFailedInvocations,
    targetsCount,
    averageProcessingTime: 0, // Would need X-Ray tracing for accurate measurement
    tags: {}, // Would need separate API call to get tags
    monthlyCost,
    analysisDate: new Date().toISOString(),
  };
}

async function getStepFunctionMetric(
  stateMachineName: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/States',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'StateMachineArn',
        Value: stateMachineName,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Sum', 'Average'],
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}

async function getEventBridgeMetric(
  ruleName: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/Events',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'RuleName',
        Value: ruleName,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Sum', 'Average'],
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}

async function analyzeStepFunction(metrics: StepFunctionMetrics): Promise<OptimizationRecommendation | null> {
  // Skip state machines with exclusion tags
  if (isExcluded(metrics.tags)) {
    return null;
  }

  // Dead state machine detection
  if (isDeadStateMachine(metrics)) {
    return {
      resourceId: metrics.stateMachineName,
      resourceType: 'STEP_FUNCTIONS',
      currentConfiguration: {
        stateMachineType: metrics.stateMachineType,
        executionsStarted: metrics.executionsStarted,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: metrics.monthlyCost,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `State machine has started ${metrics.executionsStarted} executions in the last 14 days. Consider removing if no longer needed.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  // High failure rate detection
  if (hasHighFailureRate(metrics)) {
    const totalExecutions = metrics.executionsStarted;
    const failedExecutions = metrics.executionsFailed + metrics.executionsAborted + metrics.executionsTimedOut;
    const failureRate = totalExecutions > 0 ? (failedExecutions / totalExecutions * 100).toFixed(1) : '0';

    return {
      resourceId: metrics.stateMachineName,
      resourceType: 'STEP_FUNCTIONS',
      currentConfiguration: {
        executionFailureRate: failureRate + '%',
        totalFailures: failedExecutions,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        executionFailureRate: 'Target <5%',
        errorHandling: 'Review error handling and retry policies',
      },
      estimatedMonthlySavings: 0, // Indirect savings through improved reliability
      confidence: 'MEDIUM',
      actionType: 'MODIFY',
      reasoning: `State machine has ${failureRate}% execution failure rate. High failure rates can increase costs through unnecessary state transitions and may indicate workflow design issues.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  // Express vs Standard type optimization
  if (shouldOptimizeStateMachineType(metrics)) {
    const currentType = metrics.stateMachineType;
    const recommendedType = currentType === 'STANDARD' ? 'EXPRESS' : 'STANDARD';
    const savings = calculateStateMachineTypeSavings(metrics, recommendedType);

    if (savings > 0.1) { // Only recommend if savings > $0.10/month
      return {
        resourceId: metrics.stateMachineName,
        resourceType: 'STEP_FUNCTIONS',
        currentConfiguration: {
          stateMachineType: currentType,
          averageExecutionTime: metrics.averageExecutionTime,
          monthlyCost: metrics.monthlyCost,
        },
        recommendedConfiguration: {
          stateMachineType: recommendedType,
        },
        estimatedMonthlySavings: savings,
        confidence: 'MEDIUM',
        actionType: 'MODIFY',
        reasoning: getStateMachineTypeOptimizationReasoning(metrics, recommendedType),
        autoExecutable: false,
        tags: metrics.tags,
      };
    }
  }

  return null;
}

async function analyzeEventBridgeRule(metrics: EventBridgeMetrics): Promise<OptimizationRecommendation | null> {
  // Skip rules with exclusion tags
  if (isExcluded(metrics.tags)) {
    return null;
  }

  // Dead rule detection
  if (isDeadRule(metrics)) {
    return {
      resourceId: metrics.ruleName,
      resourceType: 'EVENTBRIDGE',
      currentConfiguration: {
        state: metrics.state,
        matchedEvents: metrics.matchedEvents,
        targetsCount: metrics.targetsCount,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: metrics.monthlyCost,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `EventBridge rule has matched ${metrics.matchedEvents} events in the last 14 days and is currently ${metrics.state}. Consider removing if no longer needed.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  // Disabled but active rule detection
  if (isDisabledButActiveRule(metrics)) {
    return {
      resourceId: metrics.ruleName,
      resourceType: 'EVENTBRIDGE',
      currentConfiguration: {
        state: metrics.state,
        matchedEvents: metrics.matchedEvents,
        invocations: metrics.invocations,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        state: 'Consider enabling or removing',
      },
      estimatedMonthlySavings: metrics.monthlyCost,
      confidence: 'MEDIUM',
      actionType: 'MODIFY',
      reasoning: `Rule is disabled but still receiving ${metrics.matchedEvents} matched events. This may indicate configuration issues or the rule should be re-enabled.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  // High failure rate detection
  if (hasHighEventBridgeFailureRate(metrics)) {
    const failureRate = metrics.invocations > 0
      ? (metrics.failedInvocations / metrics.invocations * 100).toFixed(1)
      : '0';

    return {
      resourceId: metrics.ruleName,
      resourceType: 'EVENTBRIDGE',
      currentConfiguration: {
        invocationFailureRate: failureRate + '%',
        totalFailures: metrics.failedInvocations,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        invocationFailureRate: 'Target <5%',
        targetConfiguration: 'Review target configurations and permissions',
      },
      estimatedMonthlySavings: 0, // Indirect savings through improved reliability
      confidence: 'MEDIUM',
      actionType: 'MODIFY',
      reasoning: `Rule has ${failureRate}% invocation failure rate. High failure rates may indicate target configuration issues and can impact system reliability.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  return null;
}

function isDeadStateMachine(metrics: StepFunctionMetrics): boolean {
  return metrics.executionsStarted === 0;
}

function hasHighFailureRate(metrics: StepFunctionMetrics): boolean {
  if (metrics.executionsStarted === 0) return false;

  const failedExecutions = metrics.executionsFailed + metrics.executionsAborted + metrics.executionsTimedOut;
  const failureRate = failedExecutions / metrics.executionsStarted;
  return failureRate > 0.1; // More than 10% failure rate
}

function shouldOptimizeStateMachineType(metrics: StepFunctionMetrics): boolean {
  // Express workflows are better for high-volume, short-duration workflows
  // Standard workflows are better for long-running, auditable workflows

  if (metrics.stateMachineType === 'STANDARD') {
    // Consider Express if executions are frequent and short
    return metrics.executionsStarted > 100 && metrics.averageExecutionTime < 5000; // < 5 seconds
  } else if (metrics.stateMachineType === 'EXPRESS') {
    // Consider Standard if executions are long-running or need full logging
    return metrics.averageExecutionTime > 300000; // > 5 minutes
  }

  return false;
}

function calculateStateMachineTypeSavings(metrics: StepFunctionMetrics, newType: 'STANDARD' | 'EXPRESS'): number {
  const currentCostPerTransition = metrics.stateMachineType === 'STANDARD'
    ? WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_STANDARD
    : WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_EXPRESS;

  const newCostPerTransition = newType === 'STANDARD'
    ? WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_STANDARD
    : WORKFLOW_PRICING.STEP_FUNCTIONS_STATE_TRANSITION_EXPRESS;

  const currentCost = metrics.stateTransitions * currentCostPerTransition * 2; // Monthly
  const newCost = metrics.stateTransitions * newCostPerTransition * 2;

  return currentCost - newCost;
}

function getStateMachineTypeOptimizationReasoning(metrics: StepFunctionMetrics, newType: 'STANDARD' | 'EXPRESS'): string {
  if (newType === 'EXPRESS') {
    return `State machine has ${metrics.executionsStarted} short executions (avg ${metrics.averageExecutionTime}ms). Express workflows offer lower per-state-transition costs for high-volume, short-duration workflows.`;
  } else {
    return `State machine has long-running executions (avg ${metrics.averageExecutionTime}ms). Standard workflows provide better value and full execution history for longer workflows.`;
  }
}

function isDeadRule(metrics: EventBridgeMetrics): boolean {
  return metrics.matchedEvents === 0 && metrics.state === 'ENABLED';
}

function isDisabledButActiveRule(metrics: EventBridgeMetrics): boolean {
  return metrics.state === 'DISABLED' && metrics.matchedEvents > 0;
}

function hasHighEventBridgeFailureRate(metrics: EventBridgeMetrics): boolean {
  if (metrics.invocations === 0) return false;

  const failureRate = metrics.failedInvocations / metrics.invocations;
  return failureRate > 0.1; // More than 10% failure rate
}