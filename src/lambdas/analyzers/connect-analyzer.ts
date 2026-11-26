/**
 * Amazon Connect Analyzer
 *
 * Analyzes Connect instances and contact flows for cost optimization
 */

import {
  ConnectClient,
  ListInstancesCommand,
  DescribeInstanceCommand,
  ListContactFlowModulesCommand,
  type InstanceSummary,
} from '@aws-sdk/client-connect';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(ConnectClient);

async function getAllInstances(): Promise<InstanceSummary[]> {
  const instances: InstanceSummary[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListInstancesCommand({ NextToken: nextToken }));
      const items = response.InstanceSummaryList || [];
      for (const inst of items) {
        if (inst.Id && inst.Arn) {
          instances.push(inst);
        }
      }
      nextToken = response.NextToken ?? undefined;
    } while (nextToken);
  } catch (error) {
    logger.error('Connect ListInstances failed', error);
    throw error;
  }

  return instances;
}

export async function analyzeConnect(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Connect analysis');

  try {
    const instances = await getAllInstances();
const recommendations: OptimizationRecommendation[] = [];

    for (const instance of instances) {
      if (!instance.Id || !instance.Arn) continue;

      try {
        const detail = await client.send(new DescribeInstanceCommand({ InstanceId: instance.Id }));
        const instanceDetail = detail.Instance;
        if (!instanceDetail) continue;

        const instanceRecs: OptimizationRecommendation[] = [];

        if (String(instanceDetail.InstanceStatus) === 'SUSPENDED') {
          instanceRecs.push({
            resourceId: instance.Arn,
            resourceType: 'CONNECT',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 0,
            confidence: 'MEDIUM',
            reasoning: `Connect instance "${instanceDetail.InstanceAlias || instance.Id}" is suspended. Consider terminating if no longer needed.`,
            autoExecutable: false,
            currentConfiguration: { status: 'SUSPENDED' },
            recommendedConfiguration: { action: 'Terminate if unused' },
            tags: {},
          });
        }

        let flowModuleCount = 0;
        let flowNextToken: string | undefined;
        do {
          const flowRes = await client.send(new ListContactFlowModulesCommand({
            InstanceId: instance.Id,
            NextToken: flowNextToken,
            MaxResults: 100,
          }));
          flowModuleCount += flowRes.ContactFlowModulesSummaryList?.length || 0;
          flowNextToken = flowRes.NextToken;
        } while (flowNextToken);

        if (flowModuleCount > 50) {
          instanceRecs.push({
            resourceId: instance.Arn,
            resourceType: 'CONNECT',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Connect instance has ${flowModuleCount} contact flow modules. Review and consolidate unused flows.`,
            autoExecutable: false,
            currentConfiguration: { contactFlowModuleCount: flowModuleCount },
            recommendedConfiguration: { action: 'Review flow modules' },
            tags: {},
          });
        }

        recommendations.push(...instanceRecs);
      } catch (err) {
        logger.warn('Connect instance details failed', { instanceId: instance.Id, error: err });
      }
    }

    logger.info('Connect analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Connect analysis failed', error);
    return [];
  }
}
