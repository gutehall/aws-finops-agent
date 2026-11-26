/**
 * Amazon WorkSpaces Analyzer
 *
 * Analyzes WorkSpaces for idle instances and bundle optimization
 */

import {
  WorkSpacesClient,
  DescribeWorkspacesCommand,
  DescribeWorkspaceBundlesCommand,
  type Workspace,
} from '@aws-sdk/client-workspaces';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(WorkSpacesClient);

const SVC = 'workspaces';
const IDLE_DAYS_THRESHOLD = () => thresholds.get(SVC, 'idle-days-threshold', 30);

async function getAllWorkspaces(): Promise<Workspace[]> {
  const workspaces: Workspace[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new DescribeWorkspacesCommand({ NextToken: nextToken }));
      const items = response.Workspaces || [];
      for (const ws of items) {
        if (ws.WorkspaceId && ws.DirectoryId) {
          workspaces.push(ws);
        }
      }
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('WorkSpaces DescribeWorkspaces failed', error);
    throw error;
  }

  return workspaces;
}

export async function analyzeWorkSpaces(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting WorkSpaces analysis');

  try {
    const workspaces = await getAllWorkspaces();
const recommendations: OptimizationRecommendation[] = [];

    for (const ws of workspaces) {
      if (!ws.WorkspaceId) continue;

      const recs: OptimizationRecommendation[] = [];

      if (ws.State === 'STOPPED' || ws.State === 'STOPPING') {
        recs.push({
          resourceId: ws.WorkspaceId,
          resourceType: 'WORKSPACES',
          actionType: 'MODIFY',
          estimatedMonthlySavings: 0,
          confidence: 'LOW',
          reasoning: `WorkSpace ${ws.WorkspaceId} is ${ws.State}. Consider terminating if permanently unused.`,
          autoExecutable: false,
          currentConfiguration: { state: ws.State },
          recommendedConfiguration: { action: 'Review and terminate if unused' },
          tags: {},
        });
      }

      const wsProps = (ws as { WorkspaceProperties?: { ComputeTypeName?: string }; RunningMode?: string; LastUserActivityTimestamp?: Date | string }).WorkspaceProperties;
      const runningMode = (ws as { RunningMode?: string }).RunningMode;
      const lastUserActivity = (ws as { LastUserActivityTimestamp?: Date | string }).LastUserActivityTimestamp;

      if (runningMode === 'ALWAYS_ON' && wsProps?.ComputeTypeName?.includes('PERFORMANCE')) {
        recs.push({
          resourceId: ws.WorkspaceId,
          resourceType: 'WORKSPACES',
          actionType: 'RESIZE',
          estimatedMonthlySavings: 20,
          confidence: 'MEDIUM',
          reasoning: `WorkSpace ${ws.WorkspaceId} uses performance bundle (ALWAYS_ON). Consider VALUE or STANDARD for non-power users.`,
          autoExecutable: false,
          currentConfiguration: { runningMode, computeType: wsProps?.ComputeTypeName },
          recommendedConfiguration: { computeType: 'VALUE' },
          tags: {},
        });
      }

      if (lastUserActivity) {
        const lastActivity = lastUserActivity instanceof Date ? lastUserActivity : new Date(lastUserActivity);
        const daysIdle = (Date.now() - lastActivity.getTime()) / (24 * 60 * 60 * 1000);
        if (daysIdle > IDLE_DAYS_THRESHOLD() && ws.State === 'AVAILABLE') {
          recs.push({
            resourceId: ws.WorkspaceId,
            resourceType: 'WORKSPACES',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 30,
            confidence: 'MEDIUM',
            reasoning: `WorkSpace ${ws.WorkspaceId} has no user activity for ${Math.floor(daysIdle)} days. Consider terminating or switching to AUTO_STOP.`,
            autoExecutable: false,
            currentConfiguration: { lastUserActivity: lastActivity.toISOString(), state: ws.State },
            recommendedConfiguration: { action: 'Switch to AUTO_STOP or terminate' },
            tags: {},
          });
        }
      }

      recommendations.push(...recs);
    }

    logger.info('WorkSpaces analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('WorkSpaces analysis failed', error);
    return [];
  }
}
