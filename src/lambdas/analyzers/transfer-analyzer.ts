/**
 * AWS Transfer Family Analyzer
 *
 * Analyzes Transfer servers for idle instances and user count
 */

import {
  TransferClient,
  ListServersCommand,
  DescribeServerCommand,
  ListUsersCommand,
  type ListedServer,
} from '@aws-sdk/client-transfer';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(TransferClient);

async function getAllServers(): Promise<ListedServer[]> {
  const servers: ListedServer[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListServersCommand({ MaxResults: 100, NextToken: nextToken }));
      const items = response.Servers || [];
      for (const s of items) {
        if (s.ServerId && s.Arn) {
          servers.push(s);
        }
      }
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('Transfer ListServers failed', error);
    throw error;
  }

  return servers;
}

async function getUserCount(serverId: string): Promise<number> {
  let count = 0;
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListUsersCommand({
        ServerId: serverId,
        MaxResults: 100,
        NextToken: nextToken,
      }));
      count += response.Users?.length || 0;
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    // Best effort: ignore this failure.
}

  return count;
}

export async function analyzeTransfer(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Transfer analysis');

  try {
    const servers = await getAllServers();
const recommendations: OptimizationRecommendation[] = [];

    for (const server of servers) {
      if (!server.ServerId) continue;

      try {
        const desc = await client.send(new DescribeServerCommand({ ServerId: server.ServerId }));
        const srv = desc.Server;
        if (!srv || !srv.ServerId) continue;

        const recs: OptimizationRecommendation[] = [];

        if (srv.State === 'OFFLINE' || srv.State === 'STOP_FAILED') {
          recs.push({
            resourceId: srv.Arn || server.ServerId,
            resourceType: 'TRANSFER',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 25,
            confidence: 'MEDIUM',
            reasoning: `Transfer server ${server.ServerId} is ${srv.State}. Terminate if no longer needed.`,
            autoExecutable: false,
            currentConfiguration: { state: srv.State },
            recommendedConfiguration: { action: 'Terminate if unused' },
            tags: {},
          });
        }

        const userCount = await getUserCount(server.ServerId);
        if (userCount === 0 && srv.State === 'ONLINE') {
          recs.push({
            resourceId: srv.Arn || server.ServerId,
            resourceType: 'TRANSFER',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 25,
            confidence: 'MEDIUM',
            reasoning: `Transfer server ${server.ServerId} has no users. Consider stopping or terminating.`,
            autoExecutable: false,
            currentConfiguration: { userCount: 0, state: srv.State },
            recommendedConfiguration: { action: 'Stop or terminate' },
            tags: {},
          });
        }

        recommendations.push(...recs);
      } catch (err) {
        logger.warn('Transfer DescribeServer failed', { serverId: server.ServerId });
      }
    }

    logger.info('Transfer analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Transfer analysis failed', error);
    return [];
  }
}
