/**
 * AWS Outposts Analyzer
 *
 * Analyzes Outposts capacity utilization
 */

import {
  OutpostsClient,
  ListOutpostsCommand,
  ListSitesCommand,
  GetOutpostCommand,
  type Outpost,
} from '@aws-sdk/client-outposts';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(OutpostsClient);

async function getAllOutposts(): Promise<Outpost[]> {
  const outposts: Outpost[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListOutpostsCommand({ NextToken: nextToken, MaxResults: 100 }));
      const items = response.Outposts || [];
      for (const o of items) {
        if (o.OutpostId && o.OutpostArn) {
          outposts.push(o);
        }
      }
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('Outposts ListOutposts failed', error);
    throw error;
  }

  return outposts;
}

export async function analyzeOutposts(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Outposts analysis');

  try {
    const outposts = await getAllOutposts();
const recommendations: OptimizationRecommendation[] = [];

    for (const outpost of outposts) {
      if (!outpost.OutpostId || !outpost.OutpostArn) continue;

      try {
        const detail = await client.send(new GetOutpostCommand({ OutpostId: outpost.OutpostId }));
        const o = detail.Outpost;
        if (!o) continue;

        const recs: OptimizationRecommendation[] = [];

        if (o.LifeCycleStatus === 'Available' && outposts.length > 1) {
          recs.push({
            resourceId: o.OutpostArn ?? o.OutpostId ?? 'unknown',
            resourceType: 'OUTPOSTS',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Outposts rack "${o.Name ?? o.OutpostId ?? 'unknown'}" is available. With ${outposts.length} total Outposts, verify capacity planning.`,
            autoExecutable: false,
            currentConfiguration: { lifeCycleStatus: o.LifeCycleStatus, totalOutposts: outposts.length },
            recommendedConfiguration: { action: 'Review capacity utilization' },
            tags: {},
          });
        }

        recommendations.push(...recs);
      } catch (err) {
        logger.warn('Outposts GetOutpost failed', { outpostId: outpost.OutpostId });
      }
    }

    logger.info('Outposts analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Outposts analysis failed', error);
    return [];
  }
}
