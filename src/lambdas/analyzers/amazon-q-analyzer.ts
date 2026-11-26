/**
 * Amazon Q Analyzer
 *
 * Analyzes Amazon Q Business applications and indices for cost optimization
 */

import {
  QBusinessClient,
  ListApplicationsCommand,
  GetApplicationCommand,
  ListIndicesCommand,
} from '@aws-sdk/client-qbusiness';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(QBusinessClient);

async function getAllApplications(): Promise<{ applicationId: string }[]> {
  const apps: { applicationId: string }[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListApplicationsCommand({ nextToken }));
      const items = response.applications || [];
      for (const a of items) {
        if (a.applicationId) {
          apps.push({ applicationId: a.applicationId });
        }
      }
      nextToken = response.nextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('Amazon Q ListApplications failed', error);
    throw error;
  }

  return apps;
}

export async function analyzeAmazonQ(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Amazon Q analysis');

  try {
    const applications = await getAllApplications();
const recommendations: OptimizationRecommendation[] = [];

    for (const app of applications) {
      try {
        const appDetail = await client.send(new GetApplicationCommand({ applicationId: app.applicationId }));
        const application = (appDetail as { application?: { applicationId?: string; displayName?: string; status?: string; Arn?: string } }).application;
        if (!application?.applicationId) continue;

        const recs: OptimizationRecommendation[] = [];

        if (application.status === 'FAILED' || application.status === 'CREATING') {
          recs.push({
            resourceId: application.applicationId,
            resourceType: 'AMAZON_Q',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Amazon Q application "${application.displayName || app.applicationId}" is ${application.status}. Review or remove if stuck.`,
            autoExecutable: false,
            currentConfiguration: { status: application.status },
            recommendedConfiguration: { action: 'Review application status' },
            tags: {},
          });
        }

        let indexCount = 0;
        let idxNextToken: string | undefined;
        do {
          const idxRes = await client.send(new ListIndicesCommand({
            applicationId: app.applicationId,
            nextToken: idxNextToken,
          }));
          indexCount += idxRes.indices?.length || 0;
          idxNextToken = idxRes.nextToken;
        } while (idxNextToken);

        if (indexCount > 10) {
          recs.push({
            resourceId: application.applicationId,
            resourceType: 'AMAZON_Q',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Amazon Q application "${application.displayName || app.applicationId}" has ${indexCount} indices. Review for consolidation.`,
            autoExecutable: false,
            currentConfiguration: { indexCount },
            recommendedConfiguration: { action: 'Review indices' },
            tags: {},
          });
        }

        recommendations.push(...recs);
      } catch (err) {
        logger.warn('Amazon Q GetApplication failed', { applicationId: app.applicationId });
      }
    }

    logger.info('Amazon Q analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Amazon Q analysis failed', error);
    return [];
  }
}
