/**
 * Amazon Inspector Analyzer
 *
 * Analyzes Inspector v2 scan scope and findings for cost optimization
 */

import {
  Inspector2Client,
  ListCoverageCommand,
  ListFindingsCommand,
} from '@aws-sdk/client-inspector2';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(Inspector2Client);

const HIGH_COVERAGE_EC2_THRESHOLD = 500;
const SCAN_FREQUENCY_DAILY = 'DAILY';

async function getCoverage(): Promise<{ resourceType?: string }[]> {
  const items: { resourceType?: string }[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListCoverageCommand({ nextToken }));
      items.push(...(response.coveredResources || []));
      nextToken = response.nextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('Inspector ListCoverage failed', error);
    throw error;
  }

  return items;
}

export async function analyzeInspector(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Inspector analysis');

  try {
    const coverage = await getCoverage();
const recommendations: OptimizationRecommendation[] = [];

    const ec2Count = coverage.filter(c => c.resourceType === 'AWS_EC2_INSTANCE').length;
    const ecrCount = coverage.filter(c => c.resourceType === 'AWS_ECR_CONTAINER_IMAGE').length;

    if (ec2Count > HIGH_COVERAGE_EC2_THRESHOLD) {
      recommendations.push({
        resourceId: 'Inspector-EC2-Coverage',
        resourceType: 'INSPECTOR',
        actionType: 'MODIFY',
        estimatedMonthlySavings: Math.min(ec2Count * 0.02, 200),
        confidence: 'MEDIUM',
        reasoning: `Inspector is scanning ${ec2Count} EC2 instances. Consider limiting coverage to production or high-risk instances to reduce costs.`,
        autoExecutable: false,
        currentConfiguration: { ec2InstanceCount: ec2Count },
        recommendedConfiguration: { action: 'Review and scope coverage' },
        tags: {},
      });
    }

    if (ecrCount > 100) {
      recommendations.push({
        resourceId: 'Inspector-ECR-Coverage',
        resourceType: 'INSPECTOR',
        actionType: 'MODIFY',
        estimatedMonthlySavings: Math.min(ecrCount * 0.05, 100),
        confidence: 'MEDIUM',
        reasoning: `Inspector is scanning ${ecrCount} ECR images. Consider scanning only images deployed to production.`,
        autoExecutable: false,
        currentConfiguration: { ecrImageCount: ecrCount },
        recommendedConfiguration: { action: 'Scope ECR scan coverage' },
        tags: {},
      });
    }

    let findingsCount = 0;
    let nextToken: string | undefined;
    do {
      const findRes = await client.send(new ListFindingsCommand({
        filterCriteria: {
          findingStatus: [{ comparison: 'EQUALS', value: 'ACTIVE' }],
        },
        nextToken,
        maxResults: 100,
      }));
      findingsCount += findRes.findings?.length || 0;
      nextToken = findRes.nextToken;
    } while (nextToken && findingsCount < 1000);

    if (findingsCount > 500) {
      recommendations.push({
        resourceId: 'Inspector-Findings',
        resourceType: 'INSPECTOR',
        actionType: 'MODIFY',
        estimatedMonthlySavings: 0,
        confidence: 'LOW',
        reasoning: `Inspector has ${findingsCount}+ active findings. Remediate critical/high findings to reduce scan noise and potential scan costs.`,
        autoExecutable: false,
        currentConfiguration: { activeFindingsCount: findingsCount },
        recommendedConfiguration: { action: 'Remediate findings' },
        tags: {},
      });
    }

    logger.info('Inspector analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Inspector analysis failed', error);
    return [];
  }
}
