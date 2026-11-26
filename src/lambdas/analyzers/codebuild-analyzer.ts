/**
 * AWS CodeBuild Analyzer
 *
 * Analyzes CodeBuild projects for cost optimization opportunities
 */

import {
  CodeBuildClient,
  ListProjectsCommand,
  BatchGetProjectsCommand,
  type Project,
} from '@aws-sdk/client-codebuild';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(CodeBuildClient);

const SVC = 'codebuild';
const CACHE_RETENTION_DAYS_THRESHOLD = () => thresholds.get(SVC, 'cache-retention-days-threshold', 7);
const LARGE_CACHE_THRESHOLD_GB = () => thresholds.get(SVC, 'large-cache-threshold-gb', 10);

async function getAllProjects(): Promise<Project[]> {
  const projects: Project[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListProjectsCommand({ nextToken }));
      const names = response.projects || [];
      if (names.length === 0) break;

      const batch = await client.send(
        new BatchGetProjectsCommand({ names })
      );
      const batchProjects = batch.projects || [];
      for (const p of batchProjects) {
        if (p.arn) {
          projects.push(p);
        }
      }
      nextToken = response.nextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('CodeBuild ListProjects failed', error);
    throw error;
  }

  return projects;
}

export async function analyzeCodeBuild(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting CodeBuild analysis');

  try {
    const projects = await getAllProjects();
const recommendations: OptimizationRecommendation[] = [];

    for (const project of projects) {
      if (!project.name || !project.arn) continue;

      const projectRecs: OptimizationRecommendation[] = [];

      if (project.cache?.type === 'LOCAL') {
        const cacheConfig = project.cache;
        const modes = cacheConfig.modes || [];
        if (modes.includes('LOCAL_CUSTOM_CACHE') || modes.includes('LOCAL_SOURCE_CACHE')) {
          const cacheLocation = project.cache.location;
          if (cacheLocation && cacheLocation.includes('cache')) {
            projectRecs.push({
              resourceId: project.arn,
              resourceType: 'CODEBUILD',
              actionType: 'MODIFY',
              estimatedMonthlySavings: 5,
              confidence: 'LOW',
              reasoning: `CodeBuild project "${project.name}" uses local cache. Consider cache retention policies to avoid unnecessary storage costs.`,
              autoExecutable: false,
              currentConfiguration: { cacheType: 'LOCAL', modes },
              recommendedConfiguration: { setCacheRetention: CACHE_RETENTION_DAYS_THRESHOLD() },
              tags: {},
            });
          }
        }
      }

      if (project.environment?.computeType && project.environment.computeType.startsWith('BUILD_GENERAL1_LARGE')) {
        projectRecs.push({
          resourceId: project.arn,
          resourceType: 'CODEBUILD',
          actionType: 'RESIZE',
          estimatedMonthlySavings: 15,
          confidence: 'MEDIUM',
          reasoning: `CodeBuild project "${project.name}" uses large compute (${project.environment.computeType}). Consider BUILD_GENERAL1_MEDIUM for non-critical builds.`,
          autoExecutable: false,
          currentConfiguration: { computeType: project.environment.computeType },
          recommendedConfiguration: { computeType: 'BUILD_GENERAL1_MEDIUM' },
          tags: {},
        });
      }

      if (project.lastModified && project.lastModified instanceof Date) {
        const daysSinceMod = (Date.now() - project.lastModified.getTime()) / (24 * 60 * 60 * 1000);
        if (daysSinceMod > 90) {
          projectRecs.push({
            resourceId: project.arn,
            resourceType: 'CODEBUILD',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `CodeBuild project "${project.name}" has not been modified in ${Math.floor(daysSinceMod)} days. Review if still needed.`,
            autoExecutable: false,
            currentConfiguration: { lastModified: project.lastModified.toISOString() },
            recommendedConfiguration: { action: 'Review or archive' },
            tags: {},
          });
        }
      }

      recommendations.push(...projectRecs);
    }

    logger.info('CodeBuild analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('CodeBuild analysis failed', error);
    return [];
  }
}
