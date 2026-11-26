/**
 * ECR Analyzer
 *
 * Analyzes Amazon ECR repositories for cost optimization opportunities:
 * - Unused repositories (no images or very old images)
 * - Repositories with stale images that should be cleaned up
 */

import {
    ECRClient,
    DescribeRepositoriesCommand,
    DescribeImagesCommand,
    type Repository,
    type ImageDetail,
} from '@aws-sdk/client-ecr';
import { CloudWatchClient, GetMetricStatisticsCommand } from '@aws-sdk/client-cloudwatch';
import { logger } from '../../utils/logger.js';
import type { OptimizationRecommendation } from '../../types/index.js';
import { getConfig } from '../../config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const ecrClient = regionalClient(ECRClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for ECR
 */
export async function analyzeECRRepositories(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting ECR repositories analysis...');

    const recommendations: OptimizationRecommendation[] = [];

    try {
        const repositories = await getAllECRRepositories();
        logger.info(`Found ${repositories.length} ECR repositories`);

        const staleDaysConfig = await getConfig('ECR_STALE_IMAGE_DAYS');
        const staleDays = staleDaysConfig ? parseInt(staleDaysConfig, 10) || 90 : 90;

        for (const repo of repositories) {
            if (!repo.repositoryName) continue;

            try {
                const images = await getRepositoryImages(repo.repositoryName);
                const recs = await analyzeRepository(repo, images, staleDays);
                recommendations.push(...recs);
            } catch (error) {
                logger.error(`Error analyzing ECR repository ${repo.repositoryName}:`, error);
            }
        }
    } catch (error) {
        logger.error('ECR analysis failed:', error);
    }

    logger.info(`Generated ${recommendations.length} ECR recommendations`);
    return recommendations;
}

async function getAllECRRepositories(): Promise<Repository[]> {
    const repositories: Repository[] = [];
    let nextToken: string | undefined;

    do {
        const command = new DescribeRepositoriesCommand({
            nextToken,
            maxResults: 100,
        });
        const response = await ecrClient.send(command);

        if (response.repositories) {
            repositories.push(...response.repositories);
        }

        nextToken = response.nextToken;
    } while (nextToken);

    return repositories;
}

async function getRepositoryImages(repositoryName: string): Promise<ImageDetail[]> {
    const images: ImageDetail[] = [];
    let nextToken: string | undefined;

    do {
        const command = new DescribeImagesCommand({
            repositoryName,
            nextToken,
            maxResults: 100,
        });
        const response = await ecrClient.send(command);

        if (response.imageDetails) {
            images.push(...response.imageDetails);
        }

        nextToken = response.nextToken;
    } while (nextToken);

    return images;
}

async function analyzeRepository(
    repo: Repository,
    images: ImageDetail[],
    staleDays: number
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    const repositoryName = repo.repositoryName!;
    const resourceId = repo.repositoryArn || repositoryName;

    // No images at all → consider deleting repository
    if (images.length === 0) {
        recommendations.push({
            resourceId,
            resourceType: 'ECR',
            currentConfiguration: {
                repositoryName,
                imageCount: 0,
            },
            recommendedConfiguration: {
                action: 'Delete unused repository',
            },
            estimatedMonthlySavings: 1, // small but non-zero to surface
            confidence: 'HIGH',
            actionType: 'TERMINATE',
            reasoning: `ECR repository "${repositoryName}" has no images. Consider deleting to simplify your registry.`,
            autoExecutable: false,
            tags: {},
        });

        return recommendations;
    }

    // Find newest and oldest image push times
    const pushDates = images
        .map(img => img.imagePushedAt)
        .filter((d): d is Date => !!d);

    if (pushDates.length === 0) {
        return recommendations;
    }

    const newest = new Date(Math.max(...pushDates.map(d => d.getTime())));
    const oldest = new Date(Math.min(...pushDates.map(d => d.getTime())));

    const now = new Date();
    const diffDaysNewest = Math.floor((now.getTime() - newest.getTime()) / (1000 * 60 * 60 * 24));
    const diffDaysOldest = Math.floor((now.getTime() - oldest.getTime()) / (1000 * 60 * 60 * 24));

    // Estimate storage size from CloudWatch metrics (optional, best-effort)
    const sizeBytes = await getEstimatedRepositorySize(repositoryName);
    const sizeGB = sizeBytes / (1024 * 1024 * 1024);

    // Unused / very stale repository
    if (diffDaysNewest >= staleDays) {
        const estimatedSavings = Math.max(sizeGB * 0.10, 1); // ~$0.10/GB-month ballpark

        recommendations.push({
            resourceId,
            resourceType: 'ECR',
            currentConfiguration: {
                repositoryName,
                imageCount: images.length,
                lastImagePushedDaysAgo: diffDaysNewest,
                oldestImagePushedDaysAgo: diffDaysOldest,
                sizeGB: Number.isFinite(sizeGB) ? Number(sizeGB.toFixed(2)) : undefined,
            },
            recommendedConfiguration: {
                action: 'Delete repository or prune all images',
                targetRetentionDays: staleDays,
            },
            estimatedMonthlySavings: estimatedSavings,
            confidence: 'MEDIUM',
            actionType: 'TERMINATE',
            reasoning: `ECR repository "${repositoryName}" has no new images in ${diffDaysNewest} days and ${images.length} total images. Consider deleting or cleaning up to reduce storage and scanning costs.`,
            autoExecutable: false,
            tags: {},
        });
    } else if (diffDaysOldest >= staleDays) {
        // Repository is active, but contains very old images → suggest lifecycle policy
        const estimatedSavings = Math.max(sizeGB * 0.05, 1);

        recommendations.push({
            resourceId,
            resourceType: 'ECR',
            currentConfiguration: {
                repositoryName,
                imageCount: images.length,
                lastImagePushedDaysAgo: diffDaysNewest,
                oldestImagePushedDaysAgo: diffDaysOldest,
                sizeGB: Number.isFinite(sizeGB) ? Number(sizeGB.toFixed(2)) : undefined,
            },
            recommendedConfiguration: {
                action: 'Enable ECR lifecycle policy',
                policyExample: `Expire images older than ${staleDays} days or keep last N images per tag`,
            },
            estimatedMonthlySavings: estimatedSavings,
            confidence: 'MEDIUM',
            actionType: 'MODIFY',
            reasoning: `ECR repository "${repositoryName}" has images older than ${staleDays} days. Configure an ECR lifecycle policy to automatically clean up stale images and reduce storage costs.`,
            autoExecutable: false,
            tags: {},
        });
    }

    return recommendations;
}

async function getEstimatedRepositorySize(repositoryName: string): Promise<number> {
    try {
        const endTime = new Date();
        const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // last 7 days

        const response = await cloudwatchClient.send(
            new GetMetricStatisticsCommand({
                Namespace: 'AWS/ECR',
                MetricName: 'StorageSizeBytes',
                Dimensions: [
                    {
                        Name: 'RepositoryName',
                        Value: repositoryName,
                    },
                ],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Average'],
            })
        );

        const datapoints = response.Datapoints || [];
        if (!datapoints.length) return 0;

        // Use the last datapoint as the current size
        const last = datapoints[datapoints.length - 1]!;
        return last.Average || 0;
    } catch (error) {
        logger.warn(`Could not fetch ECR StorageSizeBytes metrics for ${repositoryName}:`, error);
        return 0;
    }
}


