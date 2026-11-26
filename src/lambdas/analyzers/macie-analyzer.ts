/**
 * Macie Analyzer
 * 
 * Analyzes Amazon Macie for cost optimization opportunities
 */

import {
    Macie2Client,
    GetMacieSessionCommand,
    ListClassificationJobsCommand,
    DescribeClassificationJobCommand,
    GetUsageTotalsCommand,
    DescribeBucketsCommand,
    type UsageTotal,
    JobStatus,
    type JobSummary,
} from '@aws-sdk/client-macie2';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const macieClient = regionalClient(Macie2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for Macie
 */
export async function analyzeMacie(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Macie analysis...');

    try {
        const recommendations: OptimizationRecommendation[] = [];

        // Check if Macie is enabled
        const sessionStatus = await getMacieSessionStatus();
        if (!sessionStatus.enabled) {
            logger.info('Macie is not enabled in this account/region');
            return recommendations;
        }

        // Get usage totals and classification jobs
        const [usageTotals, classificationJobs] = await Promise.all([
            getUsageTotals(),
            getClassificationJobs(),
        ]);

        logger.info(`Found ${classificationJobs.length} classification jobs`);

        // Analyze overall Macie usage
        const usageRecs = await analyzeUsage(usageTotals);
        recommendations.push(...usageRecs);

        // Analyze classification jobs
        const jobAnalysisPromises = classificationJobs.map(async (job) => {
            try {
                const jobDetails = await getJobDetails(job.jobId!);
                const jobRecs = await analyzeClassificationJob(job, jobDetails);
                return jobRecs;
            } catch (error) {
                logger.error(`Error analyzing Macie job ${job.jobId}:`, error);
                return [];
            }
        });

        const jobResults = await Promise.allSettled(jobAnalysisPromises);
        for (const result of jobResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        // Analyze S3 bucket coverage
        const bucketRecs = await analyzeS3Coverage();
        recommendations.push(...bucketRecs);

        logger.info(`Generated ${recommendations.length} Macie recommendations`);
        return recommendations;
    } catch (error) {
        // Macie might not be available in all regions or accounts
        if ((error as any).name === 'AccessDeniedException' || (error as any).name === 'Macie2Exception') {
            logger.info('Macie is not enabled or accessible in this account/region');
            return [];
        }
        logger.error('Macie analysis failed:', error);
        return [];
    }
}

interface MacieSessionStatus {
    enabled: boolean;
    status: string;
    findingPublishingFrequency: string;
}

async function getMacieSessionStatus(): Promise<MacieSessionStatus> {
    try {
        const command = new GetMacieSessionCommand({});
        const response = await macieClient.send(command);

        return {
            enabled: response.status === 'ENABLED',
            status: response.status || 'UNKNOWN',
            findingPublishingFrequency: response.findingPublishingFrequency || 'FIFTEEN_MINUTES',
        };
    } catch (error) {
        if ((error as any).name === 'AccessDeniedException') {
            return { enabled: false, status: 'NOT_ENABLED', findingPublishingFrequency: '' };
        }
        throw error;
    }
}

async function getUsageTotals(): Promise<UsageTotal[]> {
    try {
        const command = new GetUsageTotalsCommand({});
        const response = await macieClient.send(command);
        return response.usageTotals || [];
    } catch (error) {
        logger.warn('Could not get Macie usage totals:', error);
        return [];
    }
}

async function getClassificationJobs(): Promise<JobSummary[]> {
    const jobs: JobSummary[] = [];
    let nextToken: string | undefined;

    try {
        do {
            const command = new ListClassificationJobsCommand({
                nextToken,
                maxResults: 50,
            });
            const response = await macieClient.send(command);

            if (response.items) {
                jobs.push(...response.items);
            }

            nextToken = response.nextToken;
        } while (nextToken);
    } catch (error) {
        logger.error('Error listing Macie classification jobs:', error);
    }

    return jobs;
}

interface JobDetails {
    name: string;
    jobType: string;
    jobStatus: JobStatus | undefined;
    s3BucketCount: number;
    samplingPercentage: number;
    scheduleFrequency: string;
    lastRunTime: Date | undefined;
    createdAt: Date | undefined;
}

async function getJobDetails(jobId: string): Promise<JobDetails | null> {
    try {
        const command = new DescribeClassificationJobCommand({ jobId });
        const response = await macieClient.send(command);

        const s3JobDefinition = response.s3JobDefinition;
        const bucketDefinitions = s3JobDefinition?.bucketDefinitions || [];
        const bucketCount = bucketDefinitions.reduce((count: number, def: { buckets?: string[] }) => count + (def.buckets?.length || 0), 0);

        return {
            name: response.name || jobId,
            jobType: response.jobType || 'UNKNOWN',
            jobStatus: response.jobStatus,
            s3BucketCount: bucketCount,
            samplingPercentage: response.samplingPercentage || 100,
            scheduleFrequency: response.scheduleFrequency?.dailySchedule ? 'DAILY' :
                response.scheduleFrequency?.weeklySchedule ? 'WEEKLY' :
                response.scheduleFrequency?.monthlySchedule ? 'MONTHLY' : 'ONE_TIME',
            lastRunTime: response.lastRunTime,
            createdAt: response.createdAt,
        };
    } catch (error) {
        logger.warn(`Could not get Macie job details for ${jobId}:`, error);
        return null;
    }
}

async function analyzeUsage(usageTotals: UsageTotal[]): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    // Calculate total costs from usage
    let totalCost = 0;
    let sensitiveDataDiscoveryCost = 0;
    const s3ObjectCost = 0;

    for (const usage of usageTotals) {
        const amount = usage.estimatedCost ? parseFloat(usage.estimatedCost) : 0;
        totalCost += amount;

        if (usage.type === 'SENSITIVE_DATA_DISCOVERY') {
            sensitiveDataDiscoveryCost = amount;
        } else if (usage.type === 'AUTOMATED_SENSITIVE_DATA_DISCOVERY') {
            sensitiveDataDiscoveryCost += amount;
        }
    }

    // High overall Macie costs
    if (totalCost > 100) {
        recommendations.push({
            resourceId: 'Amazon Macie',
            resourceType: 'MACIE',
            actionType: 'MODIFY',
            estimatedMonthlySavings: totalCost * 0.2, // Assume 20% optimization potential
            confidence: 'MEDIUM',
            reasoning: `Macie estimated cost is $${totalCost.toFixed(2)}/month. Review scanning scope and frequency to optimize costs.`,
            autoExecutable: false,
            currentConfiguration: { estimatedMonthlyCost: totalCost, sensitiveDataDiscoveryCost },
            recommendedConfiguration: { action: 'Review scanning scope and frequency' },
            tags: {},
        });
    }

    // High sensitive data discovery costs
    if (sensitiveDataDiscoveryCost > 200) {
        recommendations.push({
            resourceId: 'Amazon Macie - Sensitive Data Discovery',
            resourceType: 'MACIE',
            actionType: 'MODIFY',
            estimatedMonthlySavings: sensitiveDataDiscoveryCost * 0.3,
            confidence: 'MEDIUM',
            reasoning: `Macie Sensitive Data Discovery is costing $${sensitiveDataDiscoveryCost.toFixed(2)}/month. Consider using sampling instead of full scans, or reducing scan frequency.`,
            autoExecutable: false,
            currentConfiguration: { sensitiveDataDiscoveryCost },
            recommendedConfiguration: { action: 'Enable sampling or reduce frequency' },
            tags: {},
        });
    }

    return recommendations;
}

async function analyzeClassificationJob(
    job: JobSummary,
    details: JobDetails | null
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!job.jobId) return recommendations;

    const jobName = details?.name || job.jobId;

    // Check for paused or cancelled jobs that might still have costs
    if (job.jobStatus === 'PAUSED') {
        recommendations.push({
            resourceId: job.jobId,
            resourceType: 'MACIE',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Macie classification job "${jobName}" is paused. Consider deleting if no longer needed.`,
            autoExecutable: false,
            currentConfiguration: { status: 'PAUSED', jobType: details?.jobType },
            recommendedConfiguration: { action: 'Delete if not needed' },
            tags: {},
        });
    }

    // Check for jobs scanning many buckets
    if (details && details.s3BucketCount > 20) {
        recommendations.push({
            resourceId: job.jobId,
            resourceType: 'MACIE',
            actionType: 'MODIFY',
            estimatedMonthlySavings: details.s3BucketCount * 0.5, // Rough estimate
            confidence: 'LOW',
            reasoning: `Macie job "${jobName}" scans ${details.s3BucketCount} S3 buckets. Consider limiting scope to critical buckets only.`,
            autoExecutable: false,
            currentConfiguration: { bucketCount: details.s3BucketCount, jobType: details.jobType },
            recommendedConfiguration: { action: 'Limit scope to critical buckets' },
            tags: {},
        });
    }

    // Check for full scans (no sampling)
    if (details && details.samplingPercentage === 100 && details.scheduleFrequency !== 'ONE_TIME') {
        recommendations.push({
            resourceId: job.jobId,
            resourceType: 'MACIE',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 50, // Approximate savings from sampling
            confidence: 'MEDIUM',
            reasoning: `Macie job "${jobName}" scans 100% of objects on a ${details.scheduleFrequency.toLowerCase()} schedule. Consider using sampling (e.g., 10-20%) to reduce costs.`,
            autoExecutable: false,
            currentConfiguration: { samplingPercentage: 100, scheduleFrequency: details.scheduleFrequency },
            recommendedConfiguration: { samplingPercentage: 20 },
            tags: {},
        });
    }

    // Check for daily scheduled jobs
    if (details && details.scheduleFrequency === 'DAILY') {
        recommendations.push({
            resourceId: job.jobId,
            resourceType: 'MACIE',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 30, // Approximate savings from reducing frequency
            confidence: 'LOW',
            reasoning: `Macie job "${jobName}" runs daily. Consider weekly or monthly scans unless daily detection is required.`,
            autoExecutable: false,
            currentConfiguration: { scheduleFrequency: 'DAILY' },
            recommendedConfiguration: { scheduleFrequency: 'WEEKLY' },
            tags: {},
        });
    }

    // Check for old jobs that haven't run recently
    if (details && details.lastRunTime && details.jobStatus === 'RUNNING') {
        const daysSinceLastRun = Math.floor((Date.now() - details.lastRunTime.getTime()) / (1000 * 60 * 60 * 24));
        if (daysSinceLastRun > 30) {
            recommendations.push({
                resourceId: job.jobId,
                resourceType: 'MACIE',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `Macie job "${jobName}" hasn't run in ${daysSinceLastRun} days. Review if the job is still needed or misconfigured.`,
                autoExecutable: false,
                currentConfiguration: { lastRunDaysAgo: daysSinceLastRun, status: details.jobStatus },
                recommendedConfiguration: { action: 'Review job configuration' },
                tags: {},
            });
        }
    }

    return recommendations;
}

async function analyzeS3Coverage(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        // Get list of S3 buckets being monitored by Macie
        const command = new DescribeBucketsCommand({ maxResults: 100 });
        const response = await macieClient.send(command);

        const bucketCount = response.buckets?.length || 0;

        // High number of buckets being monitored
        if (bucketCount > 50) {
            // Macie charges per GB scanned, more buckets = more cost
            recommendations.push({
                resourceId: 'Amazon Macie - S3 Coverage',
                resourceType: 'MACIE',
                actionType: 'MODIFY',
                estimatedMonthlySavings: bucketCount * 0.5, // Rough estimate
                confidence: 'LOW',
                reasoning: `Macie is monitoring ${bucketCount} S3 buckets. Consider reducing scope to buckets with sensitive data only.`,
                autoExecutable: false,
                currentConfiguration: { monitoredBucketCount: bucketCount },
                recommendedConfiguration: { action: 'Limit to sensitive data buckets' },
                tags: {},
            });
        }
    } catch (error) {
        logger.warn('Could not analyze Macie S3 coverage:', error);
    }

    return recommendations;
}
