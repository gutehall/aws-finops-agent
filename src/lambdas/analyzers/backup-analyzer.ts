/**
 * AWS Backup Analyzer
 * 
 * Analyzes AWS Backup vaults and recovery points for cost optimization opportunities
 */

import {
    BackupClient,
    ListBackupVaultsCommand,
    ListRecoveryPointsByBackupVaultCommand,
    type BackupVaultListMember,
    type RecoveryPointByBackupVault,
} from '@aws-sdk/client-backup';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const backupClient = regionalClient(BackupClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for AWS Backup
 */
export async function analyzeBackupServices(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting AWS Backup analysis...');

    try {
        const vaults = await getAllBackupVaults();
        logger.info(`Found ${vaults.length} backup vaults`);

        const recommendations: OptimizationRecommendation[] = [];

        // Parallelize analysis of all vaults
        const vaultAnalysisPromises = vaults
            .filter(vault => vault.BackupVaultName)
            .map(async (vault) => {
                try {
                    const [recoveryPoints, metrics] = await Promise.all([
                        getRecoveryPoints(vault.BackupVaultName!),
                        getBackupMetrics(vault.BackupVaultName!)
                    ]);
                    const rec = await analyzeBackupVault(vault, recoveryPoints, metrics);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing backup vault ${vault.BackupVaultName}:`, error);
                    return [];
                }
            });

        const vaultResults = await Promise.allSettled(vaultAnalysisPromises);
        for (const result of vaultResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} AWS Backup recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('AWS Backup analysis failed:', error);
        return [];
    }
}

async function getAllBackupVaults(): Promise<BackupVaultListMember[]> {
    const vaults: BackupVaultListMember[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListBackupVaultsCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await backupClient.send(command);

        if (response.BackupVaultList) {
            for (const vault of response.BackupVaultList) {
                vaults.push(vault);
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return vaults;
}

async function getRecoveryPoints(vaultName: string): Promise<RecoveryPointByBackupVault[]> {
    const recoveryPoints: RecoveryPointByBackupVault[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListRecoveryPointsByBackupVaultCommand({
            BackupVaultName: vaultName,
            NextToken: nextToken,
            MaxResults: 100,
        });
        const response = await backupClient.send(command);

        if (response.RecoveryPoints) {
            recoveryPoints.push(...response.RecoveryPoints);
        }

        nextToken = response.NextToken;
    } while (nextToken && recoveryPoints.length < 1000); // Limit to avoid excessive API calls

    return recoveryPoints;
}

async function getBackupMetrics(vaultName: string): Promise<{
    storageBytes: number;
    numberOfRecoveryPoints: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const storageResponse = await cloudwatchClient.send(new GetMetricStatisticsCommand({
            Namespace: 'AWS/Backup',
            MetricName: 'NumberOfRecoveryPoints',
            Dimensions: [{ Name: 'BackupVaultName', Value: vaultName }],
            StartTime: startTime,
            EndTime: endTime,
            Period: 86400,
            Statistics: ['Average'],
        }));

        const datapoints = storageResponse.Datapoints || [];
        const avgRecoveryPoints = datapoints.length > 0
            ? datapoints[datapoints.length - 1]!.Average || 0
            : 0;

        return {
            storageBytes: 0, // Would need additional API calls to get storage size
            numberOfRecoveryPoints: avgRecoveryPoints,
        };
    } catch (error) {
        logger.warn(`Could not fetch Backup metrics for ${vaultName}:`, error);
        return { storageBytes: 0, numberOfRecoveryPoints: 0 };
    }
}

async function analyzeBackupVault(
    vault: BackupVaultListMember,
    recoveryPoints: RecoveryPointByBackupVault[],
    metrics: { storageBytes: number; numberOfRecoveryPoints: number }
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!vault.BackupVaultName) return recommendations;

    // Check for vaults with many old recovery points
    const now = new Date();
    const oldRecoveryPoints = recoveryPoints.filter(rp => {
        if (!rp.CreationDate) return false;
        const ageInDays = (now.getTime() - rp.CreationDate.getTime()) / (1000 * 60 * 60 * 24);
        return ageInDays > 90;
    });

    if (oldRecoveryPoints.length > 10) {
        // Estimate cost: AWS Backup charges for storage (similar to S3)
        const estimatedMonthlyCost = oldRecoveryPoints.length * 0.10; // Approximate $0.10 per recovery point/month

        recommendations.push({
            resourceId: vault.BackupVaultName,
            resourceType: 'BACKUP',
            actionType: 'MODIFY',
            estimatedMonthlySavings: estimatedMonthlyCost * 0.3, // Assume 30% savings from cleanup
            confidence: 'MEDIUM',
            reasoning: `Backup vault has ${oldRecoveryPoints.length} recovery points older than 90 days. Consider implementing a lifecycle policy to automatically delete old recovery points.`,
            autoExecutable: false,
            currentConfiguration: { recoveryPointsCount: recoveryPoints.length, oldRecoveryPointsCount: oldRecoveryPoints.length },
            recommendedConfiguration: { enableLifecyclePolicy: true, retentionDays: 90 },
            tags: {},
        });
    }

    // Check for vaults with no recent backups
    const recentRecoveryPoints = recoveryPoints.filter(rp => {
        if (!rp.CreationDate) return false;
        const ageInDays = (now.getTime() - rp.CreationDate.getTime()) / (1000 * 60 * 60 * 24);
        return ageInDays < 30;
    });

    if (recoveryPoints.length > 0 && recentRecoveryPoints.length === 0) {
        recommendations.push({
            resourceId: vault.BackupVaultName,
            resourceType: 'BACKUP',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // No direct savings, but optimization opportunity
            confidence: 'LOW',
            reasoning: `Backup vault has no recent recovery points (last backup older than 30 days). Verify backup plans are running correctly.`,
            autoExecutable: false,
            currentConfiguration: { lastBackupDays: recoveryPoints[0]?.CreationDate ? Math.floor((now.getTime() - recoveryPoints[0].CreationDate.getTime()) / (1000 * 60 * 60 * 24)) : 0 },
            recommendedConfiguration: { verifyBackupPlans: true },
            tags: {},
        });
    }

    return recommendations;
}

