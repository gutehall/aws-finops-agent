/**
 * Amazon Timestream Analyzer
 *
 * Analyzes Timestream databases and tables for retention and magnetic store optimization
 */

import {
  TimestreamWriteClient,
  ListDatabasesCommand,
  ListTablesCommand,
  DescribeDatabaseCommand,
  DescribeTableCommand,
} from '@aws-sdk/client-timestream-write';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(TimestreamWriteClient);

const SVC = 'timestream';
const MAGNETIC_RETENTION_DAYS_THRESHOLD = () => thresholds.get(SVC, 'magnetic-retention-days-threshold', 730);
const MEMORY_RETENTION_HOURS_THRESHOLD = () => thresholds.get(SVC, 'memory-retention-hours-threshold', 8766);

async function getAllDatabases(): Promise<string[]> {
  const dbIds: string[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListDatabasesCommand({ NextToken: nextToken }));
      for (const db of response.Databases || []) {
        if (db.DatabaseName) {
          dbIds.push(db.DatabaseName);
        }
      }
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    logger.error('Timestream ListDatabases failed', error);
    throw error;
  }

  return dbIds;
}

async function getTablesForDb(databaseName: string): Promise<string[]> {
  const tables: string[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListTablesCommand({
        DatabaseName: databaseName,
        NextToken: nextToken,
      }));
      for (const t of response.Tables || []) {
        if (t.TableName) tables.push(t.TableName);
      }
      nextToken = response.NextToken;
    } while (nextToken);
  } catch (error) {
    logger.warn('Timestream ListTables failed', { databaseName, error });
  }

  return tables;
}

export async function analyzeTimestream(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting Timestream analysis');

  try {
    const databases = await getAllDatabases();
const recommendations: OptimizationRecommendation[] = [];

    for (const dbName of databases) {
      try {
        const dbDesc = await client.send(new DescribeDatabaseCommand({ DatabaseName: dbName }));
        const dbArn = dbDesc.Database?.Arn;

        const tables = await getTablesForDb(dbName);

        for (const tableName of tables) {
          try {
            const tableDesc = await client.send(new DescribeTableCommand({
              DatabaseName: dbName,
              TableName: tableName,
            }));
            const table = tableDesc.Table;
            if (!table) continue;

            const retentionProps = table.RetentionProperties;
            if (!retentionProps) continue;

            const magneticRetention = retentionProps.MagneticStoreRetentionPeriodInDays ?? 0;
            const memoryRetention = retentionProps.MemoryStoreRetentionPeriodInHours ?? 0;

            if (magneticRetention > MAGNETIC_RETENTION_DAYS_THRESHOLD()) {
              recommendations.push({
                resourceId: table.Arn || `${dbName}/${tableName}`,
                resourceType: 'TIMESTREAM',
                actionType: 'MODIFY',
                estimatedMonthlySavings: Math.min(magneticRetention * 0.01, 50),
                confidence: 'MEDIUM',
                reasoning: `Timestream table ${tableName} has magnetic store retention of ${magneticRetention} days. Consider reducing to ${MAGNETIC_RETENTION_DAYS_THRESHOLD()} days if long-term storage is not required.`,
                autoExecutable: false,
                currentConfiguration: { magneticStoreRetentionDays: magneticRetention },
                recommendedConfiguration: { magneticStoreRetentionDays: MAGNETIC_RETENTION_DAYS_THRESHOLD() },
                tags: {},
              });
            }

            if (memoryRetention > MEMORY_RETENTION_HOURS_THRESHOLD()) {
              recommendations.push({
                resourceId: table.Arn || `${dbName}/${tableName}`,
                resourceType: 'TIMESTREAM',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 10,
                confidence: 'LOW',
                reasoning: `Timestream table ${tableName} has memory store retention of ${memoryRetention} hours. Hot storage is expensive; consider shorter retention for non-critical data.`,
                autoExecutable: false,
                currentConfiguration: { memoryStoreRetentionHours: memoryRetention },
                recommendedConfiguration: { memoryStoreRetentionHours: 24 },
                tags: {},
              });
            }
          } catch (err) {
    // Best effort: ignore this failure.
}
        }
      } catch (err) {
        logger.warn('Timestream DescribeDatabase failed', { databaseName: dbName });
      }
    }

    logger.info('Timestream analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('Timestream analysis failed', error);
    return [];
  }
}
