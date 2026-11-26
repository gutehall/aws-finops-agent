/**
 * AWS KMS Analyzer
 *
 * Analyzes KMS keys for unused keys and rotation compliance
 */

import {
  KMSClient,
  ListKeysCommand,
  DescribeKeyCommand,
  ListAliasesCommand,
  type KeyMetadata,
} from '@aws-sdk/client-kms';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(KMSClient);

const ALIAS_PREFIXES_TO_SKIP = ['alias/aws/'];

async function getAllKeys(): Promise<KeyMetadata[]> {
  const keys: KeyMetadata[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const response = await client.send(new ListKeysCommand({ Limit: 100, Marker: nextToken }));
      const keyIds = response.Keys || [];

      for (const k of keyIds) {
        if (!k.KeyId) continue;
        try {
          const desc = await client.send(new DescribeKeyCommand({ KeyId: k.KeyId }));
          const metadata = desc.KeyMetadata;
          if (metadata && metadata.KeyState !== 'PendingDeletion' && metadata.KeyState !== 'Disabled') {
            keys.push(metadata);
          }
        } catch (err) {
    // Best effort: ignore this failure.
}
      }
      nextToken = response.NextMarker ?? undefined;
    } while (nextToken);
  } catch (error) {
    logger.error('KMS ListKeys failed', error);
    throw error;
  }

  return keys;
}

export async function analyzeKMS(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting KMS analysis');

  try {
    const keys = await getAllKeys();
const recommendations: OptimizationRecommendation[] = [];
    let aliasNextToken: string | undefined;
    const keyAliases = new Map<string, string[]>();

    do {
      const aliasRes = await client.send(new ListAliasesCommand({ Limit: 100, Marker: aliasNextToken }));
      for (const a of aliasRes.Aliases || []) {
        if (a.TargetKeyId && a.AliasName && !ALIAS_PREFIXES_TO_SKIP.some(p => a.AliasName?.startsWith(p))) {
          const list = keyAliases.get(a.TargetKeyId) || [];
          list.push(a.AliasName);
          keyAliases.set(a.TargetKeyId, list);
        }
      }
      aliasNextToken = aliasRes.NextMarker ?? undefined;
    } while (aliasNextToken);

    for (const key of keys) {
      if (!key.KeyId || !key.Arn) continue;

      const recs: OptimizationRecommendation[] = [];

      if (key.KeyManager === 'AWS') continue;

      const keyRotationEnabled = (key as { KeyRotationEnabled?: boolean }).KeyRotationEnabled;
      if (!keyRotationEnabled && key.KeyUsage === 'ENCRYPT_DECRYPT') {
        recs.push({
          resourceId: key.Arn,
          resourceType: 'KMS',
          actionType: 'MODIFY',
          estimatedMonthlySavings: 0,
          confidence: 'MEDIUM',
          reasoning: `Customer-managed KMS key ${key.KeyId} has automatic key rotation disabled. Enable rotation for security compliance.`,
          autoExecutable: false,
            currentConfiguration: { keyRotationEnabled: keyRotationEnabled ?? false },
          recommendedConfiguration: { keyRotationEnabled: true },
          tags: {},
        });
      }

      const aliases = keyAliases.get(key.KeyId) || [];
      if (aliases.length === 0 && key.KeyManager === 'CUSTOMER') {
        recs.push({
          resourceId: key.Arn,
          resourceType: 'KMS',
          actionType: 'MODIFY',
          estimatedMonthlySavings: 1,
          confidence: 'LOW',
          reasoning: `KMS key ${key.KeyId} has no aliases. Verify it is still in use; unused keys cost $1/month.`,
          autoExecutable: false,
          currentConfiguration: { aliasCount: 0 },
          recommendedConfiguration: { action: 'Verify usage or schedule for deletion' },
          tags: {},
        });
      }

      recommendations.push(...recs);
    }

    logger.info('KMS analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('KMS analysis failed', error);
    return [];
  }
}
