/**
 * OpenSearch Analyzer
 *
 * Analyzes OpenSearch domains for cost optimization opportunities
 */

import {
  OpenSearchClient,
  ListDomainNamesCommand,
  DescribeDomainCommand,
  ListTagsCommand,
  type DomainStatus,
} from '@aws-sdk/client-opensearch';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type WasteDetectionResult,
  type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote } from '../services/aws-pricing-service.js';
import { getConfig } from '../config.js';
import { logger } from '../utils/logger.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { isExcluded as isExcludedByTags, recordIdentity } from '../identity.js';

const osClient = regionalClient(OpenSearchClient);
const cwClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

// Fallback monthly pricing by instance family (eu-west-1 on-demand)
const INSTANCE_FAMILY_PRICING: Record<string, number> = {
  't3': 30,
  'm5': 100,
  'm6g': 90,
  'r5': 180,
  'r6g': 160,
  'c5': 80,
  'c6g': 72,
};

// Minimum storage GB to recommend UltraWarm tiering
const ULTRAWARM_STORAGE_THRESHOLD_GB = 500;
// Maximum indexing rate (docs/s) to qualify for UltraWarm recommendation
const ULTRAWARM_INDEXING_RATE_THRESHOLD = 10;
// Estimated savings on UltraWarm vs hot storage (per GB/month)
const ULTRAWARM_HOT_STORAGE_PRICE_PER_GB = 0.024;
const ULTRAWARM_SAVINGS_PCT = 0.75;
// Reserved instance savings estimate
const RESERVED_SAVINGS_PCT = 0.30;

async function getDomainCost(instanceType: string, instanceCount: number, region: string): Promise<PriceQuote> {
  const enabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  if (enabled?.toLowerCase() === 'true') {
    try {
      const quote = await pricingService.quoteOnDemandPrice('AmazonES', instanceType, region);
      return { price: quote.price * instanceCount, source: quote.source };
    } catch { /* fall through */ }
  }
  const family = instanceType.split('.')[0]!;
  return legacyPrice((INSTANCE_FAMILY_PRICING[family] ?? 100) * instanceCount);
}

async function getCwMetric(domainName: string, metricName: string, startTime: Date, endTime: Date): Promise<Datapoint[]> {
  try {
    const res = await cwClient.send(new GetMetricStatisticsCommand({
      Namespace: 'AWS/ES',
      MetricName: metricName,
      Dimensions: [
        { Name: 'DomainName', Value: domainName },
        { Name: 'ClientId', Value: process.env.AWS_ACCOUNT_ID ?? '' },
      ],
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600,
      Statistics: ['Average', 'Sum'],
    }));
    return res.Datapoints ?? [];
  } catch {
    return [];
  }
}

function avg(dp: Datapoint[]): number {
  if (!dp.length) return 0;
  return dp.reduce((s, d) => s + (d.Average ?? 0), 0) / dp.length;
}

function isExcluded(tags: Array<{ Key?: string; Value?: string }> | undefined): boolean {
  const map: Record<string, string> = {};
  (tags ?? []).forEach(t => { if (t.Key && t.Value) map[t.Key] = t.Value; });
  return isExcludedByTags(map);
}

export class OpenSearchAnalyzer implements ServiceAnalyzer {
  serviceName = 'OpenSearch';
  version = '2.0.0';
  enabled = true;
  priority = 6;

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('Analyzing OpenSearch domains...');
    const startTime = Date.now();
    try {
      const domains = await this.getAllDomains();
      const waste: WasteDetectionResult[] = [];
      const recommendations: RightSizingRecommendation[] = [];
      let totalCost = 0;

      for (const domain of domains) {
        if (!domain.DomainName) continue;

        try {
          const tagsRes = await osClient.send(new ListTagsCommand({ ARN: domain.ARN }));
          recordIdentity({ id: domain.DomainName, tags: tagsRes.TagList ?? [] });
          if (isExcluded(tagsRes.TagList)) continue;
        } catch { /* proceed without exclusion */ }

        const instanceType = domain.ClusterConfig?.InstanceType ?? 'r6g.large.search';
        const instanceCount = domain.ClusterConfig?.InstanceCount ?? 2;
        const storageGB = domain.EBSOptions?.VolumeSize ?? 0;
        const region = scanRegion();
        const costQuote = await getDomainCost(instanceType, instanceCount, region);
        const cost = costQuote.price;
        totalCost += cost;

        const endTime = new Date();
        const windowStart = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);

        const [cpu, jvm, searchRate, indexingRate] = await Promise.all([
          getCwMetric(domain.DomainName, 'CPUUtilization', windowStart, endTime),
          getCwMetric(domain.DomainName, 'JVMMemoryPressure', windowStart, endTime),
          getCwMetric(domain.DomainName, 'SearchRate', windowStart, endTime),
          getCwMetric(domain.DomainName, 'IndexingRate', windowStart, endTime),
        ]);

        const avgCpu = avg(cpu);
        const avgJvm = avg(jvm);
        const avgSearch = avg(searchRate);
        const avgIndexing = avg(indexingRate);

        // 1. Idle domain
        if (avgCpu < 5 && avgJvm < 10 && avgSearch < 1) {
          waste.push({
            resourceId: domain.DomainName,
            resourceType: 'OpenSearch Domain',
            wasteType: 'idle',
            severity: 'high',
            estimatedMonthlyCost: cost,
            priceSource: costQuote.source,
            description: `Idle OpenSearch domain: CPU ${avgCpu.toFixed(1)}%, JVM ${avgJvm.toFixed(1)}%, SearchRate ${avgSearch.toFixed(2)}/s`,
            recommendation: 'Delete domain if no longer needed.',
            autoRemediable: false,
          });
          continue;
        }

        // 2. Oversized cluster (> 2 nodes, low utilization)
        if (avgCpu < 20 && avgJvm < 30 && instanceCount > 2) {
          const reducedCount = Math.max(2, Math.floor(instanceCount * 0.6));
          const reducedQuote = await getDomainCost(instanceType, reducedCount, region);
          const reducedCost = reducedQuote.price;
          const savings = cost - reducedCost;
          recommendations.push({
            resourceId: domain.DomainName,
            resourceType: 'OpenSearch Domain',
            currentConfiguration: `${instanceCount}x ${instanceType}`,
            recommendedConfiguration: `${reducedCount}x ${instanceType}`,
            estimatedMonthlySavings: Math.max(0, savings),
            priceSource: combinedSource(costQuote, reducedQuote),
            confidence: 'medium',
            reasoning: `CPU ${avgCpu.toFixed(1)}%, JVM ${avgJvm.toFixed(1)}% with ${instanceCount} nodes. Reduce instance count to ${reducedCount}.`,
          });
        }

        // 3. Instance right-sizing (2-node cluster, low util)
        if (avgCpu < 20 && avgJvm < 30 && instanceCount <= 2) {
          recommendations.push({
            resourceId: domain.DomainName,
            resourceType: 'OpenSearch Domain',
            currentConfiguration: instanceType,
            recommendedConfiguration: `Smaller instance in same family`,
            estimatedMonthlySavings: cost * 0.4,
            priceSource: costQuote.source,
            confidence: 'medium',
            reasoning: `CPU ${avgCpu.toFixed(1)}%, JVM ${avgJvm.toFixed(1)}% on ${instanceType}. Downsize to smaller instance type.`,
          });
        }

        // 4. UltraWarm tiering
        if (storageGB > ULTRAWARM_STORAGE_THRESHOLD_GB && avgIndexing < ULTRAWARM_INDEXING_RATE_THRESHOLD) {
          recommendations.push({
            resourceId: domain.DomainName,
            resourceType: 'OpenSearch Domain',
            currentConfiguration: `${storageGB}GB EBS hot storage`,
            recommendedConfiguration: 'Move older indices to UltraWarm (warm tier)',
            estimatedMonthlySavings: (storageGB * ULTRAWARM_HOT_STORAGE_PRICE_PER_GB) * ULTRAWARM_SAVINGS_PCT,
            priceSource: 'legacy-table',
            confidence: 'low',
            reasoning: `Large domain (${storageGB}GB) with low indexing rate (${avgIndexing.toFixed(1)}/s). UltraWarm reduces storage cost ~75% for infrequently accessed indices.`,
          });
        }

        // 5. On-demand → reserved (only for domains running > 30 days)
        const createdAt = (domain as any).CreatedAt as Date | undefined;
        const domainAgeDays = createdAt
          ? (Date.now() - new Date(createdAt).getTime()) / (1000 * 60 * 60 * 24)
          : 999;
        if (domainAgeDays > 30) {
          recommendations.push({
            resourceId: domain.DomainName,
            resourceType: 'OpenSearch Domain',
            currentConfiguration: `On-demand ${instanceCount}x ${instanceType}`,
            recommendedConfiguration: `1-year Reserved ${instanceCount}x ${instanceType}`,
            estimatedMonthlySavings: cost * RESERVED_SAVINGS_PCT,
            priceSource: costQuote.source,
            commitment: true,
            confidence: 'medium',
            reasoning: `Domain has been running on-demand for > 30 days. Reserved instances save ~30% for steady-state OpenSearch workloads.`,
          });
        }
      }

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: domains.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected: waste,
        metrics: { idleResources: waste.length },
        analysisTime: Date.now() - startTime,
      };
    } catch (error) {
      logger.error('OpenSearch analysis failed', error);
      return {
        serviceName: this.serviceName,
        analyzed: false,
        resourceCount: 0,
        totalMonthlyCost: 0,
        recommendations: [],
        wasteDetected: [],
        metrics: {},
        analysisTime: Date.now() - startTime,
        error: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  async detectWaste(): Promise<WasteDetectionResult[]> {
    return (await this.analyze()).wasteDetected;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    return (await this.analyze()).recommendations;
  }

  private async getAllDomains(): Promise<DomainStatus[]> {
    const listRes = await osClient.send(new ListDomainNamesCommand({}));
    const domainNames = (listRes.DomainNames ?? [])
      .map((d: { DomainName?: string }) => d.DomainName)
      .filter(Boolean) as string[];

    const domains: DomainStatus[] = [];
    for (const name of domainNames) {
      try {
        const res = await osClient.send(new DescribeDomainCommand({ DomainName: name }));
        if (res.DomainStatus) domains.push(res.DomainStatus);
      } catch (error) {
        logger.warn(`Failed to describe OpenSearch domain ${name}`, error);
      }
    }
    return domains;
  }
}
