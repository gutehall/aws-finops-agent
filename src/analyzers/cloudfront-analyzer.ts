import {
  CloudFrontClient,
  ListDistributionsCommand,
  GetDistributionCommand,
  ListTagsForResourceCommand,
  type Distribution,
} from '@aws-sdk/client-cloudfront';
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
import { logger } from '../utils/logger.js';
import { globalClient } from '../aws/scan-scope.js';
import { GLOBAL, isExcluded as isExcludedByTags, recordIdentity } from '../identity.js';

// CloudFront is global — always us-east-1
const cfClient = globalClient(CloudFrontClient);
const cwClient = globalClient(CloudWatchClient);

const CF_PRICING = {
  DATA_TRANSFER_PER_GB: 0.085,
  REQUESTS_PER_10K: 0.01,
};

async function getCwMetric(distId: string, metricName: string, startTime: Date, endTime: Date): Promise<Datapoint[]> {
  try {
    const res = await cwClient.send(new GetMetricStatisticsCommand({
      Namespace: 'AWS/CloudFront',
      MetricName: metricName,
      Dimensions: [{ Name: 'DistributionId', Value: distId }, { Name: 'Region', Value: 'Global' }],
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600,
      Statistics: ['Sum', 'Average'],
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

function sumBytes(dp: Datapoint[]): number {
  return dp.reduce((s, d) => s + (d.Sum ?? 0), 0);
}

function isExcluded(tags: Array<{ Key?: string; Value?: string }> | undefined): boolean {
  const map: Record<string, string> = {};
  (tags ?? []).forEach(t => { if (t.Key && t.Value) map[t.Key] = t.Value; });
  return isExcludedByTags(map);
}

export class CloudFrontAnalyzer implements ServiceAnalyzer {
  serviceName = 'CloudFront';
  version = '2.0.0';
  enabled = true;
  priority = 8;

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('Analyzing CloudFront distributions...');
    const startTime = Date.now();
    try {
      const distributions = await this.getAllDistributions();
      const waste: WasteDetectionResult[] = [];
      const recommendations: RightSizingRecommendation[] = [];
      let totalCost = 0;

      for (const dist of distributions) {
        if (!dist.Id) continue;

        try {
          const tagsRes = await cfClient.send(new ListTagsForResourceCommand({ Resource: dist.ARN }));
          recordIdentity({ id: dist.Id, tags: tagsRes.Tags?.Items ?? [], region: GLOBAL });
          if (isExcluded(tagsRes.Tags?.Items)) continue;
        } catch { /* proceed without exclusion */ }

        const endTime = new Date();
        const windowStart = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);

        const config = dist.DistributionConfig;
        const enabled = config?.Enabled ?? true;
        const priceClass: string = config?.PriceClass ?? 'PriceClass_All';
        const compress: boolean = config?.DefaultCacheBehavior?.Compress ?? false;

        // 1. Disabled distribution
        if (!enabled) {
          waste.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            wasteType: 'unused',
            severity: 'high',
            estimatedMonthlyCost: 0,
            description: 'Distribution is disabled',
            recommendation: 'Delete if no longer needed.',
            autoRemediable: false,
          });
          continue;
        }

        const [bytesDownloaded, requests, cacheHitRate, errorRate5xx] = await Promise.all([
          getCwMetric(dist.Id, 'BytesDownloaded', windowStart, endTime),
          getCwMetric(dist.Id, 'Requests', windowStart, endTime),
          getCwMetric(dist.Id, 'CacheHitRate', windowStart, endTime),
          getCwMetric(dist.Id, '5xxErrorRate', windowStart, endTime),
        ]);

        const totalGB = sumBytes(bytesDownloaded) / (1024 ** 3);
        const totalRequests = sumBytes(requests);
        const avgCacheHit = avg(cacheHitRate);
        const avg5xx = avg(errorRate5xx);

        // Extrapolate 14-day window to monthly
        const monthlyGB = totalGB * (30 / 14);
        const monthlyRequests = totalRequests * (30 / 14);
        const estimatedMonthlyCost = (monthlyGB * CF_PRICING.DATA_TRANSFER_PER_GB) + ((monthlyRequests / 10000) * CF_PRICING.REQUESTS_PER_10K);
        totalCost += estimatedMonthlyCost;

        // 2. Zero / near-zero traffic
        if (totalGB < 1 && totalRequests < 1000) {
          waste.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            wasteType: 'idle',
            severity: 'medium',
            estimatedMonthlyCost: estimatedMonthlyCost,
            description: `Very low usage: ${totalGB.toFixed(3)} GB and ${totalRequests.toFixed(0)} requests in 14 days`,
            recommendation: 'Remove distribution if not needed.',
            autoRemediable: false,
          });
          continue;
        }

        // 3. Low cache hit rate
        if (cacheHitRate.length > 0 && avgCacheHit < 50) {
          recommendations.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            currentConfiguration: `Cache hit rate: ${avgCacheHit.toFixed(1)}%`,
            recommendedConfiguration: 'Review TTL settings, cache key config, and origin headers',
            estimatedMonthlySavings: estimatedMonthlyCost * ((50 - avgCacheHit) / 100) * 0.5,
            confidence: 'medium',
            reasoning: `Low cache hit rate (${avgCacheHit.toFixed(1)}%). Each cache miss pays full origin data transfer cost. Improving to 70%+ can significantly reduce origin and data transfer charges.`,
          });
        }

        // 4. Price class optimization
        if (priceClass === 'PriceClass_All' && monthlyGB < 100) {
          recommendations.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            currentConfiguration: 'PriceClass_All (all edge locations globally)',
            recommendedConfiguration: 'PriceClass_100 (US/Europe only) or PriceClass_200',
            estimatedMonthlySavings: estimatedMonthlyCost * 0.20,
            confidence: 'low',
            reasoning: `Distribution uses all edge locations but has modest volume (${monthlyGB.toFixed(1)} GB/month). Reducing price class can save ~20% on data transfer. Validate audience geography before changing.`,
          });
        }

        // 5. High 5xx error rate
        if (avg5xx > 1) {
          recommendations.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            currentConfiguration: `5xx error rate: ${avg5xx.toFixed(2)}%`,
            recommendedConfiguration: 'Investigate and fix origin errors',
            estimatedMonthlySavings: 0,
            confidence: 'medium',
            reasoning: `Origin error rate ${avg5xx.toFixed(2)}% — requests are failing at origin, wasting data transfer and compute. Fix origin health to avoid paying for failed requests.`,
          });
        }

        // 6. Missing compression
        if (!compress) {
          recommendations.push({
            resourceId: dist.Id,
            resourceType: 'CloudFront Distribution',
            currentConfiguration: 'Compression disabled',
            recommendedConfiguration: 'Enable automatic compression (Compress: true)',
            estimatedMonthlySavings: estimatedMonthlyCost * 0.30,
            confidence: 'low',
            reasoning: `Compression is disabled. Enabling it typically reduces transferred bytes 60-80% for text-based content, directly reducing data transfer costs.`,
          });
        }
      }

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: distributions.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected: waste,
        metrics: { idleResources: waste.filter(w => w.wasteType === 'idle' || w.wasteType === 'unused').length },
        analysisTime: Date.now() - startTime,
      };
    } catch (error) {
      logger.error('CloudFront analysis failed', error);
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

  private async getAllDistributions(): Promise<Distribution[]> {
    const distributions: Distribution[] = [];
    let marker: string | undefined;

    do {
      const listRes = await cfClient.send(new ListDistributionsCommand({ Marker: marker, MaxItems: 100 }));
      for (const summary of listRes.DistributionList?.Items ?? []) {
        if (!summary.Id) continue;
        try {
          const res = await cfClient.send(new GetDistributionCommand({ Id: summary.Id }));
          if (res.Distribution) distributions.push(res.Distribution);
        } catch (error) {
          logger.warn(`Failed to get distribution ${summary.Id}`, error);
        }
      }
      marker = listRes.DistributionList?.NextMarker;
    } while (marker);

    return distributions;
  }
}
