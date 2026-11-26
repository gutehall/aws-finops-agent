/**
 * ElastiCache Analyzer
 *
 * Analyzes ElastiCache clusters and replication groups for cost optimization opportunities
 */

import {
  ElastiCacheClient,
  DescribeCacheClustersCommand,
  DescribeReplicationGroupsCommand,
  type CacheCluster,
  type ReplicationGroup,
} from '@aws-sdk/client-elasticache';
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

const elasticacheClient = regionalClient(ElastiCacheClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

// Fallback monthly pricing by node family (eu-west-1 on-demand)
const NODE_FAMILY_PRICING: Record<string, number> = {
  'cache.t3': 15,
  'cache.t4g': 13,
  'cache.m5': 50,
  'cache.m6g': 45,
  'cache.r5': 80,
  'cache.r6g': 72,
  'cache.r7g': 68,
};

const REDIS_TO_VALKEY_SAVINGS_PCT = 0.5;

// NetworkBytesIn threshold for idle detection: < 1000 bytes/hour average = effectively zero traffic
const IDLE_NETWORK_BYTES_THRESHOLD = 1000;

// Estimated savings from downsizing one node tier (conservative estimate)
const DOWNSIZE_SAVINGS_ESTIMATE = 0.4;

async function getNodePrice(nodeType: string, region: string, numNodes: number): Promise<PriceQuote> {
  const dynamicEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  if (dynamicEnabled?.toLowerCase() === 'true') {
    try {
      const quote = await pricingService.quoteOnDemandPrice('AmazonElastiCache', nodeType, region);
      return { price: quote.price * numNodes, source: quote.source };
    } catch {
      // fall through to legacy
    }
  }
  const family = nodeType.split('.').slice(0, 2).join('.');
  return legacyPrice((NODE_FAMILY_PRICING[family] ?? 50) * numNodes);
}

function getTagMap(tagList: Array<{ Key?: string; Value?: string }> | undefined): Record<string, string> {
  const map: Record<string, string> = {};
  (tagList ?? []).forEach(t => { if (t.Key && t.Value) map[t.Key] = t.Value; });
  return map;
}

function isExcluded(tags: Record<string, string>): boolean {
  return isExcludedByTags(tags);
}

async function getMetric(
  clusterId: string,
  metricName: string,
  startTime: Date,
  endTime: Date,
): Promise<Datapoint[]> {
  try {
    const response = await cloudwatchClient.send(new GetMetricStatisticsCommand({
      Namespace: 'AWS/ElastiCache',
      MetricName: metricName,
      Dimensions: [{ Name: 'CacheClusterId', Value: clusterId }],
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600,
      Statistics: ['Average', 'Sum'],
    }));
    return response.Datapoints ?? [];
  } catch {
    return [];
  }
}

function avg(datapoints: Datapoint[]): number {
  if (!datapoints.length) return 0;
  return datapoints.reduce((s, d) => s + (d.Average ?? 0), 0) / datapoints.length;
}

function sum(datapoints: Datapoint[]): number {
  return datapoints.reduce((s, d) => s + (d.Sum ?? 0), 0);
}

export class ElastiCacheAnalyzer implements ServiceAnalyzer {
  serviceName = 'ElastiCache';
  version = '2.0.0';
  enabled = true;
  priority = 5;

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('Analyzing ElastiCache clusters...');
    const startTime = Date.now();
    try {
      const [clusters, groups] = await Promise.all([
        this.getAllClusters(),
        this.getAllReplicationGroups(),
      ]);

      const waste: WasteDetectionResult[] = [];
      const recommendations: RightSizingRecommendation[] = [];
      let totalCost = 0;

      for (const cluster of clusters) {
        if (!cluster.CacheClusterId) continue;
        const tags = getTagMap((cluster as any).TagList);
        // DescribeCacheClusters has no TagList; when absent the tags stay unknown for the join fallback.
        recordIdentity({ id: cluster.CacheClusterId, tags: (cluster as any).TagList });
        if (isExcluded(tags)) continue;

        const region = scanRegion();
        const nodeType = cluster.CacheNodeType ?? 'cache.r6g.large';
        const numNodes = cluster.NumCacheNodes ?? 1;
        const costQuote = await getNodePrice(nodeType, region, numNodes);
        const cost = costQuote.price;
        totalCost += cost;

        const endTime = new Date();
        const windowStart = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);

        const [cpu, memory, connections, networkIn, evictions] = await Promise.all([
          getMetric(cluster.CacheClusterId, 'CPUUtilization', windowStart, endTime),
          getMetric(cluster.CacheClusterId, 'DatabaseMemoryUsagePercentage', windowStart, endTime),
          getMetric(cluster.CacheClusterId, 'CurrConnections', windowStart, endTime),
          getMetric(cluster.CacheClusterId, 'NetworkBytesIn', windowStart, endTime),
          getMetric(cluster.CacheClusterId, 'Evictions', windowStart, endTime),
        ]);

        const avgCpu = avg(cpu);
        const avgMem = avg(memory);
        const avgConn = avg(connections);
        const totalEvictions = sum(evictions);
        const avgNetIn = avg(networkIn);

        // 1. Idle detection
        if (avgCpu < 5 && avgMem < 5 && avgConn < 1 && avgNetIn < IDLE_NETWORK_BYTES_THRESHOLD) {
          waste.push({
            resourceId: cluster.CacheClusterId,
            resourceType: 'ElastiCache Cluster',
            wasteType: 'idle',
            severity: 'high',
            estimatedMonthlyCost: cost,
            priceSource: costQuote.source,
            description: `Idle ElastiCache cluster: CPU ${avgCpu.toFixed(1)}%, memory ${avgMem.toFixed(1)}%, connections ${avgConn.toFixed(0)}`,
            recommendation: 'Terminate cluster if no longer needed.',
            autoRemediable: false,
          });
          continue; // no point right-sizing an idle cluster
        }

        // 2. Right-size down
        if (avgCpu < 20 && avgMem < 30) {
          const nodeFamily = nodeType.split('.').slice(0, 2).join('.');
          recommendations.push({
            resourceId: cluster.CacheClusterId,
            resourceType: 'ElastiCache Cluster',
            currentConfiguration: nodeType,
            recommendedConfiguration: `Smaller node in ${nodeFamily} family`,
            estimatedMonthlySavings: cost * DOWNSIZE_SAVINGS_ESTIMATE,
            priceSource: costQuote.source,
            confidence: 'medium',
            reasoning: `Low utilization: CPU ${avgCpu.toFixed(1)}%, memory ${avgMem.toFixed(1)}%. Downsize to next smaller node type.`,
          });
        }

        // 3. Right-size up (eviction pressure)
        if (totalEvictions > 1000 * 14 && avgMem > 75) {
          recommendations.push({
            resourceId: cluster.CacheClusterId,
            resourceType: 'ElastiCache Cluster',
            currentConfiguration: nodeType,
            recommendedConfiguration: `Larger node in same family`,
            estimatedMonthlySavings: -cost * 0.5, // negative = cost increase
            priceSource: costQuote.source,
            confidence: 'medium',
            reasoning: `High eviction rate (${totalEvictions.toFixed(0)} total) with ${avgMem.toFixed(1)}% memory. Upgrade to larger node type.`,
          });
        }

        // 4. Valkey migration (Redis OSS 7.x+ clusters only — Valkey requires Redis 7.0+ compatibility)
        const engineVersion: string = (cluster as any).EngineVersion ?? '';
        if (cluster.Engine === 'redis' && engineVersion.startsWith('7.')) {
          recommendations.push({
            resourceId: cluster.CacheClusterId,
            resourceType: 'ElastiCache Cluster',
            currentConfiguration: `Redis ${engineVersion} ${nodeType}`,
            recommendedConfiguration: `Valkey ${nodeType} (same spec, ~50% lower cost)`,
            estimatedMonthlySavings: cost * REDIS_TO_VALKEY_SAVINGS_PCT,
            priceSource: costQuote.source,
            confidence: 'medium',
            reasoning: `Redis ${engineVersion} cluster on ${nodeType}. Migrating to Valkey (same node type) reduces cost ~50%. Validate application compatibility before migrating.`,
          });
        }

        // 5. On-demand → reserved
        const launchTime = (cluster as any).CacheClusterCreateTime;
        if (launchTime) {
          const ageMs = Date.now() - new Date(launchTime).getTime();
          if (ageMs > 30 * 24 * 60 * 60 * 1000) {
            recommendations.push({
              resourceId: cluster.CacheClusterId,
              resourceType: 'ElastiCache Cluster',
              currentConfiguration: `On-demand ${nodeType}`,
              recommendedConfiguration: `1-year Reserved Node ${nodeType}`,
              estimatedMonthlySavings: cost * 0.30,
              priceSource: costQuote.source,
              commitment: true,
              confidence: 'medium',
              reasoning: `Cluster has been running on-demand for > 30 days. Reserved nodes save ~30%.`,
            });
          }
        }
      }

      // 6. Replication overhead check
      for (const group of groups) {
        if (!group.ReplicationGroupId) continue;
        if ((group.MemberClusters?.length ?? 0) === 1) {
          recommendations.push({
            resourceId: group.ReplicationGroupId,
            resourceType: 'ElastiCache Replication Group',
            currentConfiguration: '1 member cluster with replication enabled',
            recommendedConfiguration: 'Regular cache cluster (no replication)',
            estimatedMonthlySavings: 0,
            confidence: 'low',
            reasoning: `Replication group has only 1 member cluster. If replication is not required, use a regular cache cluster.`,
          });
        }
      }

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: clusters.length + groups.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected: waste,
        metrics: { idleResources: waste.filter(w => w.wasteType === 'idle').length },
        analysisTime: Date.now() - startTime,
      };
    } catch (error) {
      logger.error('ElastiCache analysis failed', error);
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
    const result = await this.analyze();
    return result.wasteDetected;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    const result = await this.analyze();
    return result.recommendations;
  }

  private async getAllClusters(): Promise<CacheCluster[]> {
    const clusters: CacheCluster[] = [];
    let marker: string | undefined;
    do {
      const response = await elasticacheClient.send(new DescribeCacheClustersCommand({
        Marker: marker,
        MaxRecords: 100,
        ShowCacheNodeInfo: true,
      }));
      clusters.push(...(response.CacheClusters ?? []));
      marker = response.Marker;
    } while (marker);
    return clusters;
  }

  private async getAllReplicationGroups(): Promise<ReplicationGroup[]> {
    const groups: ReplicationGroup[] = [];
    let marker: string | undefined;
    do {
      const response = await elasticacheClient.send(new DescribeReplicationGroupsCommand({
        Marker: marker,
        MaxRecords: 100,
      }));
      groups.push(...(response.ReplicationGroups ?? []));
      marker = response.Marker;
    } while (marker);
    return groups;
  }
}
