/**
 * EC2 Analyzer
 * 
 * Analyzes EC2 instances for cost optimization opportunities
 */

import {
  EC2Client,
  DescribeInstancesCommand,
  type Instance,
  DescribeVolumesCommand,
} from '@aws-sdk/client-ec2';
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
import { AWSPricingService, getPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../services/aws-pricing-service.js';
import { logger } from '../utils/logger.js';
import { getRIRecommendations } from '../services/reserved-instance-recommender.js';
import { RightSizingService, type UtilizationMetrics } from '../services/right-sizing-service.js';
import { SavingsPlansService } from '../services/savings-plans-service.js';
import { getConfig } from '../config.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { recordIdentity } from '../identity.js';

const ec2Client = regionalClient(EC2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);

// Maps x86 instance families to their Graviton equivalents (same size suffix, same memory/vCPU).
// Only families with a 1:1 size-compatible Graviton counterpart are included.
const GRAVITON_FAMILY_MAP: Record<string, string> = {
  't3': 't4g',
  't3a': 't4g',
  'm5': 'm6g',
  'm5a': 'm6g',
  'm6i': 'm6g',
  'c5': 'c6g',
  'c5a': 'c6g',
  'c6i': 'c6g',
  'r5': 'r6g',
  'r5a': 'r6g',
  'r6i': 'r6g',
};

// Known Graviton / ARM64 families — instances already on these need no migration recommendation.
const GRAVITON_FAMILIES = new Set([
  't4g',
  'm6g', 'm7g',
  'c6g', 'c7g',
  'r6g', 'r7g',
  'x2gd',
  'im4gn', 'is4gen',
  'hpc7g',
]);

// Legacy EC2 pricing (hourly rate * 730 hours/month) - eu-west-1 on-demand Linux, updated 2026-03
const EC2_PRICING_LEGACY: Record<string, number> = {
  // T3 (burstable, x86)
  't3.nano': 0.0058 * 730,
  't3.micro': 0.0116 * 730,
  't3.small': 0.0232 * 730,
  't3.medium': 0.0464 * 730,
  't3.large': 0.0928 * 730,
  't3.xlarge': 0.1856 * 730,
  't3.2xlarge': 0.3712 * 730,
  // T4g (Graviton2, burstable — ~20% cheaper than T3)
  't4g.nano': 0.0042 * 730,
  't4g.micro': 0.0084 * 730,
  't4g.small': 0.0168 * 730,
  't4g.medium': 0.0336 * 730,
  't4g.large': 0.0672 * 730,
  't4g.xlarge': 0.1344 * 730,
  't4g.2xlarge': 0.2688 * 730,
  // M5 (general purpose)
  'm5.large': 0.107 * 730,
  'm5.xlarge': 0.214 * 730,
  'm5.2xlarge': 0.428 * 730,
  'm5.4xlarge': 0.856 * 730,
  // M6g (Graviton2, general purpose — ~20% cheaper than M5)
  'm6g.medium': 0.0432 * 730,
  'm6g.large': 0.0864 * 730,
  'm6g.xlarge': 0.1728 * 730,
  'm6g.2xlarge': 0.3456 * 730,
  'm6g.4xlarge': 0.6912 * 730,
  // M7g (Graviton3, general purpose)
  'm7g.medium': 0.0459 * 730,
  'm7g.large': 0.0918 * 730,
  'm7g.xlarge': 0.1836 * 730,
  'm7g.2xlarge': 0.3672 * 730,
  // C5 (compute optimised)
  'c5.large': 0.096 * 730,
  'c5.xlarge': 0.192 * 730,
  'c5.2xlarge': 0.384 * 730,
  // C6g (Graviton2, compute optimised — ~20% cheaper than C5)
  'c6g.medium': 0.0386 * 730,
  'c6g.large': 0.0772 * 730,
  'c6g.xlarge': 0.1544 * 730,
  'c6g.2xlarge': 0.3088 * 730,
  // R5 (memory optimised)
  'r5.large': 0.148 * 730,
  'r5.xlarge': 0.296 * 730,
  'r5.2xlarge': 0.592 * 730,
  // R6g (Graviton2, memory optimised — ~20% cheaper than R5)
  'r6g.medium': 0.0604 * 730,
  'r6g.large': 0.1208 * 730,
  'r6g.xlarge': 0.2416 * 730,
  'r6g.2xlarge': 0.4832 * 730,
};

export class EC2Analyzer implements ServiceAnalyzer {
  serviceName = 'EC2';
  version = '2.1.0'; // Updated for dynamic pricing, RI recommendations, and sophisticated right-sizing
  enabled = true;
  priority = 1; // High priority
  
  private pricingService: AWSPricingService;
  private rightSizingService: RightSizingService;
  private savingsPlansService: SavingsPlansService;

  constructor(pricingService?: AWSPricingService, savingsPlansService?: SavingsPlansService) {
    this.pricingService = pricingService || getPricingService();
    this.rightSizingService = new RightSizingService();
    this.savingsPlansService = savingsPlansService || new SavingsPlansService();
  }

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('🔍 Analyzing EC2 instances...');
    const startTime = Date.now();

    try {
      const instances = await this.getAllInstances();
      logger.info(`Found ${instances.length} EC2 instances`);

      const recommendations: RightSizingRecommendation[] = [];
      const wasteDetected: WasteDetectionResult[] = [];
      let totalCost = 0;
      let avgCpu = 0;
      let idleCount = 0;
      let oversizedCount = 0;

      for (const instance of instances) {
        if (!instance.InstanceId || !instance.InstanceType) continue;

        const instanceCost = await this.getInstancePrice(
          instance.InstanceType,
          instance.Placement?.AvailabilityZone?.slice(0, -1) || scanRegion()
        );
        totalCost += instanceCost;

        // Get metrics for last 14 days
        const metrics = await this.getInstanceMetrics(instance.InstanceId);
        avgCpu += metrics.avgCpu;

        // Check for waste
        const waste = await this.detectInstanceWaste(instance, metrics);
        if (waste) {
          wasteDetected.push(waste);
          if (waste.wasteType === 'idle') idleCount++;
        }

        // Spot instances have different pricing/lifecycle — skip on-demand recommendations
        if (!this.isSpotInstance(instance)) {
          // Check for right-sizing using sophisticated algorithm
          const rec = await this.getRightSizingRecommendation(instance, metrics);
          if (rec) {
            recommendations.push(rec);
            if (rec.currentConfiguration !== rec.recommendedConfiguration) {
              oversizedCount++;
            }
          }

          // Check for Graviton migration opportunity
          const gravitonRec = await this.getGravitonRecommendation(instance);
          if (gravitonRec) {
            recommendations.push(gravitonRec);
          }

          // Check for Reserved Instance recommendations — skip if already covered by a Savings Plan
          if (instance.State?.Name === 'running' && instance.InstanceId && instance.InstanceType) {
            try {
              const region = instance.Placement?.AvailabilityZone?.slice(0, -1) || scanRegion();

              const spCoverage = await this.savingsPlansService.getCoverageForInstance(
                instance.InstanceType,
                region
              );

              if (spCoverage.coveragePercent >= 100) {
                // Fully covered by a Savings Plan — RI recommendation would be redundant
                logger.info(
                  `[EC2Analyzer] Skipping RI rec for ${instance.InstanceId}: covered by ${spCoverage.coveredBy}`
                );
              } else {
                const riRec = await getRIRecommendations(instance.InstanceId, instance.InstanceType, region);
                if (riRec) {
                  const coverageNote =
                    spCoverage.coveragePercent > 0
                      ? ` (Note: ${spCoverage.coveragePercent}% already covered by Savings Plan)`
                      : '';
                  recommendations.push({
                    resourceId: instance.InstanceId,
                    resourceType: 'EC2 Instance',
                    currentConfiguration: `On-Demand: ${instance.InstanceType}`,
                    recommendedConfiguration: `${riRec.recommendedRIType} RI (${riRec.recommendedTerm}, ${riRec.recommendedPaymentOption})`,
                    estimatedMonthlySavings: riRec.estimatedMonthlySavings,
                    priceSource: riRec.priceSource,
                    commitment: true,
                    confidence: riRec.confidence.toLowerCase() as 'low' | 'medium' | 'high',
                    reasoning: riRec.reasoning + coverageNote,
                    metrics: {
                      avgCpu: metrics.avgCpu,
                      maxCpu: metrics.maxCpu,
                    },
                  });
                }
              }
            } catch (error) {
              logger.warn(`Error getting RI recommendation for ${instance.InstanceId}:`, error);
            }
          }
        }
      }

      const analysisTime = Date.now() - startTime;

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: instances.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected,
        metrics: {
          avgCpuUtilization: instances.length > 0 ? avgCpu / instances.length : 0,
          idleResources: idleCount,
          oversizedResources: oversizedCount,
        },
        analysisTime,
      };
    } catch (error) {
      logger.error('Error analyzing EC2:', error);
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
    const instances = await this.getAllInstances();
    const wasteResults: WasteDetectionResult[] = [];

    for (const instance of instances) {
      if (!instance.InstanceId) continue;

      const metrics = await this.getInstanceMetrics(instance.InstanceId);
      const waste = await this.detectInstanceWaste(instance, metrics);
      if (waste) {
        wasteResults.push(waste);
      }
    }

    return wasteResults;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    const instances = await this.getAllInstances();
    const recommendations: RightSizingRecommendation[] = [];

    for (const instance of instances) {
      if (!instance.InstanceId || this.isSpotInstance(instance)) continue;

      const metrics = await this.getInstanceMetrics(instance.InstanceId);
      const rec = await this.getRightSizingRecommendation(instance, metrics);
      if (rec) {
        recommendations.push(rec);
      }
    }

    return recommendations;
  }

  private isSpotInstance(instance: Instance): boolean {
    return instance.InstanceLifecycle === 'spot';
  }

  private isGravitonOrArm(instanceType: string): boolean {
    const family = instanceType.split('.')[0]!;
    return GRAVITON_FAMILIES.has(family);
  }

  /**
   * Returns a Graviton migration recommendation for an x86 instance, or null if:
   * - the instance is already on Graviton/ARM
   * - no Graviton equivalent exists for this family
   * - live pricing is unavailable for either type
   * - the Graviton equivalent is not cheaper
   */
  private async getGravitonRecommendation(
    instance: Instance
  ): Promise<RightSizingRecommendation | null> {
    if (!instance.InstanceId || !instance.InstanceType || instance.State?.Name !== 'running') {
      return null;
    }

    const instanceType = instance.InstanceType;
    if (this.isGravitonOrArm(instanceType)) return null;

    const [family, size] = instanceType.split('.');
    const targetFamily = GRAVITON_FAMILY_MAP[family!];
    if (!targetFamily || !size) return null;

    const targetType = `${targetFamily}.${size}`;
    const region =
      instance.Placement?.AvailabilityZone?.slice(0, -1) || scanRegion();

    const [currentQuote, targetQuote] = await Promise.all([
      this.quoteInstancePrice(instanceType, region),
      this.quoteInstancePrice(targetType, region),
    ]);
    const currentCost = currentQuote.price;
    const targetCost = targetQuote.price;

    if (currentCost === 0 || targetCost === 0) return null;

    const monthlySavings = currentCost - targetCost;
    if (monthlySavings <= 0) return null;

    const savingsPct = ((monthlySavings / currentCost) * 100).toFixed(1);

    return {
      resourceId: instance.InstanceId,
      resourceType: 'EC2 Instance',
      currentConfiguration: instanceType,
      recommendedConfiguration: targetType,
      estimatedMonthlySavings: monthlySavings,
      priceSource: combinedSource(currentQuote, targetQuote),
      confidence: 'medium',
      reasoning:
        `Migrate from ${instanceType} to Graviton-based ${targetType}. ` +
        `Estimated saving: $${monthlySavings.toFixed(2)}/month (${savingsPct}%). ` +
        `Graviton instances offer equivalent vCPU/memory at lower cost. ` +
        `Verify application compatibility with ARM64 before migrating.`,
      metrics: {},
    };
  }

  private async getAllInstances(): Promise<Instance[]> {
    const instances: Instance[] = [];
    let nextToken: string | undefined;

    do {
      const command = new DescribeInstancesCommand({
        NextToken: nextToken,
        MaxResults: 100,
        Filters: [
          {
            Name: 'instance-state-name',
            Values: ['running', 'stopped'],
          },
        ],
      });

      const response = await ec2Client.send(command);
      nextToken = response.NextToken;

      if (response.Reservations) {
        for (const reservation of response.Reservations) {
          if (reservation.Instances) {
            for (const instance of reservation.Instances) {
              // EC2 describes tags inline: no Tags means none. Region comes from the AZ.
              recordIdentity({
                id: instance.InstanceId,
                tags: instance.Tags ?? [],
                region: instance.Placement?.AvailabilityZone?.slice(0, -1),
              });
            }
            instances.push(...reservation.Instances);
          }
        }
      }
    } while (nextToken);

    return instances;
  }

  /**
   * Get instance pricing with feature flag support
   * Feature flag ENABLE_DYNAMIC_PRICING comes from the local scan config (src/config.ts)
   */
  private async getInstancePrice(instanceType: string, region: string): Promise<number> {
    return (await this.quoteInstancePrice(instanceType, region)).price;
  }

  private async quoteInstancePrice(instanceType: string, region: string): Promise<PriceQuote> {
    // Load feature flag from the local scan config
    const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';
    
    if (useDynamicPricing) {
      try {
        const quote = await this.pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region);
        logger.info(`✓ Dynamic pricing: ${instanceType} in ${region} = $${quote.price.toFixed(2)}/month`);
        return quote;
      } catch (error) {
        logger.warn(`Failed to get dynamic pricing for ${instanceType}, falling back to legacy pricing`);
        return legacyPrice(EC2_PRICING_LEGACY[instanceType] || 0);
      }
    }
    
    // Use legacy pricing
    return legacyPrice(EC2_PRICING_LEGACY[instanceType] || 0);
  }

  private async getMetricsWindowDays(): Promise<number> {
    const value = await getConfig('EC2_METRICS_WINDOW_DAYS');
    const parsed = value ? parseInt(value, 10) : NaN;
    return isNaN(parsed) || parsed <= 0 ? 30 : parsed;
  }

  private async getInstanceMetrics(instanceId: string): Promise<{
    avgCpu: number;
    maxCpu: number;
    minCpu: number;
    avgMemory: number;
    maxMemory: number;
    minMemory: number;
    avgNetworkIn: number;
    avgNetworkOut: number;
    sampleCount: number;
    windowDays: number;
  }> {
    const windowDays = await this.getMetricsWindowDays();
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - windowDays * 24 * 60 * 60 * 1000);

    try {
      const [cpuResponse, memoryResponse] = await Promise.all([
        cloudwatchClient.send(new GetMetricStatisticsCommand({
          Namespace: 'AWS/EC2',
          MetricName: 'CPUUtilization',
          Dimensions: [{ Name: 'InstanceId', Value: instanceId }],
          StartTime: startTime,
          EndTime: endTime,
          Period: 3600,
          Statistics: ['Average', 'Maximum', 'Minimum'],
        })),
        cloudwatchClient.send(new GetMetricStatisticsCommand({
          Namespace: 'CWAgent',
          MetricName: 'mem_used_percent',
          Dimensions: [{ Name: 'InstanceId', Value: instanceId }],
          StartTime: startTime,
          EndTime: endTime,
          Period: 3600,
          Statistics: ['Average', 'Maximum', 'Minimum'],
        })),
      ]);

      const cpuDatapoints = cpuResponse.Datapoints || [];
      const memoryDatapoints = memoryResponse.Datapoints || [];

      const avgCpu = cpuDatapoints.length > 0
        ? cpuDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / cpuDatapoints.length
        : 0;
      const maxCpu = cpuDatapoints.length > 0
        ? Math.max(...cpuDatapoints.map(dp => dp.Maximum || 0))
        : 0;
      const minCpu = cpuDatapoints.length > 0
        ? Math.min(...cpuDatapoints.map(dp => dp.Minimum || 0))
        : 0;

      const avgMemory = memoryDatapoints.length > 0
        ? memoryDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / memoryDatapoints.length
        : 0;
      const maxMemory = memoryDatapoints.length > 0
        ? Math.max(...memoryDatapoints.map(dp => dp.Maximum || 0))
        : 0;
      const minMemory = memoryDatapoints.length > 0
        ? Math.min(...memoryDatapoints.map(dp => dp.Minimum || 0))
        : 0;

      return {
        avgCpu,
        maxCpu,
        minCpu,
        avgMemory,
        maxMemory,
        minMemory,
        avgNetworkIn: 0,
        avgNetworkOut: 0,
        sampleCount: cpuDatapoints.length,
        windowDays,
      };
    } catch (error) {
      logger.warn(`Could not fetch metrics for ${instanceId}:`, error);
      return {
        avgCpu: 0,
        maxCpu: 0,
        minCpu: 0,
        avgMemory: 0,
        maxMemory: 0,
        minMemory: 0,
        avgNetworkIn: 0,
        avgNetworkOut: 0,
        sampleCount: 0,
        windowDays,
      };
    }
  }

  /**
   * Parses the stop timestamp from EC2 StateTransitionReason.
   * Format: "User initiated (2024-01-15 10:30:00 GMT)"
   */
  parseStopTimestamp(stateTransitionReason: string | undefined): Date | null {
    if (!stateTransitionReason) return null;
    const match = stateTransitionReason.match(/\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} GMT)\)/);
    if (!match) return null;
    const date = new Date(match[1]!.replace(' GMT', ' UTC'));
    return isNaN(date.getTime()) ? null : date;
  }

  /**
   * Returns the total monthly EBS cost for volumes attached to a stopped instance.
   * Uses volume type and size to estimate cost (EBS pricing, eu-west-1 approximation).
   */
  async getEbsCostForInstance(instanceId: string, region: string): Promise<number> {
    const EBS_PRICE_PER_GB: Record<string, number> = {
      gp3: 0.08,
      gp2: 0.10,
      io1: 0.125,
      io2: 0.125,
      st1: 0.045,
      sc1: 0.025,
    };

    try {
      const response = await ec2Client.send(
        new DescribeVolumesCommand({
          Filters: [{ Name: 'attachment.instance-id', Values: [instanceId] }],
        })
      );

      const volumes = response.Volumes ?? [];
      return volumes.reduce((total, vol) => {
        const pricePerGB = EBS_PRICE_PER_GB[vol.VolumeType ?? 'gp3'] ?? 0.08;
        return total + (vol.Size ?? 0) * pricePerGB;
      }, 0);
    } catch (error) {
      logger.warn(`[EC2Analyzer] Could not fetch EBS volumes for ${instanceId}:`, error);
      return 0;
    }
  }

  private async detectInstanceWaste(
    instance: Instance,
    metrics: { avgCpu: number; maxCpu: number }
  ): Promise<WasteDetectionResult | null> {
    if (!instance.InstanceId || !instance.InstanceType) return null;

    const region =
      instance.Placement?.AvailabilityZone?.slice(0, -1) || scanRegion();

    // Only load instance price for running-instance waste checks (not needed for stopped)
    const instanceQuote = instance.State?.Name === 'running'
      ? await this.quoteInstancePrice(instance.InstanceType, region)
      : legacyPrice(0);
    const instanceCost = instanceQuote.price;

    // Check if stopped — report EBS cost and severity based on stop duration
    if (instance.State?.Name === 'stopped') {
      const ebsCost = await this.getEbsCostForInstance(instance.InstanceId, region);

      const stopTime = this.parseStopTimestamp(instance.StateTransitionReason);
      const now = Date.now();
      const daysStopped = stopTime
        ? Math.floor((now - stopTime.getTime()) / (1000 * 60 * 60 * 24))
        : null;

      const durationNote =
        daysStopped !== null ? ` Stopped for ${daysStopped} day(s).` : '';
      const severity: 'high' | 'critical' = daysStopped !== null && daysStopped > 30 ? 'critical' : 'high';

      return {
        resourceId: instance.InstanceId,
        resourceType: 'EC2 Instance',
        wasteType: 'idle',
        severity,
        estimatedMonthlyCost: ebsCost,
        priceSource: 'legacy-table',
        description: `Instance is stopped but still incurring EBS storage costs (~$${ebsCost.toFixed(2)}/month).${durationNote}`,
        recommendation: 'Terminate instance if no longer needed, or create an AMI and terminate',
        autoRemediable: false,
      };
    }

    // Check for idle running instances
    if (instance.State?.Name === 'running' && metrics.avgCpu < 5 && metrics.maxCpu < 10) {
      return {
        resourceId: instance.InstanceId,
        resourceType: 'EC2 Instance',
        wasteType: 'idle',
        severity: 'high',
        estimatedMonthlyCost: instanceCost,
        priceSource: instanceQuote.source,
        description: `Instance is running but idle (avg CPU: ${metrics.avgCpu.toFixed(1)}%)`,
        recommendation: 'Stop or terminate if not needed, or schedule to run only when needed',
        autoRemediable: true,
      };
    }

    // Check for underutilized
    if (instance.State?.Name === 'running' && metrics.avgCpu < 15 && metrics.maxCpu < 30) {
      return {
        resourceId: instance.InstanceId,
        resourceType: 'EC2 Instance',
        wasteType: 'oversized',
        severity: 'medium',
        estimatedMonthlyCost: instanceCost * 0.5,
        priceSource: instanceQuote.source,
        description: `Instance is underutilized (avg CPU: ${metrics.avgCpu.toFixed(1)}%)`,
        recommendation: 'Consider downsizing to a smaller instance type',
        autoRemediable: false,
      };
    }

    return null;
  }

  private async getRightSizingRecommendation(
    instance: Instance,
    metrics: {
      avgCpu: number;
      maxCpu: number;
      minCpu: number;
      avgMemory: number;
      maxMemory: number;
      minMemory: number;
      sampleCount: number;
      windowDays: number;
    }
  ): Promise<RightSizingRecommendation | null> {
    if (!instance.InstanceId || !instance.InstanceType || instance.State?.Name !== 'running') {
      return null;
    }

    const currentType = instance.InstanceType;
    const region = instance.Placement?.AvailabilityZone?.slice(0, -1) || scanRegion();
    const currentQuote = await this.quoteInstancePrice(currentType, region);
    const currentCost = currentQuote.price;

    // Skip if we don't have pricing data or insufficient metrics
    if (currentCost === 0 || metrics.sampleCount < 10) return null;

    // Use sophisticated right-sizing service if we have memory metrics
    if (metrics.avgMemory > 0) {
      try {
        // Get available instance types for the same family
        const instanceFamily = currentType.split('.')[0]!; // e.g., 't3', 'm5'
        const { sizes: availableSizes, source: sizesSource } = await this.getAvailableInstanceSizes(instanceFamily, region);
        
        if (availableSizes.length > 0) {
          const utilizationMetrics = {
            avgCpu: metrics.avgCpu,
            maxCpu: metrics.maxCpu,
            minCpu: metrics.minCpu,
            avgMemory: metrics.avgMemory,
            maxMemory: metrics.maxMemory,
            minMemory: metrics.minMemory,
            sampleCount: metrics.sampleCount,
            timeRangeDays: metrics.windowDays,
          };

          const rightSizingRec = await this.rightSizingService.rightSizeComputeResource(
            currentType,
            utilizationMetrics,
            availableSizes,
            30 // 30% headroom
          );

          if (rightSizingRec && rightSizingRec.estimatedSavings > 0) {
            return {
              resourceId: instance.InstanceId,
              resourceType: 'EC2',
              currentConfiguration: currentType,
              recommendedConfiguration: String(rightSizingRec.recommendedSize),
              estimatedMonthlySavings: rightSizingRec.estimatedSavings,
              priceSource: combinedSource(currentQuote, { price: 0, source: sizesSource }),
              confidence: rightSizingRec.confidence.toLowerCase() as 'high' | 'medium' | 'low',
              reasoning: rightSizingRec.reasoning,
              metrics: {
                avgCpu: metrics.avgCpu,
                maxCpu: metrics.maxCpu,
                avgMemory: metrics.avgMemory,
                maxMemory: metrics.maxMemory,
              },
            };
          }
        }
      } catch (error) {
        logger.warn(`Error using sophisticated right-sizing for ${instance.InstanceId}:`, error);
        // Fall through to basic right-sizing
      }
    }

    // Fallback to basic right-sizing logic if sophisticated service fails
    let recommendedType = currentType;
    let reasoning: string;
    let confidence: 'low' | 'medium' | 'high';

    // Right-sizing logic based on CPU utilization
    if (metrics.avgCpu < 15 && metrics.maxCpu < 30) {
      // Suggest downsizing
      if (currentType === 't3.2xlarge') recommendedType = 't3.xlarge';
      else if (currentType === 't3.xlarge') recommendedType = 't3.large';
      else if (currentType === 't3.large') recommendedType = 't3.medium';
      else if (currentType === 't3.medium') recommendedType = 't3.small';
      else if (currentType === 'm5.4xlarge') recommendedType = 'm5.2xlarge';
      else if (currentType === 'm5.2xlarge') recommendedType = 'm5.xlarge';
      else if (currentType === 'm5.xlarge') recommendedType = 'm5.large';
      else if (currentType === 'c5.2xlarge') recommendedType = 'c5.xlarge';
      else if (currentType === 'c5.xlarge') recommendedType = 'c5.large';
      else if (currentType === 'r5.2xlarge') recommendedType = 'r5.xlarge';
      else if (currentType === 'r5.xlarge') recommendedType = 'r5.large';

      reasoning = `Low CPU utilization: avg ${metrics.avgCpu.toFixed(1)}%, max ${metrics.maxCpu.toFixed(1)}%`;
      confidence = metrics.avgCpu < 10 ? 'high' : 'medium';
    } else if (metrics.avgCpu > 70 || metrics.maxCpu > 85) {
      // Suggest upsizing
      if (currentType === 't3.small') recommendedType = 't3.medium';
      else if (currentType === 't3.medium') recommendedType = 't3.large';
      else if (currentType === 't3.large') recommendedType = 't3.xlarge';
      else if (currentType === 't3.xlarge') recommendedType = 't3.2xlarge';
      else if (currentType === 'm5.large') recommendedType = 'm5.xlarge';
      else if (currentType === 'm5.xlarge') recommendedType = 'm5.2xlarge';
      else if (currentType === 'm5.2xlarge') recommendedType = 'm5.4xlarge';

      reasoning = `High CPU utilization: avg ${metrics.avgCpu.toFixed(1)}%, max ${metrics.maxCpu.toFixed(1)}%`;
      confidence = metrics.avgCpu > 80 ? 'high' : 'medium';
    } else {
      // Well-sized
      return null;
    }

    // If no change recommended
    if (recommendedType === currentType) return null;

    const recommendedQuote = await this.quoteInstancePrice(recommendedType, region);
    const recommendedCost = recommendedQuote.price;
    const savings = currentCost - recommendedCost;

    // Only recommend if there are savings
    if (savings <= 0) return null;

    return {
      resourceId: instance.InstanceId,
      resourceType: 'EC2 Instance',
      currentConfiguration: currentType,
      recommendedConfiguration: recommendedType,
      estimatedMonthlySavings: savings,
      priceSource: combinedSource(currentQuote, recommendedQuote),
      confidence,
      reasoning,
      metrics: {
        avgCpu: metrics.avgCpu,
        maxCpu: metrics.maxCpu,
        avgMemory: metrics.avgMemory,
        maxMemory: metrics.maxMemory,
      },
    };
  }

  /**
   * Get available instance sizes for a given family
   */
  private async getAvailableInstanceSizes(
    instanceFamily: string,
    region: string
  ): Promise<{ sizes: Array<{ vCpus: number; memoryGB: number; networkPerformance: string; costPerMonth: number }>; source: PriceSource }> {
    // Common instance type mappings (simplified - in production, fetch from EC2 DescribeInstanceTypes)
    const instanceTypeMap: Record<string, { vCpus: number; memoryGB: number }> = {
      // T3 burstable
      't3.nano': { vCpus: 2, memoryGB: 0.5 },
      't3.micro': { vCpus: 2, memoryGB: 1 },
      't3.small': { vCpus: 2, memoryGB: 2 },
      't3.medium': { vCpus: 2, memoryGB: 4 },
      't3.large': { vCpus: 2, memoryGB: 8 },
      't3.xlarge': { vCpus: 4, memoryGB: 16 },
      't3.2xlarge': { vCpus: 8, memoryGB: 32 },
      // M5 general purpose
      'm5.large': { vCpus: 2, memoryGB: 8 },
      'm5.xlarge': { vCpus: 4, memoryGB: 16 },
      'm5.2xlarge': { vCpus: 8, memoryGB: 32 },
      'm5.4xlarge': { vCpus: 16, memoryGB: 64 },
      // M6g Graviton2 general purpose
      'm6g.medium': { vCpus: 1, memoryGB: 4 },
      'm6g.large': { vCpus: 2, memoryGB: 8 },
      'm6g.xlarge': { vCpus: 4, memoryGB: 16 },
      'm6g.2xlarge': { vCpus: 8, memoryGB: 32 },
      'm6g.4xlarge': { vCpus: 16, memoryGB: 64 },
      // M7g Graviton3 general purpose
      'm7g.medium': { vCpus: 1, memoryGB: 4 },
      'm7g.large': { vCpus: 2, memoryGB: 8 },
      'm7g.xlarge': { vCpus: 4, memoryGB: 16 },
      'm7g.2xlarge': { vCpus: 8, memoryGB: 32 },
      // C5 compute optimised
      'c5.large': { vCpus: 2, memoryGB: 4 },
      'c5.xlarge': { vCpus: 4, memoryGB: 8 },
      'c5.2xlarge': { vCpus: 8, memoryGB: 16 },
      // C6g Graviton2 compute optimised
      'c6g.medium': { vCpus: 1, memoryGB: 2 },
      'c6g.large': { vCpus: 2, memoryGB: 4 },
      'c6g.xlarge': { vCpus: 4, memoryGB: 8 },
      'c6g.2xlarge': { vCpus: 8, memoryGB: 16 },
      // R5 memory optimised
      'r5.large': { vCpus: 2, memoryGB: 16 },
      'r5.xlarge': { vCpus: 4, memoryGB: 32 },
      'r5.2xlarge': { vCpus: 8, memoryGB: 64 },
      // R6g Graviton2 memory optimised
      'r6g.medium': { vCpus: 1, memoryGB: 8 },
      'r6g.large': { vCpus: 2, memoryGB: 16 },
      'r6g.xlarge': { vCpus: 4, memoryGB: 32 },
      'r6g.2xlarge': { vCpus: 8, memoryGB: 64 },
    };

    const sizes: Array<{ vCpus: number; memoryGB: number; networkPerformance: string; costPerMonth: number }> = [];
    const quotes: PriceQuote[] = [];

    // Get all instance types in the family
    for (const [type, specs] of Object.entries(instanceTypeMap)) {
      if (type.startsWith(instanceFamily)) {
        const quote = await this.quoteInstancePrice(type, region);
        const cost = quote.price;
        if (cost > 0) {
          quotes.push(quote);
          sizes.push({
            vCpus: specs.vCpus,
            memoryGB: specs.memoryGB,
            networkPerformance: 'Up to 10 Gbps', // Simplified
            costPerMonth: cost,
          });
        }
      }
    }

    return { sizes: sizes.sort((a, b) => a.costPerMonth - b.costPerMonth), source: combinedSource(...quotes) };
  }
}
