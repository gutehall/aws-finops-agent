/**
 * EBS Analyzer
 * 
 * Analyzes EBS volumes for cost optimization opportunities
 */

import {
  EC2Client,
  DescribeVolumesCommand,
  type Volume,
} from '@aws-sdk/client-ec2';
import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type WasteDetectionResult,
  type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { getConfig } from '../config.js';

import { logger } from '../utils/logger.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { recordIdentity } from '../identity.js';
const ec2Client = regionalClient(EC2Client);

// Legacy EBS pricing per GB/month - eu-west-1, updated 2026-03
const EBS_PRICING_LEGACY = {
  gp3: 0.088,
  gp2: 0.11,
  io1: 0.131,
  io2: 0.138,
  st1: 0.050,
  sc1: 0.018,
  standard: 0.05,
};

// Additional per-IOPS/month charge for provisioned IOPS volume types (eu-west-1)
const EBS_IOPS_PRICING_LEGACY: Partial<Record<string, number>> = {
  io1: 0.072,
  io2: 0.074,
};

/**
 * Get EBS volume pricing with dynamic pricing support
 * EBS pricing is per GB/month and consistent within regions
 */
async function getEBSPricing(): Promise<typeof EBS_PRICING_LEGACY> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';
  
  if (useDynamicPricing) {
    logger.info('✓ Using EBS pricing (per GB/month)');
  }
  
  // EBS pricing is consistent, return standard rates
  // Future: Could fetch from Pricing API for exact regional variations
  return EBS_PRICING_LEGACY;
}

export class EBSAnalyzer implements ServiceAnalyzer {
  serviceName = 'EBS';
  version = '1.0.0';
  enabled = true;
  priority = 4;

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('💾 Analyzing EBS volumes...');
    const startTime = Date.now();

    try {
      const volumes = await this.getAllVolumes();
      logger.info(`Found ${volumes.length} EBS volumes`);

      const recommendations: RightSizingRecommendation[] = [];
      const wasteDetected: WasteDetectionResult[] = [];
      let totalCost = 0;
      let unattachedCount = 0;
      
      const pricing = await getEBSPricing();

      for (const volume of volumes) {
        if (!volume.VolumeId) continue;

        const volumeType = volume.VolumeType || 'gp2';
        const sizeGB = volume.Size || 0;
        const volumePrice = pricing[volumeType] || pricing.gp2;
        const iopsPrice = EBS_IOPS_PRICING_LEGACY[volumeType];
        const volumeCost = sizeGB * volumePrice + (iopsPrice ? (volume.Iops || 0) * iopsPrice : 0);
        totalCost += volumeCost;

        // Detect waste
        const waste = this.detectVolumeWaste(volume, volumeCost);
        if (waste) {
          wasteDetected.push(waste);
          if (waste.wasteType === 'orphaned') unattachedCount++;
        }

        // Generate recommendation
        const rec = this.getVolumeRecommendation(volume, volumeCost, pricing);
        if (rec) {
          recommendations.push(rec);
        }
      }

      const analysisTime = Date.now() - startTime;

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: volumes.length,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected,
        metrics: {
          idleResources: unattachedCount,
        },
        analysisTime,
      };
    } catch (error) {
      logger.error('Error analyzing EBS:', error);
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
    const volumes = await this.getAllVolumes();
    const wasteResults: WasteDetectionResult[] = [];
    const pricing = await getEBSPricing();

    for (const volume of volumes) {
      const volumeType = volume.VolumeType || 'gp2';
      const sizeGB = volume.Size || 0;
      const volumePrice = pricing[volumeType] || pricing.gp2;
      const iopsPrice = EBS_IOPS_PRICING_LEGACY[volumeType];
      const volumeCost = sizeGB * volumePrice + (iopsPrice ? (volume.Iops || 0) * iopsPrice : 0);

      const waste = this.detectVolumeWaste(volume, volumeCost);
      if (waste) {
        wasteResults.push(waste);
      }
    }

    return wasteResults;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    const volumes = await this.getAllVolumes();
    const recommendations: RightSizingRecommendation[] = [];
    const pricing = await getEBSPricing();

    for (const volume of volumes) {
      const volumeType = volume.VolumeType || 'gp2';
      const sizeGB = volume.Size || 0;
      const volumePrice = pricing[volumeType] || pricing.gp2;
      const iopsPrice = EBS_IOPS_PRICING_LEGACY[volumeType];
      const volumeCost = sizeGB * volumePrice + (iopsPrice ? (volume.Iops || 0) * iopsPrice : 0);

      const rec = this.getVolumeRecommendation(volume, volumeCost, pricing);
      if (rec) {
        recommendations.push(rec);
      }
    }

    return recommendations;
  }

  private async getAllVolumes(): Promise<Volume[]> {
    const volumes: Volume[] = [];
    let nextToken: string | undefined;

    do {
      const command = new DescribeVolumesCommand({
        NextToken: nextToken,
        MaxResults: 500,
      });

      const response = await ec2Client.send(command);
      nextToken = response.NextToken;

      if (response.Volumes) {
        for (const volume of response.Volumes) recordIdentity({ id: volume.VolumeId, tags: volume.Tags ?? [] });
        volumes.push(...response.Volumes);
      }
    } while (nextToken);

    return volumes;
  }

  private detectVolumeWaste(volume: Volume, cost: number): WasteDetectionResult | null {
    if (!volume.VolumeId) return null;

    // Check for unattached volumes
    if (volume.State === 'available') {
      return {
        resourceId: volume.VolumeId,
        resourceType: 'EBS Volume',
        wasteType: 'orphaned',
        severity: 'high',
        estimatedMonthlyCost: cost,
        description: `Unattached ${volume.VolumeType} volume (${volume.Size} GB) - paying for storage but not in use`,
        recommendation: 'Create snapshot and delete volume if no longer needed',
        autoRemediable: false,
      };
    }

    return null;
  }

  private getVolumeRecommendation(volume: Volume, cost: number, pricing: typeof EBS_PRICING_LEGACY): RightSizingRecommendation | null {
    if (!volume.VolumeId || !volume.VolumeType) return null;

    const volumeType = volume.VolumeType;
    const sizeGB = volume.Size || 0;

    // Recommend GP3 if using GP2 (GP3 is cheaper and more performant)
    if (volumeType === 'gp2' && sizeGB > 0) {
      const currentCost = cost;
      const savings = sizeGB * (pricing.gp2 - pricing.gp3);

      if (savings > 1) {
        // Only recommend if savings > $1/month
        return {
          resourceId: volume.VolumeId,
          resourceType: 'EBS Volume',
          currentConfiguration: `${volumeType} (${sizeGB} GB)`,
          recommendedConfiguration: `gp3 (${sizeGB} GB)`,
          estimatedMonthlySavings: savings,
          confidence: 'high',
          reasoning: `GP3 volumes are cheaper than GP2 ($${pricing.gp3}/GB vs $${pricing.gp2}/GB) and offer better baseline performance`,
          metrics: {
            sizeGB,
            currentCost,
            recommendedCost: currentCost - savings,
          },
        };
      }
    }

    // Recommend Cold HDD (sc1) for infrequently accessed large volumes
    if ((volumeType === 'gp2' || volumeType === 'gp3') && sizeGB > 500) {
      const currentCost = cost;
      const sc1Cost = sizeGB * pricing.sc1;
      const savings = currentCost - sc1Cost;

      if (savings > 10) {
        // Significant savings for large volumes
        return {
          resourceId: volume.VolumeId,
          resourceType: 'EBS Volume',
          currentConfiguration: `${volumeType} (${sizeGB} GB)`,
          recommendedConfiguration: `sc1 (${sizeGB} GB)`,
          estimatedMonthlySavings: savings,
          confidence: 'medium',
          reasoning: `Large volume (${sizeGB} GB) could use Cold HDD for infrequently accessed data with 70-85% cost savings`,
          metrics: {
            sizeGB,
            currentCost,
            recommendedCost: sc1Cost,
          },
        };
      }
    }

    return null;
  }
}
