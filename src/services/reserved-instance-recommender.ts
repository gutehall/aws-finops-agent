/**
 * Reserved Instance Recommender Service
 * 
 * Analyzes usage patterns and recommends Reserved Instances (RIs) or Savings Plans
 * for cost optimization
 */

import {
  EC2Client,
  DescribeReservedInstancesCommand,
  DescribeReservedInstancesOfferingsCommand,
  type ReservedInstances,
  type ReservedInstancesOffering,
} from '@aws-sdk/client-ec2';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { AWSPricingService, getPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from './aws-pricing-service.js';
import { logger } from '../utils/logger.js';
import { getConfig } from '../config.js';
import { regionalClient } from '../aws/scan-scope.js';

export interface RIRecommendation {
  resourceId: string;
  resourceType: string;
  instanceType: string;
  region: string;
  currentMonthlyCost: number;
  recommendedRIType: 'Standard' | 'Convertible';
  recommendedTerm: '1yr' | '3yr';
  recommendedPaymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
  estimatedMonthlyCost: number;
  estimatedMonthlySavings: number;
  savingsPercentage: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  reasoning: string;
  utilizationThreshold: number; // Minimum utilization % to recommend RI
  /** `legacy-table` when the on-demand price or the RI options came from estimates. */
  priceSource: PriceSource;
}

export class ReservedInstanceRecommender {
  private ec2Client: EC2Client;
  private cloudwatchClient: CloudWatchClient;
  private pricingService: AWSPricingService;
  /** Source of the options from the last getRIOptions call (one recommender per lookup). */
  private optionsSource: PriceSource = 'price-list';
  private region: string;

  constructor(region: string = 'us-east-1') {
    this.region = region;
    this.ec2Client = regionalClient(EC2Client);
    this.cloudwatchClient = regionalClient(CloudWatchClient);
    this.pricingService = getPricingService();
  }

  /**
   * Analyze instance usage and recommend Reserved Instances
   */
  async recommendReservedInstances(
    instanceId: string,
    instanceType: string,
    region: string,
    minUtilizationPercent: number = 70,
    minMonthlyCost: number = 50
  ): Promise<RIRecommendation | null> {
    try {
      // Get instance utilization over the last 30 days
      const utilization = await this.getInstanceUtilization(instanceId, 30);
      
      if (utilization.avgUtilization < minUtilizationPercent) {
return null;
      }

      // Get current on-demand monthly cost
      const onDemandQuote = await this.pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region);
      const onDemandMonthly = onDemandQuote.price;
      
      if (onDemandMonthly < minMonthlyCost) {
return null;
      }

      // Get RI pricing options
      const riOptions = await this.getRIOptions(instanceType, region);
      
      if (riOptions.length === 0) {
        logger.warn(`No RI offerings found for ${instanceType} in ${region}`);
        return null;
      }

      // Find best RI option (highest savings with reasonable term)
      const bestOption = this.findBestRIOption(riOptions, onDemandMonthly, utilization.avgUtilization);

      if (!bestOption || bestOption.savingsPercentage < 20) {
        return null; // Not worth it if savings < 20%
      }

      return {
        resourceId: instanceId,
        resourceType: 'EC2',
        instanceType,
        region,
        currentMonthlyCost: onDemandMonthly,
        recommendedRIType: bestOption.riType,
        recommendedTerm: bestOption.term,
        recommendedPaymentOption: bestOption.paymentOption,
        estimatedMonthlyCost: bestOption.monthlyCost,
        estimatedMonthlySavings: bestOption.monthlySavings,
        savingsPercentage: bestOption.savingsPercentage,
        confidence: this.calculateConfidence(utilization, bestOption.savingsPercentage),
        reasoning: this.generateReasoning(utilization, bestOption),
        utilizationThreshold: minUtilizationPercent,
        priceSource: combinedSource(onDemandQuote, { price: 0, source: this.optionsSource }),
      };
    } catch (error) {
      logger.error(`Error generating RI recommendation for ${instanceId}`, error);
      return null;
    }
  }

  /**
   * Get instance utilization metrics
   */
  private async getInstanceUtilization(
    instanceId: string,
    days: number
  ): Promise<{
    avgUtilization: number;
    minUtilization: number;
    maxUtilization: number;
    hoursRunning: number;
  }> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - days * 24 * 60 * 60 * 1000);

    const [cpuMetrics, statusMetrics] = await Promise.all([
      this.getMetric(instanceId, 'CPUUtilization', startTime, endTime),
      this.getMetric(instanceId, 'StatusCheckFailed', startTime, endTime),
    ]);

    const cpuValues = cpuMetrics.map(dp => dp.Average || 0);
    const avgUtilization = cpuValues.length > 0
      ? cpuValues.reduce((sum, val) => sum + val, 0) / cpuValues.length
      : 0;
    const minUtilization = Math.min(...cpuValues, 0);
    const maxUtilization = Math.max(...cpuValues, 0);

    // Estimate hours running (simplified - assumes running if we have metrics)
    const hoursRunning = cpuMetrics.length * 1; // Assuming 1-hour periods

    return {
      avgUtilization,
      minUtilization,
      maxUtilization,
      hoursRunning,
    };
  }

  /**
   * Get Reserved Instance pricing options
   */
  private async getRIOptions(
    instanceType: string,
    region: string
  ): Promise<Array<{
    riType: 'Standard' | 'Convertible';
    term: '1yr' | '3yr';
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
    monthlyCost: number;
    upfrontCost: number;
  }>> {
    try {
      const offerings: ReservedInstancesOffering[] = [];
      let nextToken: string | undefined;

      do {
        const command = new DescribeReservedInstancesOfferingsCommand({
          InstanceType: instanceType as any, // AWS SDK type is overly strict
          ProductDescription: 'Linux/UNIX',
          OfferingType: 'All Upfront',
          MaxResults: 100,
          NextToken: nextToken,
        });

        const response = await this.ec2Client.send(command);
        if (response.ReservedInstancesOfferings) {
          offerings.push(...response.ReservedInstancesOfferings);
        }
        nextToken = response.NextToken;
      } while (nextToken);

      // Convert offerings to pricing options
      const options: Array<{
        riType: 'Standard' | 'Convertible';
        term: '1yr' | '3yr';
        paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
        monthlyCost: number;
        upfrontCost: number;
      }> = [];

      for (const offering of offerings) {
        if (!offering.ReservedInstancesOfferingId || !offering.FixedPrice || !offering.UsagePrice) {
          continue;
        }

        const termYears = offering.Duration ? Math.floor(offering.Duration / (365 * 24 * 60 * 60)) : 1;
        const term = termYears >= 3 ? '3yr' : '1yr';
        const riType = offering.OfferingClass === 'convertible' ? 'Convertible' : 'Standard';
        // PaymentOption may not be in the type definition but exists in the API response
        const paymentOption = (offering as any).PaymentOption || 'all-upfront';

        // Calculate monthly cost
        const upfront = parseFloat(offering.FixedPrice?.toString() || '0');
        const hourly = parseFloat(offering.UsagePrice?.toString() || '0');
        const monthly = (upfront / (termYears * 12)) + (hourly * 730);

        options.push({
          riType,
          term,
          paymentOption: paymentOption as 'no-upfront' | 'partial-upfront' | 'all-upfront',
          monthlyCost: monthly,
          upfrontCost: upfront,
        });
      }

      this.optionsSource = 'price-list';
      return options;
    } catch (error) {
      logger.error(`Error fetching RI options for ${instanceType}`, error);
      // Return estimated options based on typical savings
      this.optionsSource = 'legacy-table';
      return this.getEstimatedRIOptions(instanceType);
    }
  }

  /**
   * Get estimated RI options when API fails
   */
  private async getEstimatedRIOptions(instanceType: string): Promise<Array<{
    riType: 'Standard' | 'Convertible';
    term: '1yr' | '3yr';
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
    monthlyCost: number;
    upfrontCost: number;
  }>> {
    // Get on-demand price first
    const onDemandMonthly = await this.pricingService.getOnDemandPrice('AmazonEC2', instanceType, this.region);
    
    return [
      {
        riType: 'Standard',
        term: '1yr',
        paymentOption: 'no-upfront',
        monthlyCost: onDemandMonthly * 0.58, // ~42% savings
        upfrontCost: 0,
      },
      {
        riType: 'Standard',
        term: '3yr',
        paymentOption: 'no-upfront',
        monthlyCost: onDemandMonthly * 0.45, // ~55% savings
        upfrontCost: 0,
      },
      {
        riType: 'Standard',
        term: '1yr',
        paymentOption: 'all-upfront',
        monthlyCost: onDemandMonthly * 0.50, // ~50% savings
        upfrontCost: onDemandMonthly * 6, // 6 months upfront
      },
      {
        riType: 'Standard',
        term: '3yr',
        paymentOption: 'all-upfront',
        monthlyCost: onDemandMonthly * 0.38, // ~62% savings
        upfrontCost: onDemandMonthly * 18, // 18 months upfront
      },
    ];
  }

  /**
   * Find best RI option based on savings and utilization
   */
  private findBestRIOption(
    options: Array<{
      riType: 'Standard' | 'Convertible';
      term: '1yr' | '3yr';
      paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
      monthlyCost: number;
      upfrontCost: number;
    }>,
    onDemandMonthly: number,
    utilization: number
  ): {
    riType: 'Standard' | 'Convertible';
    term: '1yr' | '3yr';
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
    monthlyCost: number;
    monthlySavings: number;
    savingsPercentage: number;
  } | null {
    let bestOption: {
      riType: 'Standard' | 'Convertible';
      term: '1yr' | '3yr';
      paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
      monthlyCost: number;
      monthlySavings: number;
      savingsPercentage: number;
    } | null = null;
    let bestScore = 0;

    for (const option of options) {
      const monthlySavings = onDemandMonthly - option.monthlyCost;
      const savingsPercentage = (monthlySavings / onDemandMonthly) * 100;

      // Score based on savings, term preference, and utilization match
      // Prefer 1yr if utilization is uncertain, 3yr if utilization is high
      const termScore = option.term === '3yr' && utilization > 85 ? 1.2 : 1.0;
      const paymentScore = option.paymentOption === 'no-upfront' ? 1.1 : 1.0; // Prefer no-upfront
      const score = savingsPercentage * termScore * paymentScore;

      if (score > bestScore && savingsPercentage > 20) {
        bestScore = score;
        bestOption = {
          ...option,
          monthlySavings,
          savingsPercentage,
        };
      }
    }

    return bestOption;
  }

  /**
   * Calculate confidence level for recommendation
   */
  private calculateConfidence(
    utilization: { avgUtilization: number; minUtilization: number; maxUtilization: number },
    savingsPercentage: number
  ): 'HIGH' | 'MEDIUM' | 'LOW' {
    if (utilization.avgUtilization > 85 && utilization.minUtilization > 70 && savingsPercentage > 40) {
      return 'HIGH';
    }
    if (utilization.avgUtilization > 70 && savingsPercentage > 30) {
      return 'MEDIUM';
    }
    return 'LOW';
  }

  /**
   * Generate reasoning for recommendation
   */
  private generateReasoning(
    utilization: { avgUtilization: number; minUtilization: number; maxUtilization: number },
    option: {
      riType: 'Standard' | 'Convertible';
      term: '1yr' | '3yr';
      paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront';
      monthlySavings: number;
      savingsPercentage: number;
    }
  ): string {
    return `Instance has consistent high utilization (avg ${utilization.avgUtilization.toFixed(1)}%, min ${utilization.minUtilization.toFixed(1)}%). ` +
           `A ${option.term} ${option.riType} Reserved Instance with ${option.paymentOption} payment would save ` +
           `$${option.monthlySavings.toFixed(2)}/month (${option.savingsPercentage.toFixed(1)}% savings). ` +
           `${option.term === '3yr' ? '3-year term offers better savings for stable workloads.' : '1-year term provides flexibility.'}`;
  }

  /**
   * Get CloudWatch metric
   */
  private async getMetric(
    instanceId: string,
    metricName: string,
    startTime: Date,
    endTime: Date
  ): Promise<Datapoint[]> {
    const command = new GetMetricStatisticsCommand({
      Namespace: 'AWS/EC2',
      MetricName: metricName,
      Dimensions: [
        {
          Name: 'InstanceId',
          Value: instanceId,
        },
      ],
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600, // 1 hour
      Statistics: ['Average', 'Minimum', 'Maximum'],
    });

    try {
      const response = await this.cloudwatchClient.send(command);
      return response.Datapoints || [];
    } catch (error) {
      logger.warn(`Error getting metric ${metricName} for ${instanceId}`, error);
      return [];
    }
  }
}

/**
 * Convenience function to get RI recommendations
 */
export async function getRIRecommendations(
  instanceId: string,
  instanceType: string,
  region: string
): Promise<RIRecommendation | null> {
  const recommender = new ReservedInstanceRecommender(region);
  return recommender.recommendReservedInstances(instanceId, instanceType, region);
}

