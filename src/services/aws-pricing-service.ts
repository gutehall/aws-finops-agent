/**
 * AWS Pricing Service
 * 
 * Fetches real-time pricing from AWS Price List API with an embedded fallback,
 * cached in memory for the process
 * Replaces hardcoded pricing constants throughout the codebase
 */

import {
  PricingClient,
  GetProductsCommand,
} from '@aws-sdk/client-pricing';
import { EC2Client, DescribeSpotPriceHistoryCommand } from '@aws-sdk/client-ec2';
import { fallbackPricing } from '../data/fallback-pricing.js';
import { currentScanContext, globalClient } from '../aws/scan-scope.js';
import { logger } from '../utils/logger.js';

export interface PricingRequest {
  serviceCode: string;
  instanceType: string;
  region: string;
}

/** Where a price came from: the Price List API (or spot history), or an embedded table. */
export type PriceSource = 'price-list' | 'legacy-table';

export interface PriceQuote {
  price: number;
  source: PriceSource;
}

export const listPrice = (price: number): PriceQuote => ({ price, source: 'price-list' });
export const legacyPrice = (price: number): PriceQuote => ({ price, source: 'legacy-table' });

/** `legacy-table` if any input came from an embedded table, else `price-list`. */
export function combinedSource(...quotes: PriceQuote[]): PriceSource {
  return quotes.some((q) => q.source === 'legacy-table') ? 'legacy-table' : 'price-list';
}

type Settled = { ok: true; quote: PriceQuote } | { ok: false; error: unknown };

/**
 * Process-level price cache keyed by the full query. Failures are cached too,
 * so a key that cannot be priced is not retried for every resource.
 */
const priceCache = new Map<string, Promise<Settled>>();

async function cachedQuote(key: string, lookup: () => Promise<PriceQuote>): Promise<PriceQuote> {
  let entry = priceCache.get(key);
  if (!entry) {
    entry = lookup().then(
      (quote): Settled => ({ ok: true, quote }),
      (error: unknown): Settled => ({ ok: false, error }),
    );
    priceCache.set(key, entry);
  }
  const settled = await entry;
  if (settled.ok) return settled.quote;
  throw settled.error;
}

/** Forget every cached price (tests). */
export function clearPriceCache(): void {
  priceCache.clear();
}

export class AWSPricingService {
  private pricingClient: PricingClient;

  // Prices are cached in the process-level priceCache above, filled from the Price List API and DescribeSpotPriceHistory.
  constructor() {
    // AWS Pricing API is only available in us-east-1
    this.pricingClient = globalClient(PricingClient);
  }

  /**
   * Get on-demand pricing for a resource
   */
  async getOnDemandPrice(
    serviceCode: string,
    instanceType: string,
    region: string
  ): Promise<number> {
    return (await this.quoteOnDemandPrice(serviceCode, instanceType, region)).price;
  }

  /**
   * On-demand price with its source: the Price List API, else the embedded
   * fallback table. Throws when neither has a price.
   */
  quoteOnDemandPrice(serviceCode: string, instanceType: string, region: string): Promise<PriceQuote> {
    return cachedQuote(`ondemand|${serviceCode}|${instanceType}|${region}`, async () => {
      try {
        // 2. Fetch from AWS Pricing API
        return listPrice(await this.fetchPriceFromAPI(serviceCode, instanceType, region));
      } catch (error) {
        logger.warn('Error fetching pricing', { serviceCode, instanceType, region, error });

        // 4. Fallback to embedded pricing
        const fallbackPrice = this.getFallbackPrice(serviceCode, instanceType, region);
        if (fallbackPrice > 0) {
          logger.warn('Using fallback pricing', { serviceCode, instanceType, region, price: fallbackPrice });
          return legacyPrice(fallbackPrice);
        }

        throw new Error(`Unable to determine pricing for ${serviceCode} ${instanceType} in ${region}`, { cause: error });
      }
    });
  }

  /**
   * Get spot pricing for an EC2 instance type
   * Uses EC2 DescribeSpotPriceHistory API, returns median of last 24h as monthly price
   */
  async getSpotPrice(
    instanceType: string,
    region: string,
    availabilityZone?: string
  ): Promise<number> {
    return (await this.quoteSpotPrice(instanceType, region, availabilityZone)).price;
  }

  quoteSpotPrice(instanceType: string, region: string, availabilityZone?: string): Promise<PriceQuote> {
    return cachedQuote(`spot|${instanceType}|${region}|${availabilityZone ?? ''}`, async () => {
      try {
        return listPrice(await this.fetchSpotPriceFromAPI(instanceType, region, availabilityZone));
      } catch (error) {
        logger.warn('Error fetching spot pricing', { instanceType, region, error });
        const onDemand = await this.getOnDemandPrice('AmazonEC2', instanceType, region);
        const fallbackPrice = onDemand * 0.3;
        logger.warn('Using spot fallback pricing', { instanceType, region, price: fallbackPrice });
        return legacyPrice(fallbackPrice);
      }
    });
  }

  /**
   * Get Reserved Instance pricing for EC2
   * Uses Pricing API with termType: Reserved, returns effective monthly price
   */
  async getRIPricing(
    instanceType: string,
    region: string,
    term: '1yr' | '3yr',
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront'
  ): Promise<number> {
    return (await this.quoteRIPricing(instanceType, region, term, paymentOption)).price;
  }

  quoteRIPricing(
    instanceType: string,
    region: string,
    term: '1yr' | '3yr',
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront'
  ): Promise<PriceQuote> {
    return cachedQuote(`ri|${instanceType}|${region}|${term}|${paymentOption}`, async () => {
      try {
        return listPrice(await this.fetchRIPriceFromAPI(instanceType, region, term, paymentOption));
      } catch (error) {
        logger.warn('Error fetching RI pricing', { instanceType, region, term, paymentOption, error });
        const onDemand = await this.getOnDemandPrice('AmazonEC2', instanceType, region);
        const fallbackPrice = onDemand * this.getRIFallbackDiscount(term, paymentOption);
        logger.warn('Using RI fallback pricing', { instanceType, region, term, paymentOption, price: fallbackPrice });
        return legacyPrice(fallbackPrice);
      }
    });
  }

  /**
   * Batch fetch prices for multiple resources
   */
  async getBatchPrices(requests: PricingRequest[]): Promise<Map<string, number>> {
    const results = new Map<string, number>();
    
    // Process in parallel with controlled concurrency
    const batchSize = 5;
    for (let i = 0; i < requests.length; i += batchSize) {
      const batch = requests.slice(i, i + batchSize);
      const promises = batch.map(async (req) => {
        const key = `${req.serviceCode}:${req.instanceType}:${req.region}`;
        try {
          const price = await this.getOnDemandPrice(req.serviceCode, req.instanceType, req.region);
          results.set(key, price);
        } catch (error) {
          logger.error('Error in batch pricing', error, { request: req });
          results.set(key, 0);
        }
      });
      await Promise.all(promises);
    }

    return results;
  }

  /**
   * Get Fargate per-hour pricing for vCPU or memory.
   * Returns an hourly rate (NOT monthly) — callers multiply by actual task hours.
   * Supports x86_64 (default) and arm64 (Graviton2, ~20% cheaper).
   */
  async getFargatePrice(
    pricingType: 'vcpu' | 'memory',
    region: string,
    architecture: 'x86_64' | 'arm64' = 'x86_64'
  ): Promise<number> {
    return (await this.quoteFargatePrice(pricingType, region, architecture)).price;
  }

  quoteFargatePrice(
    pricingType: 'vcpu' | 'memory',
    region: string,
    architecture: 'x86_64' | 'arm64' = 'x86_64'
  ): Promise<PriceQuote> {
    return cachedQuote(`fargate|${pricingType}|${region}|${architecture}`, async () => {
      try {
        return listPrice(await this.fetchFargatePriceFromAPI(pricingType, region, architecture));
      } catch (error) {
        logger.warn('Falling back to embedded Fargate pricing', { pricingType, region, architecture, error });
        return legacyPrice(this.getFargateFallbackPrice(pricingType, region, architecture));
      }
    });
  }

  /**
   * Fetch Fargate per-hour pricing from the AWS Pricing API.
   * Returns raw $/hr (NOT multiplied by 730).
   */
  private async fetchFargatePriceFromAPI(
    pricingType: 'vcpu' | 'memory',
    region: string,
    architecture: 'x86_64' | 'arm64'
  ): Promise<number> {
    const regionName = this.getRegionName(region);
    const isArm = architecture === 'arm64';

    // Pricing API group names for Fargate
    const groupMap = {
      vcpu: isArm ? 'ECS-Fargate-ARM-vCPU-Hours' : 'ECS-Fargate-vCPU-Hours',
      memory: isArm ? 'ECS-Fargate-ARM-Memory-Hours' : 'ECS-Fargate-Memory-Hours',
    };

    const command = new GetProductsCommand({
      ServiceCode: 'AmazonECS',
      Filters: [
        { Type: 'TERM_MATCH', Field: 'group', Value: groupMap[pricingType] },
        { Type: 'TERM_MATCH', Field: 'location', Value: regionName },
      ],
      MaxResults: 5,
    });

    const response = await this.pricingClient.send(command);
    if (!response.PriceList || response.PriceList.length === 0) {
      throw new Error(`No Fargate pricing found for ${pricingType} ${architecture} in ${region}`);
    }

    const product = JSON.parse(response.PriceList[0]);
    const terms = product.terms?.OnDemand;
    if (!terms) throw new Error('No OnDemand terms in Fargate pricing response');

    const termKey = Object.keys(terms)[0]!;
    const priceDimensions = terms[termKey].priceDimensions;
    const dimKey = Object.keys(priceDimensions)[0]!;
    const hourlyRate = parseFloat(priceDimensions[dimKey].pricePerUnit.USD);

    if (hourlyRate <= 0) throw new Error('Invalid Fargate pricing: zero or negative rate');

    logger.info('Fetched Fargate pricing from API', { pricingType, region, architecture, hourlyRate });
    return hourlyRate;
  }

  /**
   * Embedded Fargate fallback pricing (per-hour rates, updated 2026-03).
   */
  private getFargateFallbackPrice(
    pricingType: 'vcpu' | 'memory',
    region: string,
    architecture: 'x86_64' | 'arm64'
  ): number {
    const isArm = architecture === 'arm64';

    // ARM (Graviton2) is ~20% cheaper than x86
    const fallback = {
      vcpu: {
        'us-east-1': isArm ? 0.03238 : 0.04048,
        'us-east-2': isArm ? 0.03238 : 0.04048,
        'us-west-1': isArm ? 0.03471 : 0.04335,
        'us-west-2': isArm ? 0.03238 : 0.04048,
        'eu-west-1': isArm ? 0.03565 : 0.04452,
        'eu-central-1': isArm ? 0.03638 : 0.04543,
        'ap-southeast-1': isArm ? 0.03638 : 0.04543,
        'ap-northeast-1': isArm ? 0.03638 : 0.04543,
      } as Record<string, number>,
      memory: {
        'us-east-1': isArm ? 0.003560 : 0.004445,
        'us-east-2': isArm ? 0.003560 : 0.004445,
        'us-west-1': isArm ? 0.003815 : 0.004769,
        'us-west-2': isArm ? 0.003560 : 0.004445,
        'eu-west-1': isArm ? 0.003920 : 0.004899,
        'eu-central-1': isArm ? 0.003999 : 0.004997,
        'ap-southeast-1': isArm ? 0.003999 : 0.004997,
        'ap-northeast-1': isArm ? 0.003999 : 0.004997,
      } as Record<string, number>,
    };

    const table = fallback[pricingType];
    return table[region] ?? table['us-east-1']!;
  }


  /**
   * Fetch price from AWS Pricing API
   */
  private async fetchPriceFromAPI(
    serviceCode: string,
    instanceType: string,
    region: string
  ): Promise<number> {
// Map service codes to AWS service codes
    const serviceMap: Record<string, string> = {
      'AmazonEC2': 'AmazonEC2',
      'AmazonRDS': 'AmazonRDS',
      'AmazonS3': 'AmazonS3',
      'AWSLambda': 'AWSLambda',
    };

    const awsServiceCode = serviceMap[serviceCode] || serviceCode;

    // Build filters based on service type
    const filters = this.buildPricingFilters(awsServiceCode, instanceType, region);

    const command = new GetProductsCommand({
      ServiceCode: awsServiceCode,
      Filters: filters,
      MaxResults: 10,
    });

    const response = await this.pricingClient.send(command);

    if (!response.PriceList || response.PriceList.length === 0) {
      throw new Error(`No pricing data found for ${instanceType} in ${region}`);
    }

    // Parse pricing data
    const price = this.parsePricingData(response.PriceList[0], serviceCode);
    
    logger.info('Fetched pricing from API', { serviceCode, instanceType, region, price });
    return price;
  }

  /**
   * Build pricing API filters based on service type
   */
  private buildPricingFilters(serviceCode: string, instanceType: string, region: string): any[] {
    const regionName = this.getRegionName(region);

    if (serviceCode === 'AmazonEC2') {
      return [
        { Type: 'TERM_MATCH', Field: 'instanceType', Value: instanceType },
        { Type: 'TERM_MATCH', Field: 'location', Value: regionName },
        { Type: 'TERM_MATCH', Field: 'operatingSystem', Value: 'Linux' },
        { Type: 'TERM_MATCH', Field: 'tenancy', Value: 'Shared' },
        { Type: 'TERM_MATCH', Field: 'capacitystatus', Value: 'Used' },
        { Type: 'TERM_MATCH', Field: 'preInstalledSw', Value: 'NA' },
      ];
    }

    if (serviceCode === 'AmazonRDS') {
      // Use MySQL Single-AZ as baseline — close enough for cost estimation across engines
      return [
        { Type: 'TERM_MATCH', Field: 'instanceType', Value: instanceType },
        { Type: 'TERM_MATCH', Field: 'location', Value: regionName },
        { Type: 'TERM_MATCH', Field: 'databaseEngine', Value: 'MySQL' },
        { Type: 'TERM_MATCH', Field: 'deploymentOption', Value: 'Single-AZ' },
        { Type: 'TERM_MATCH', Field: 'licenseModel', Value: 'No license required' },
      ];
    }

    return [];
  }

  /**
   * Parse pricing data from API response
   */
  private parsePricingData(priceItem: string, serviceCode: string): number {
    try {
      const product = JSON.parse(priceItem);
      
      // Navigate to on-demand pricing
      const terms = product.terms?.OnDemand;
      if (!terms) {
        throw new Error('No OnDemand terms found');
      }

      // Get first term
      const termKey = Object.keys(terms)[0]!;
      const term = terms[termKey];

      // Get price dimensions
      const priceDimensions = term.priceDimensions;
      const dimensionKey = Object.keys(priceDimensions)[0]!;
      const dimension = priceDimensions[dimensionKey];

      // Extract hourly price
      const pricePerUnit = parseFloat(dimension.pricePerUnit.USD);

      // Convert to monthly (730 hours)
      const monthlyPrice = pricePerUnit * 730;

      return monthlyPrice;
    } catch (error) {
      logger.error('Error parsing pricing data', error);
      throw new Error('Failed to parse pricing data', { cause: error });
    }
  }




  /**
   * Fetch spot price from EC2 DescribeSpotPriceHistory API
   * Returns median of last 24h spot prices as monthly (730h) price
   */
  private async fetchSpotPriceFromAPI(
    instanceType: string,
    region: string,
    availabilityZone?: string
  ): Promise<number> {
    const ctx = currentScanContext();
    const ec2Client = region === ctx.region ? ctx.regional(EC2Client) : ctx.global(EC2Client, region);
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 24 * 60 * 60 * 1000);

    const command = new DescribeSpotPriceHistoryCommand({
      InstanceTypes: [instanceType as any],
      ProductDescriptions: ['Linux/UNIX'],
      StartTime: startTime,
      EndTime: endTime,
      MaxResults: 500,
      ...(availabilityZone && {
        Filters: [{ Name: 'availability-zone', Values: [availabilityZone] }],
      }),
    });
    const response = await ec2Client.send(command);
    const spotPrices = response.SpotPriceHistory || [];

    if (spotPrices.length === 0) {
      throw new Error(`No spot price data found for ${instanceType} in ${region}`);
    }

    const prices = spotPrices.map((sp) => parseFloat(sp.SpotPrice || '0')).filter((p) => p > 0);
    if (prices.length === 0) {
      throw new Error(`No valid spot prices for ${instanceType} in ${region}`);
    }

    prices.sort((a, b) => a - b);
    const medianHourly = prices.length % 2 === 0
      ? (prices[prices.length / 2 - 1]! + prices[prices.length / 2]!) / 2
      : prices[Math.floor(prices.length / 2)]!;

    const monthlyPrice = medianHourly * 730;
    logger.info('Fetched spot pricing from API', { instanceType, region, monthlyPrice });
    return monthlyPrice;
  }




  /**
   * Fetch RI price from AWS Pricing API
   * Uses GetProducts with termType: Reserved, parses upfront + hourly into effective monthly
   */
  private async fetchRIPriceFromAPI(
    instanceType: string,
    region: string,
    term: '1yr' | '3yr',
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront'
  ): Promise<number> {
    const regionName = this.getRegionName(region);
    const termYears = term === '3yr' ? 3 : 1;
    const paymentOptionMap: Record<string, string> = {
      'no-upfront': 'No Upfront',
      'partial-upfront': 'Partial Upfront',
      'all-upfront': 'All Upfront',
    };
    const awsPaymentOption = paymentOptionMap[paymentOption];

    const filters = [
      { Type: 'TERM_MATCH' as const, Field: 'termType', Value: 'Reserved' },
      { Type: 'TERM_MATCH' as const, Field: 'instanceType', Value: instanceType },
      { Type: 'TERM_MATCH' as const, Field: 'location', Value: regionName },
      { Type: 'TERM_MATCH' as const, Field: 'operatingSystem', Value: 'Linux' },
      { Type: 'TERM_MATCH' as const, Field: 'tenancy', Value: 'Shared' },
      { Type: 'TERM_MATCH' as const, Field: 'term', Value: String(termYears) },
      { Type: 'TERM_MATCH' as const, Field: 'purchaseOption', Value: awsPaymentOption },
    ];

    const command = new GetProductsCommand({
      ServiceCode: 'AmazonEC2',
      Filters: filters,
      MaxResults: 10,
    });

    const response = await this.pricingClient.send(command);
    if (!response.PriceList || response.PriceList.length === 0) {
      throw new Error(`No RI pricing found for ${instanceType} in ${region} (${term}, ${paymentOption})`);
    }

    const monthlyPrice = this.parseRIPricingData(response.PriceList[0], termYears);
    logger.info('Fetched RI pricing from API', { instanceType, region, term, paymentOption, monthlyPrice });
    return monthlyPrice;
  }

  /**
   * Parse RI pricing from Pricing API response
   * Extracts upfront and hourly from terms.Reserved, computes effective monthly
   */
  private parseRIPricingData(priceItem: string, termYears: number): number {
    const product = JSON.parse(priceItem);
    const terms = product.terms?.Reserved;
    if (!terms) {
      throw new Error('No Reserved terms found');
    }

    let upfrontAmount = 0;
    let hourlyRate = 0;

    const termKey = Object.keys(terms)[0]!;
    const term = terms[termKey];
    const priceDimensions = term?.priceDimensions || {};

    for (const dimKey of Object.keys(priceDimensions)) {
      const dim = priceDimensions[dimKey];
      const unit = (dim.unit || '').toLowerCase();
      const price = parseFloat(dim.pricePerUnit?.USD || '0');
      if (unit.includes('upfront') || unit === 'quantity') {
        upfrontAmount += price;
      } else if (unit.includes('hr') || unit === 'hrs') {
        hourlyRate = price;
      }
    }

    const monthlyUpfront = termYears > 0 ? upfrontAmount / (termYears * 12) : 0;
    const monthlyHourly = hourlyRate * 730;
    const monthlyPrice = monthlyUpfront + monthlyHourly;

    if (monthlyPrice <= 0) {
      throw new Error('Invalid RI pricing: zero or negative monthly cost');
    }
    return monthlyPrice;
  }




  /**
   * Get RI fallback discount multiplier (vs on-demand) when API fails
   * Based on reserved-instance-recommender getEstimatedRIOptions
   */
  private getRIFallbackDiscount(
    term: '1yr' | '3yr',
    paymentOption: 'no-upfront' | 'partial-upfront' | 'all-upfront'
  ): number {
    if (term === '1yr') {
      if (paymentOption === 'no-upfront') return 0.58;
      if (paymentOption === 'partial-upfront') return 0.54;
      return 0.50; // all-upfront
    }
    // 3yr
    if (paymentOption === 'no-upfront') return 0.45;
    if (paymentOption === 'partial-upfront') return 0.40;
    return 0.38; // all-upfront
  }

  /**
   * Get fallback price from embedded data
   */
  private getFallbackPrice(serviceCode: string, instanceType: string, region: string): number {
    try {
      // Load fallback pricing data
      const fallbackData = fallbackPricing;
      
      // Map service codes to fallback keys
      const serviceKeyMap: Record<string, string> = {
        'AmazonEC2': 'ec2',
        'AmazonRDS': 'rds',
        'AmazonS3': 's3',
        'AWSLambda': 'lambda',
        'EBS': 'ebs',
      };
      
      const serviceKey = serviceKeyMap[serviceCode];
      if (!serviceKey) {
return 0;
      }
      
      // Try exact region first
      const regionData = fallbackData.regions[region];
      if (regionData && regionData[serviceKey] && regionData[serviceKey][instanceType]) {
return regionData[serviceKey][instanceType];
      }
      
      // Fallback to us-east-1 pricing if region not found
      const defaultRegionData = fallbackData.regions['us-east-1'];
      if (defaultRegionData && defaultRegionData[serviceKey] && defaultRegionData[serviceKey][instanceType]) {
        logger.warn('Using us-east-1 fallback pricing', { serviceCode, instanceType, requestedRegion: region });
        return defaultRegionData[serviceKey][instanceType];
      }
      
      logger.warn('No fallback pricing found', { serviceCode, instanceType, region });
      return 0;
    } catch (error) {
      logger.error('Error loading fallback pricing', error);
      return 0;
    }
  }


  /**
   * Map AWS region code to region name used in Pricing API
   */
  private getRegionName(regionCode: string): string {
    const regionMap: Record<string, string> = {
      'us-east-1': 'US East (N. Virginia)',
      'us-east-2': 'US East (Ohio)',
      'us-west-1': 'US West (N. California)',
      'us-west-2': 'US West (Oregon)',
      'eu-west-1': 'EU (Ireland)',
      'eu-west-2': 'EU (London)',
      'eu-west-3': 'EU (Paris)',
      'eu-central-1': 'EU (Frankfurt)',
      'eu-north-1': 'EU (Stockholm)',
      'ap-northeast-1': 'Asia Pacific (Tokyo)',
      'ap-northeast-2': 'Asia Pacific (Seoul)',
      'ap-southeast-1': 'Asia Pacific (Singapore)',
      'ap-southeast-2': 'Asia Pacific (Sydney)',
      'ap-south-1': 'Asia Pacific (Mumbai)',
      'sa-east-1': 'South America (Sao Paulo)',
      'ca-central-1': 'Canada (Central)',
    };

    return regionMap[regionCode] || regionCode;
  }
}

/**
 * Singleton instance for convenience
 */
let pricingServiceInstance: AWSPricingService | null = null;

export function getPricingService(): AWSPricingService {
  if (!pricingServiceInstance) {
    pricingServiceInstance = new AWSPricingService();
  }
  return pricingServiceInstance;
}
