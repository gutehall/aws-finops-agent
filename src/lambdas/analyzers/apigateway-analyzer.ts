import {
  APIGatewayClient,
  GetRestApisCommand,
  GetStagesCommand,
  GetResourcesCommand,
  GetMethodCommand,
  type RestApi,
  type Stage,
  type Resource,
  type Method,
} from '@aws-sdk/client-api-gateway';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation, type ApiGatewayMetrics } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded } from '../../identity.js';

const apiGatewayClient = regionalClient(APIGatewayClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

// Legacy API Gateway pricing data - fallback only
const LEGACY_API_GATEWAY_PRICING = {
  REST_API_REQUESTS: 0.0000035, // $3.50 per million requests
  HTTP_API_REQUESTS: 0.0000010, // $1.00 per million requests
  WEBSOCKET_REQUESTS: 0.0000012, // $1.20 per million requests
  CACHING_HOUR: 0.02, // $0.02 per hour for 0.5GB cache
  DATA_TRANSFER: 0.09, // $0.09 per GB for first 10TB
};

/**
 * Get API Gateway pricing with dynamic pricing support
 */
async function getApiGatewayPricing(pricingType: 'restApiRequests' | 'httpApiRequests' | 'caching' | 'dataTransfer', region: string): Promise<PriceQuote> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

  if (useDynamicPricing) {
    try {
      let quote: PriceQuote;
      switch (pricingType) {
        case 'restApiRequests':
          quote = await pricingService.quoteOnDemandPrice('AmazonApiGateway', 'ApiGatewayRequest', region);
          logger.info(`✓ Dynamic API Gateway pricing: REST API Requests in ${region} = $${quote.price.toFixed(7)}/request`);
          return quote;
        case 'httpApiRequests':
          quote = await pricingService.quoteOnDemandPrice('AmazonApiGateway', 'HttpApiRequest', region);
          logger.info(`✓ Dynamic API Gateway pricing: HTTP API Requests in ${region} = $${quote.price.toFixed(7)}/request`);
          return quote;
        case 'caching':
          quote = await pricingService.quoteOnDemandPrice('AmazonApiGateway', 'ApiGatewayCacheUsage-0.5GB', region);
          logger.info(`✓ Dynamic API Gateway pricing: Caching in ${region} = $${quote.price.toFixed(4)}/hour`);
          return quote;
        case 'dataTransfer':
          // Data transfer is typically part of general AWS data transfer pricing
          return legacyPrice(LEGACY_API_GATEWAY_PRICING.DATA_TRANSFER);
      }
    } catch (error) {
      logger.warn(`Failed to fetch dynamic API Gateway pricing, using legacy: ${String(error)}`);
      return legacyPrice(getLegacyApiGatewayPrice(pricingType));
    }
  }

  return legacyPrice(getLegacyApiGatewayPrice(pricingType));
}

function getLegacyApiGatewayPrice(pricingType: string): number {
  switch (pricingType) {
    case 'restApiRequests': return LEGACY_API_GATEWAY_PRICING.REST_API_REQUESTS;
    case 'httpApiRequests': return LEGACY_API_GATEWAY_PRICING.HTTP_API_REQUESTS;
    case 'caching': return LEGACY_API_GATEWAY_PRICING.CACHING_HOUR;
    case 'dataTransfer': return LEGACY_API_GATEWAY_PRICING.DATA_TRANSFER;
    default: return 0;
  }
}

export async function analyzeApiGateways(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting API Gateway analysis...');

  try {
    const apis = await getAllRestApis();
    logger.info(`Found ${apis.length} REST APIs to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const api of apis) {
      if (!api.id) continue;

      try {
        const stages = await getApiStages(api.id);

        for (const stage of stages) {
          const metrics = await getApiGatewayMetrics(api, stage);
          const stageRecommendations = await analyzeApiGateway(api, stage, metrics);

          if (stageRecommendations && stageRecommendations.length > 0) {
            recommendations.push(...stageRecommendations);
          }
        }
      } catch (error) {
        logger.error(`Error analyzing API Gateway ${api.name}:`, error);
      }
    }

    logger.info(`Generated ${recommendations.length} API Gateway optimization recommendations`);
    return recommendations;

  } catch (error) {
    logger.error('API Gateway analysis failed:', error);
    return [];
  }
}

async function getAllRestApis(): Promise<RestApi[]> {
  const apis: RestApi[] = [];
  let position: string | undefined;

  do {
    const command = new GetRestApisCommand({
      position,
      limit: 25,
    });

    const response = await apiGatewayClient.send(command);

    if (response.items) {
      const filteredApis = response.items.filter(api =>
        api.name
      );
      apis.push(...filteredApis);
    }

    position = response.position;
  } while (position);

  return apis;
}

async function getApiStages(apiId: string): Promise<Stage[]> {
  try {
    const command = new GetStagesCommand({
      restApiId: apiId,
    });

    const response = await apiGatewayClient.send(command);
    return response.item || [];
  } catch (error) {
    logger.error(`Could not get stages for API ${apiId}:`, error);
    return [];
  }
}

async function getApiGatewayMetrics(api: RestApi, stage: Stage): Promise<ApiGatewayMetrics> {
  const apiRegion = scanRegion();
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const [
    requestCount,
    cacheHitCount,
    cacheMissCount,
    integrationLatency,
    latency,
    error4xx,
    error5xx,
    dataProcessed,
  ] = await Promise.all([
    getApiMetric(api.id!, stage.stageName!, 'Count', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, 'CacheHitCount', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, 'CacheMissCount', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, 'IntegrationLatency', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, 'Latency', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, '4XXError', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, '5XXError', startTime, endTime),
    getApiMetric(api.id!, stage.stageName!, 'DataProcessed', startTime, endTime),
  ]);

  const totalRequests = requestCount.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalCacheHits = cacheHitCount.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalCacheMisses = cacheMissCount.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const avgIntegrationLatency = integrationLatency.length > 0
    ? integrationLatency.reduce((sum, dp) => sum + (dp.Average || 0), 0) / integrationLatency.length
    : 0;
  const avgLatency = latency.length > 0
    ? latency.reduce((sum, dp) => sum + (dp.Average || 0), 0) / latency.length
    : 0;
  const total4xxErrors = error4xx.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const total5xxErrors = error5xx.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalDataProcessed = dataProcessed.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

  // Calculate estimated monthly cost with dynamic pricing
  const restApiRequestPriceQuote = await getApiGatewayPricing('restApiRequests', apiRegion);
  const restApiRequestPrice = restApiRequestPriceQuote.price;
  const cachingPriceQuote = await getApiGatewayPricing('caching', apiRegion);
  const cachingPrice = cachingPriceQuote.price;
  const dataTransferPriceQuote = await getApiGatewayPricing('dataTransfer', apiRegion);
  const dataTransferPrice = dataTransferPriceQuote.price;

  const requestCost = totalRequests * restApiRequestPrice;
  const cachingCost = stage.cacheClusterEnabled ? (cachingPrice * 24 * 14) : 0;
  const dataTransferCost = (totalDataProcessed / (1024 * 1024 * 1024)) * dataTransferPrice;
  const monthlyCost = (requestCost + cachingCost + dataTransferCost) * 2; // Extrapolate to monthly

  return {
    apiId: api.id!,
    apiName: api.name || 'Unknown',
    apiType: 'REST', // This analyzer focuses on REST APIs
    stage: stage.stageName!,
    requestCount: totalRequests,
    cacheHitCount: totalCacheHits,
    cacheMissCount: totalCacheMisses,
    integrationLatency: avgIntegrationLatency,
    latency: avgLatency,
    errorCount: total4xxErrors + total5xxErrors,
    clientErrorCount: total4xxErrors,
    serverErrorCount: total5xxErrors,
    dataProcessed: totalDataProcessed,
    tags: stage.tags || {},
    monthlyCost,
    priceSource: combinedSource(restApiRequestPriceQuote, cachingPriceQuote, dataTransferPriceQuote),
    analysisDate: new Date().toISOString(),
  };
}

async function getApiMetric(
  apiId: string,
  stage: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/ApiGateway',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'ApiName',
        Value: apiId,
      },
      {
        Name: 'Stage',
        Value: stage,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Sum', 'Average', 'Maximum'],
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}

async function analyzeApiGateway(
  api: RestApi,
  stage: Stage,
  metrics: ApiGatewayMetrics
): Promise<OptimizationRecommendation[]> {
  const apiRegion = scanRegion();
  const recommendations: OptimizationRecommendation[] = [];

  // Skip APIs with exclusion tags
  if (isExcluded(metrics.tags)) {
    return [];
  }

  // HTTP API Migration - Check if REST API can be migrated to HTTP API (70% cheaper)
  if (metrics.requestCount > 0) {
    const httpApiMigration = await checkHttpApiMigration(api, metrics, apiRegion);
    if (httpApiMigration) {
      recommendations.push(httpApiMigration);
    }
  }

  // Cache optimization - low cache hit ratio with caching enabled
  if (shouldOptimizeCache(metrics, stage)) {
    const cacheOptimization = await getCacheOptimization(metrics, stage, apiRegion);

    recommendations.push({
      resourceId: `${metrics.apiId}/${metrics.stage}`,
      resourceType: 'API_GATEWAY',
      currentConfiguration: {
        cacheEnabled: stage.cacheClusterEnabled,
        cacheSize: stage.cacheClusterSize || '0.5',
        cachingCost: (await getApiGatewayPricing('caching', apiRegion)).price * 24 * 30,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: cacheOptimization,
      estimatedMonthlySavings: cacheOptimization.estimatedSavings,
      priceSource: cacheOptimization.priceSource,
      confidence: 'HIGH',
      actionType: cacheOptimization.action,
      reasoning: cacheOptimization.reasoning,
      autoExecutable: false,
      tags: metrics.tags,
    });
  }

  // Dead API detection - no requests in analysis period
  if (isDeadApi(metrics)) {
    recommendations.push({
      resourceId: `${metrics.apiId}/${metrics.stage}`,
      resourceType: 'API_GATEWAY',
      currentConfiguration: {
        requestCount: metrics.requestCount,
        monthlyCost: metrics.monthlyCost,
        status: 'Active but unused',
      },
      recommendedConfiguration: {
        action: 'Terminate API stage',
        reason: 'No requests detected in analysis period',
        estimatedSavings: `$${metrics.monthlyCost.toFixed(2)}/month`,
      },
      estimatedMonthlySavings: metrics.monthlyCost,
      priceSource: metrics.priceSource,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `API stage has received ${metrics.requestCount} requests in the last 14 days. Consider removing if no longer needed.`,
      autoExecutable: false,
      tags: metrics.tags,
    });
  }

  // High error rate detection
  if (hasHighErrorRate(metrics)) {
    const errorRatePercent = ((metrics.clientErrorCount + metrics.serverErrorCount) / metrics.requestCount * 100).toFixed(1);

    recommendations.push({
      resourceId: `${metrics.apiId}/${metrics.stage}`,
      resourceType: 'API_GATEWAY',
      currentConfiguration: {
        errorRate: errorRatePercent + '%',
        totalErrors: metrics.clientErrorCount + metrics.serverErrorCount,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        errorRate: 'Target <5%',
      },
      estimatedMonthlySavings: 0, // Indirect savings through improved efficiency
      confidence: 'MEDIUM',
      actionType: 'MODIFY',
      reasoning: `API has ${errorRatePercent}% error rate. High error rates can increase costs through retry mechanisms and poor user experience.`,
      autoExecutable: false,
      tags: metrics.tags,
    });
  }

  return recommendations;
}

function shouldOptimizeCache(metrics: ApiGatewayMetrics, stage: Stage): boolean {
  // If caching is disabled and requests are high, recommend enabling
  if (!stage.cacheClusterEnabled && metrics.requestCount > 1000) {
    return true;
  }

  // If caching is enabled but hit ratio is low, recommend disabling
  if (stage.cacheClusterEnabled) {
    const totalCacheOperations = (metrics.cacheHitCount || 0) + (metrics.cacheMissCount || 0);
    if (totalCacheOperations > 0) {
      const hitRatio = (metrics.cacheHitCount || 0) / totalCacheOperations;
      if (hitRatio < 0.3) { // Less than 30% hit ratio
        return true;
      }
    }
  }

  return false;
}

async function getCacheOptimization(metrics: ApiGatewayMetrics, stage: Stage, region: string): Promise<{
  action: 'MODIFY' | 'TERMINATE';
  reasoning: string;
  estimatedSavings: number;
  priceSource?: PriceSource;
  cacheEnabled?: boolean;
  cacheSize?: string;
}> {
  if (!stage.cacheClusterEnabled) {
    // Recommend enabling cache with dynamic pricing
    const cachingPriceQuote = await getApiGatewayPricing('caching', region);
    const cachingPrice = cachingPriceQuote.price;
    const requestPriceQuote = await getApiGatewayPricing('restApiRequests', region);
    const requestPrice = requestPriceQuote.price;
    const cachingCost = cachingPrice * 24 * 30; // Monthly cost
    const potentialSavings = metrics.requestCount * 0.3 * requestPrice * 2; // 30% cache hit rate

    if (potentialSavings > cachingCost) {
      return {
        action: 'MODIFY',
        reasoning: `High request volume (${metrics.requestCount} requests) could benefit from caching. Estimated 30% cache hit rate would save on backend calls.`,
        estimatedSavings: potentialSavings - cachingCost,
        priceSource: combinedSource(cachingPriceQuote, requestPriceQuote),
        cacheEnabled: true,
        cacheSize: '0.5',
      };
    }
  } else {
    // Recommend disabling cache due to low hit ratio with dynamic pricing
    const cachingPriceQuote = await getApiGatewayPricing('caching', region);
    const cachingPrice = cachingPriceQuote.price;
    const totalCacheOperations = (metrics.cacheHitCount || 0) + (metrics.cacheMissCount || 0);
    const hitRatio = totalCacheOperations > 0 ? (metrics.cacheHitCount || 0) / totalCacheOperations : 0;
    const cachingCost = cachingPrice * 24 * 30;

    return {
      action: 'MODIFY',
      reasoning: `Cache hit ratio is ${(hitRatio * 100).toFixed(1)}% (${metrics.cacheHitCount} hits, ${metrics.cacheMissCount} misses). Low hit ratio makes caching inefficient.`,
      estimatedSavings: cachingCost,
      priceSource: cachingPriceQuote.source,
      cacheEnabled: false,
    };
  }

  return {
    action: 'MODIFY',
    reasoning: 'No optimization needed',
    estimatedSavings: 0,
  };
}

function isDeadApi(metrics: ApiGatewayMetrics): boolean {
  return metrics.requestCount === 0;
}

function hasHighErrorRate(metrics: ApiGatewayMetrics): boolean {
  if (metrics.requestCount === 0) return false;

  const errorRate = (metrics.clientErrorCount + metrics.serverErrorCount) / metrics.requestCount;
  return errorRate > 0.1; // More than 10% error rate
}

/**
 * Check if REST API can be migrated to HTTP API
 * HTTP API is ~70% cheaper and suitable when:
 * - No API keys required
 * - No request/response transformations
 * - Simple integrations (Lambda, HTTP, Mock)
 * - No usage plans
 */
async function checkHttpApiMigration(
  api: RestApi,
  metrics: ApiGatewayMetrics,
  region: string
): Promise<OptimizationRecommendation | null> {
  try {
    // Check API configuration for HTTP API compatibility
    const canMigrate = await isHttpApiCompatible(api.id!);

    if (!canMigrate.compatible) {
      return null; // Not compatible, skip recommendation
    }

    // Calculate cost savings
    const restApiPriceQuote = await getApiGatewayPricing('restApiRequests', region);
    const restApiPrice = restApiPriceQuote.price;
    const httpApiPriceQuote = await getApiGatewayPricing('httpApiRequests', region);
    const httpApiPrice = httpApiPriceQuote.price;

    // Monthly request estimate (extrapolate from 14 days)
    const monthlyRequests = metrics.requestCount * (30 / 14);

    const currentMonthlyCost = monthlyRequests * restApiPrice;
    const httpApiMonthlyCost = monthlyRequests * httpApiPrice;
    const monthlySavings = currentMonthlyCost - httpApiMonthlyCost;

    // Only recommend if savings are significant (>$5/month or >20% savings)
    if (monthlySavings < 5 && (monthlySavings / currentMonthlyCost) < 0.2) {
      return null;
    }

    return {
      resourceId: `${metrics.apiId}/${metrics.stage}`,
      resourceType: 'API_GATEWAY',
      currentConfiguration: {
        apiType: 'REST API',
        monthlyRequests: Math.round(monthlyRequests),
        monthlyCost: currentMonthlyCost,
        requestPrice: restApiPrice,
      },
      recommendedConfiguration: {
        apiType: 'HTTP API',
        monthlyCost: httpApiMonthlyCost,
        requestPrice: httpApiPrice,
        migrationNotes: canMigrate.notes,
      },
      estimatedMonthlySavings: monthlySavings,
      priceSource: combinedSource(restApiPriceQuote, httpApiPriceQuote),
      confidence: canMigrate.confidence,
      actionType: 'MODIFY',
      reasoning: `Migrera till HTTP API för att spara ${(monthlySavings / currentMonthlyCost * 100).toFixed(1)}% ($${monthlySavings.toFixed(2)}/månad). HTTP API är ~70% billigare än REST API och stöder dina nuvarande integrationsmönster. ${canMigrate.notes}`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  } catch (error) {
    logger.error(`Error checking HTTP API migration for ${api.id}:`, error);
    return null;
  }
}

/**
 * Check if REST API is compatible with HTTP API migration
 */
async function isHttpApiCompatible(apiId: string): Promise<{
  compatible: boolean;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  notes: string;
}> {
  try {
    // Get all resources for the API
    const resourcesCommand = new GetResourcesCommand({
      restApiId: apiId,
      limit: 500,
    });
    const resourcesResponse = await apiGatewayClient.send(resourcesCommand);
    const resources = resourcesResponse.items || [];

    let hasApiKeys = false;
    let hasRequestTransformations = false;
    let hasResponseTransformations = false;
    let hasCustomAuthorizers = false;
    const hasUsagePlans = false;
    let hasComplexIntegrations = false;
    let methodCount = 0;

    // Check each resource and method
    for (const resource of resources) {
      if (!resource.id || !resource.path) continue;

      // Check methods on this resource
      const methods = resource.resourceMethods || {};
      for (const [methodName, methodRef] of Object.entries(methods)) {
        methodCount++;

        try {
          const methodCommand = new GetMethodCommand({
            restApiId: apiId,
            resourceId: resource.id,
            httpMethod: methodName,
          });
          const methodResponse = await apiGatewayClient.send(methodCommand);
          const method = methodResponse;

          // Check for API keys
          if (method.apiKeyRequired) {
            hasApiKeys = true;
          }

          // Check authorization type
          if (method.authorizationType === 'CUSTOM' || method.authorizationType === 'AWS_IAM') {
            // IAM is supported, but CUSTOM might not be
            if (method.authorizationType === 'CUSTOM' && method.authorizerId) {
              hasCustomAuthorizers = true;
            }
          }

          // Check for request/response transformations
          if (method.requestParameters && Object.keys(method.requestParameters).length > 0) {
            // Check if these are transformation parameters
            const transformParams = Object.keys(method.requestParameters).filter(
              key => key.startsWith('integration.request.') || key.startsWith('method.request.')
            );
            if (transformParams.length > 0) {
              hasRequestTransformations = true;
            }
          }

          if (method.methodResponses && Object.keys(method.methodResponses).length > 0) {
            // Check for response transformations
            for (const response of Object.values(method.methodResponses)) {
              if (response.responseParameters && Object.keys(response.responseParameters).length > 0) {
                hasResponseTransformations = true;
                break;
              }
            }
          }

          // Check integration type
          if (method.methodIntegration) {
            const integration = method.methodIntegration;
            const integrationType = integration.type;

            // HTTP API supports: AWS, AWS_PROXY, HTTP, HTTP_PROXY, MOCK
            // VPC_LINK integrations may require special handling
            if (integrationType && String(integrationType).includes('VPC')) {
              // VPC_LINK can work with HTTP API but may need configuration changes
              // Mark as potentially complex
              if (integration.connectionType && integration.connectionType !== 'VPC_LINK') {
                hasComplexIntegrations = true;
              }
            }
          }
        } catch (error) {
          // Skip if we can't get method details
          logger.warn(`Could not get method ${methodName} for resource ${resource.id}:`, error);
        }
      }
    }

    // Build compatibility assessment
    const blockers: string[] = [];
    const warnings: string[] = [];

    if (hasApiKeys) {
      blockers.push('API Keys används (HTTP API stöder inte API Keys)');
    }
    if (hasRequestTransformations || hasResponseTransformations) {
      blockers.push('Request/Response transformations används (HTTP API har begränsad transformation support)');
    }
    if (hasCustomAuthorizers) {
      warnings.push('Custom authorizers kan behöva migreras till Lambda authorizers');
    }
    if (hasComplexIntegrations) {
      warnings.push('Vissa integrationsmönster kan behöva justeras');
    }

    if (blockers.length > 0) {
      return {
        compatible: false,
        confidence: 'HIGH',
        notes: `Ej kompatibel: ${blockers.join(', ')}`,
      };
    }

    if (warnings.length > 0) {
      return {
        compatible: true,
        confidence: 'MEDIUM',
        notes: `Kompatibel med varningar: ${warnings.join(', ')}. Granska integrationsmönster innan migrering.`,
      };
    }

    return {
      compatible: true,
      confidence: 'HIGH',
      notes: `API är kompatibel med HTTP API. ${methodCount} metoder kan migreras.`,
    };
  } catch (error) {
    logger.error(`Error checking HTTP API compatibility:`, error);
    // If we can't check, assume compatible but with low confidence
    return {
      compatible: true,
      confidence: 'LOW',
      notes: 'Kunde inte verifiera fullständig kompatibilitet. Granska API-konfigurationen manuellt.',
    };
  }
}