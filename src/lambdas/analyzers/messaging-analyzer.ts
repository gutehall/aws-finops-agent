import {
  SQSClient,
  ListQueuesCommand,
  GetQueueAttributesCommand,
} from '@aws-sdk/client-sqs';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation, type SqsQueueMetrics } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { AWSPricingService, legacyPrice, type PriceQuote } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded } from '../../identity.js';

const sqsClient = regionalClient(SQSClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

// Legacy SQS and SNS pricing data - fallback only
const LEGACY_MESSAGING_PRICING = {
  SQS_REQUESTS: 0.0000004, // $0.40 per million requests for standard queues
  SQS_FIFO_REQUESTS: 0.0000005, // $0.50 per million requests for FIFO queues
  SNS_REQUESTS: 0.0000005, // $0.50 per million requests
  SNS_EMAIL: 0.000002, // $2.00 per 100,000 email notifications
  SNS_SMS_US: 0.00645, // $0.00645 per SMS in US
  SNS_HTTP: 0.00000006, // $0.06 per million HTTP/HTTPS notifications
  DATA_TRANSFER: 0.09, // $0.09 per GB for first 10TB
};

/** Days of CloudWatch metrics read per queue. */
const METRIC_WINDOW_DAYS = 7;

const sqsPriceCache = new Map<string, Promise<PriceQuote>>();

/** One lookup (and at most one warning) per queue type and region, however many queues there are. */
function getSqsPricing(queueType: 'standard' | 'fifo', region: string): Promise<PriceQuote> {
  const key = `${queueType}|${region}`;
  let quote = sqsPriceCache.get(key);
  if (!quote) {
    const pending = fetchSqsPricing(queueType, region);
    pending.catch(() => sqsPriceCache.delete(key)); // a rejected lookup is retried, not cached
    quote = pending;
    sqsPriceCache.set(key, quote);
  }
  return quote;
}

/**
 * Get SQS pricing with dynamic pricing support
 */
async function fetchSqsPricing(queueType: 'standard' | 'fifo', region: string): Promise<PriceQuote> {
  const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
  const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

  if (useDynamicPricing) {
    try {
      const instanceType = queueType === 'fifo' ? 'SQS-FIFO-Request' : 'SQS-Standard-Request';
      const quote = await pricingService.quoteOnDemandPrice('AmazonSQS', instanceType, region);
      const price = quote.price;
      logger.info(`✓ Dynamic SQS pricing: ${queueType} in ${region} = $${price.toFixed(7)}/request`);
      return quote;
    } catch (error) {
      logger.warn(`Failed to fetch dynamic SQS pricing, using legacy: ${String(error)}`);
      return legacyPrice(queueType === 'fifo' ? LEGACY_MESSAGING_PRICING.SQS_FIFO_REQUESTS : LEGACY_MESSAGING_PRICING.SQS_REQUESTS);
    }
  }

  return legacyPrice(queueType === 'fifo' ? LEGACY_MESSAGING_PRICING.SQS_FIFO_REQUESTS : LEGACY_MESSAGING_PRICING.SQS_REQUESTS);
}



export async function analyzeMessagingServices(): Promise<OptimizationRecommendation[]> {
  // SNS topic analysis is left out: the scan does not call SNS.
  logger.info('Starting SQS analysis...');

  try {
    const allRecommendations = await analyzeSqsQueues();
    logger.info(`Generated ${allRecommendations.length} messaging service optimization recommendations`);

    return allRecommendations;

  } catch (error) {
    logger.error('Messaging services analysis failed:', error);
    return [];
  }
}

async function analyzeSqsQueues(): Promise<OptimizationRecommendation[]> {
  logger.info('Analyzing SQS queues...');

  try {
    const queueUrls = await getAllSqsQueues();
    logger.info(`Found ${queueUrls.length} SQS queues to analyze`);

    const recommendations: OptimizationRecommendation[] = [];

    for (const queueUrl of queueUrls) {
      try {
        const metrics = await getSqsQueueMetrics(queueUrl);
        const recommendation = await analyzeSqsQueue(metrics);

        if (recommendation) {
          recommendations.push(recommendation);
        }
      } catch (error) {
        logger.error(`Error analyzing SQS queue ${queueUrl}:`, error);
      }
    }

    return recommendations;

  } catch (error) {
    logger.error('SQS analysis failed:', error);
    return [];
  }
}


async function getAllSqsQueues(): Promise<string[]> {
  const queueUrls: string[] = [];
  let nextToken: string | undefined;

  do {
    const command = new ListQueuesCommand({
      NextToken: nextToken,
      MaxResults: 1000,
    });

    const response = await sqsClient.send(command);

    if (response.QueueUrls) {
      queueUrls.push(...response.QueueUrls);
    }

    nextToken = response.NextToken;
  } while (nextToken);

  return queueUrls;
}


async function getSqsQueueMetrics(queueUrl: string): Promise<SqsQueueMetrics> {
  const queueName = queueUrl.split('/').pop()!;
  const queueRegion = scanRegion();

  // Get queue attributes
  const attributesResponse = await sqsClient.send(new GetQueueAttributesCommand({
    QueueUrl: queueUrl,
    AttributeNames: ['All'],
  }));

  const attributes = attributesResponse.Attributes || {};
  const isFifo = queueUrl.endsWith('.fifo');

  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - METRIC_WINDOW_DAYS * 24 * 60 * 60 * 1000);

  const [
    sentMessages,
    receivedMessages,
    deletedMessages,
    emptyReceives,
    sentMessageSize,
    receivedMessageSize,
  ] = await Promise.all([
    getSqsMetric(queueName, 'NumberOfMessagesSent', startTime, endTime),
    getSqsMetric(queueName, 'NumberOfMessagesReceived', startTime, endTime),
    getSqsMetric(queueName, 'NumberOfMessagesDeleted', startTime, endTime),
    getSqsMetric(queueName, 'NumberOfEmptyReceives', startTime, endTime),
    getSqsMetric(queueName, 'SentMessageSize', startTime, endTime),
    getSqsMetric(queueName, 'SizeOfMessagesReceived', startTime, endTime),
  ]);

  const totalSentMessages = sentMessages.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalReceivedMessages = receivedMessages.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalDeletedMessages = deletedMessages.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalEmptyReceives = emptyReceives.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalSentMessageSize = sentMessageSize.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
  const totalReceivedMessageSize = receivedMessageSize.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

  // Calculate estimated monthly cost with dynamic pricing
  const requestQuote = await getSqsPricing(isFifo ? 'fifo' : 'standard', queueRegion);
  const requestPrice = requestQuote.price;
  const totalRequests = totalSentMessages + totalReceivedMessages + totalDeletedMessages;
  const requestCost = totalRequests * requestPrice;
  const monthlyCost = (requestCost * 30) / METRIC_WINDOW_DAYS; // Extrapolate the window to 30 days

  return {
    queueName,
    queueUrl,
    queueType: isFifo ? 'FIFO' : 'Standard',
    messagesReceived: totalReceivedMessages,
    messagesSent: totalSentMessages,
    messagesDeleted: totalDeletedMessages,
    approximateNumberOfMessages: parseInt(attributes.ApproximateNumberOfMessages || '0'),
    approximateNumberOfMessagesNotVisible: parseInt(attributes.ApproximateNumberOfMessagesNotVisible || '0'),
    approximateAgeOfOldestMessage: parseInt((attributes as any)['ApproximateAgeOfOldestMessage'] || '0'),
    numberOfEmptyReceives: totalEmptyReceives,
    sentMessageSize: totalSentMessageSize,
    receivedMessageSize: totalReceivedMessageSize,
    tags: {}, // Would need separate API call to get tags
    monthlyCost,
    priceSource: requestQuote.source,
    analysisDate: new Date().toISOString(),
  };
}


async function getSqsMetric(
  queueName: string,
  metricName: string,
  startTime: Date,
  endTime: Date
): Promise<Datapoint[]> {
  const command = new GetMetricStatisticsCommand({
    Namespace: 'AWS/SQS',
    MetricName: metricName,
    Dimensions: [
      {
        Name: 'QueueName',
        Value: queueName,
      },
    ],
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Sum', 'Average'],
  });

  const response = await cloudwatchClient.send(command);
  return response.Datapoints || [];
}


async function analyzeSqsQueue(metrics: SqsQueueMetrics): Promise<OptimizationRecommendation | null> {
  const queueRegion = scanRegion();

  // Skip queues with exclusion tags
  if (isExcluded(metrics.tags)) {
    return null;
  }

  // Dead queue detection
  if (isDeadQueue(metrics)) {
    return {
      resourceId: metrics.queueName,
      resourceType: 'SQS',
      currentConfiguration: {
        queueType: metrics.queueType,
        messagesInQueue: metrics.approximateNumberOfMessages,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: metrics.monthlyCost,
      priceSource: metrics.priceSource,
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `Queue has processed ${metrics.messagesSent + metrics.messagesReceived} messages in the last ${METRIC_WINDOW_DAYS} days and has ${metrics.approximateNumberOfMessages} messages waiting. Consider removing if no longer needed.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  // High empty receive ratio detection with dynamic pricing
  if (hasHighEmptyReceiveRatio(metrics)) {
    const totalReceives = metrics.messagesReceived + metrics.numberOfEmptyReceives;
    const emptyReceiveRatio = totalReceives > 0 ? (metrics.numberOfEmptyReceives / totalReceives * 100).toFixed(1) : '0';

    return {
      resourceId: metrics.queueName,
      resourceType: 'SQS',
      currentConfiguration: {
        emptyReceiveRatio: emptyReceiveRatio + '%',
        emptyReceives: metrics.numberOfEmptyReceives,
        monthlyCost: metrics.monthlyCost,
      },
      recommendedConfiguration: {
        pollingStrategy: 'Long polling with appropriate wait time',
        emptyReceiveRatio: 'Target <20%',
      },
      estimatedMonthlySavings: metrics.monthlyCost * 0.3, // Estimated 30% savings from better polling
      priceSource: metrics.priceSource,
      confidence: 'MEDIUM',
      actionType: 'MODIFY',
      reasoning: `Queue has ${emptyReceiveRatio}% empty receives. High empty receive ratios increase costs through unnecessary API calls. Consider implementing long polling or adjusting consumer polling intervals.`,
      autoExecutable: false,
      tags: metrics.tags,
    };
  }

  return null;
}


function isDeadQueue(metrics: SqsQueueMetrics): boolean {
  // Consider queue dead if no messages sent or received in the analysis period
  return metrics.messagesSent === 0 && metrics.messagesReceived === 0;
}

function hasHighEmptyReceiveRatio(metrics: SqsQueueMetrics): boolean {
  const totalReceives = metrics.messagesReceived + metrics.numberOfEmptyReceives;
  if (totalReceives === 0) return false;

  const emptyReceiveRatio = metrics.numberOfEmptyReceives / totalReceives;
  return emptyReceiveRatio > 0.5; // More than 50% empty receives
}


