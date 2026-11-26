/**
 * Amazon MQ Analyzer
 * 
 * Analyzes Amazon MQ brokers (ActiveMQ, RabbitMQ) for cost optimization opportunities
 */

import {
    MqClient,
    ListBrokersCommand,
    DescribeBrokerCommand,
    type BrokerSummary,
    type DescribeBrokerResponse,
} from '@aws-sdk/client-mq';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';
const mqClient = regionalClient(MqClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

/**
 * Main analyzer function for Amazon MQ
 */
export async function analyzeMQBrokers(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Amazon MQ analysis...');

    try {
        const brokers = await getAllMQBrokers();
        logger.info(`Found ${brokers.length} MQ brokers`);

        const recommendations: OptimizationRecommendation[] = [];

        // Parallelize analysis of all brokers
        const brokerAnalysisPromises = brokers
            .filter(broker => broker.BrokerId)
            .map(async (broker) => {
                try {
                    const [brokerDetails, metrics] = await Promise.all([
                        getBrokerDetails(broker.BrokerId!),
                        getMQMetrics(broker.BrokerId!)
                    ]);
                    const rec = await analyzeMQBroker(brokerDetails, metrics);
                    return rec || [];
                } catch (error) {
                    logger.error(`Error analyzing MQ broker ${broker.BrokerId}:`, error);
                    return [];
                }
            });

        const brokerResults = await Promise.allSettled(brokerAnalysisPromises);
        for (const result of brokerResults) {
            if (result.status === 'fulfilled') {
                recommendations.push(...result.value);
            }
        }

        logger.info(`Generated ${recommendations.length} Amazon MQ recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('Amazon MQ analysis failed:', error);
        return [];
    }
}

async function getAllMQBrokers(): Promise<BrokerSummary[]> {
    const brokers: BrokerSummary[] = [];
    let nextToken: string | undefined;

    do {
        const command = new ListBrokersCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await mqClient.send(command);

        if (response.BrokerSummaries) {
            for (const broker of response.BrokerSummaries) {
                brokers.push(broker);
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return brokers;
}

async function getBrokerDetails(brokerId: string): Promise<DescribeBrokerResponse | null> {
    try {
        const command = new DescribeBrokerCommand({ BrokerId: brokerId });
        const response = await mqClient.send(command);
        return response;
    } catch (error) {
        logger.warn(`Could not get MQ broker details for ${brokerId}:`, error);
        return null;
    }
}

async function getMQMetrics(brokerId: string): Promise<{
    messagesIn: number;
    messagesOut: number;
    connections: number;
}> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    try {
        const [messagesInResponse, messagesOutResponse, connectionsResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/AmazonMQ',
                MetricName: 'MessagesIn',
                Dimensions: [{ Name: 'Broker', Value: brokerId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/AmazonMQ',
                MetricName: 'MessagesOut',
                Dimensions: [{ Name: 'Broker', Value: brokerId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Sum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/AmazonMQ',
                MetricName: 'ActiveConnections',
                Dimensions: [{ Name: 'Broker', Value: brokerId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600,
                Statistics: ['Average'],
            })),
        ]);

        const messagesInDatapoints = messagesInResponse.Datapoints || [];
        const messagesOutDatapoints = messagesOutResponse.Datapoints || [];
        const connectionsDatapoints = connectionsResponse.Datapoints || [];

        const totalMessagesIn = messagesInDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const totalMessagesOut = messagesOutDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);
        const avgConnections = connectionsDatapoints.length > 0
            ? connectionsDatapoints.reduce((sum, dp) => sum + (dp.Average || 0), 0) / connectionsDatapoints.length
            : 0;

        return {
            messagesIn: totalMessagesIn,
            messagesOut: totalMessagesOut,
            connections: avgConnections,
        };
    } catch (error) {
        logger.warn(`Could not fetch MQ metrics for ${brokerId}:`, error);
        return { messagesIn: 0, messagesOut: 0, connections: 0 };
    }
}

async function analyzeMQBroker(
    broker: DescribeBrokerResponse | null,
    metrics: { messagesIn: number; messagesOut: number; connections: number }
): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    if (!broker || !broker.BrokerId) return recommendations;

    // Check for idle MQ broker
    if (metrics.messagesIn === 0 && metrics.messagesOut === 0 && metrics.connections === 0) {
        const instanceType = broker.HostInstanceType || 'mq.t3.micro';
        const estimatedMonthlyCost = instanceType.includes('t3.micro') ? 20 : 50; // Approximate cost

        recommendations.push({
            resourceId: broker.BrokerId,
            resourceType: 'MQ',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: estimatedMonthlyCost,
            confidence: 'HIGH',
            reasoning: `MQ broker appears idle (no messages or connections). Broker instance ${instanceType} is incurring costs.`,
            autoExecutable: false,
            currentConfiguration: {},
            recommendedConfiguration: {},
            tags: {},
        });
    }

    // Check for right-sizing opportunity
    const instanceType = broker.HostInstanceType || '';
    const messagesPerDay = metrics.messagesIn / 14; // Average per day

    if (instanceType.includes('m5.large') && messagesPerDay < 10000) {
        recommendations.push({
            resourceId: broker.BrokerId,
            resourceType: 'MQ',
            actionType: 'RESIZE',
            estimatedMonthlySavings: 30, // Approximate savings from downsizing
            confidence: 'MEDIUM',
            reasoning: `MQ broker has low message throughput (${messagesPerDay.toFixed(0)} messages/day) with ${instanceType}. Consider downsizing to mq.t3.micro or mq.t3.small.`,
            autoExecutable: false,
            currentConfiguration: { instanceType, messagesPerDay },
            recommendedConfiguration: { downsizeInstanceType: true },
            tags: {},
        });
    }

    // Check for storage optimization
    // Note: Storage information may not be directly available in DescribeBrokerResponse
    // This is a simplified check based on message throughput
    if (messagesPerDay < 1000 && metrics.messagesIn > 0) {
        recommendations.push({
            resourceId: broker.BrokerId,
            resourceType: 'MQ',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // Storage optimization would require additional API calls
            confidence: 'LOW',
            reasoning: `MQ broker has low message throughput (${messagesPerDay.toFixed(0)} messages/day). Consider reviewing storage and broker configuration.`,
            autoExecutable: false,
            currentConfiguration: { messagesPerDay },
            recommendedConfiguration: { reviewStorageRequirements: true },
            tags: {},
        });
    }

    return recommendations;
}

