/**
 * Networking Services Analyzer
 * 
 * Analyzes Route 53, Direct Connect, and Transit Gateway for cost optimization opportunities
 */

import {
    Route53Client,
    ListHostedZonesCommand,
    ListResourceRecordSetsCommand,
    type HostedZone,
} from '@aws-sdk/client-route-53';
import {
    EC2Client,
    DescribeTransitGatewaysCommand,
    DescribeTransitGatewayAttachmentsCommand,
    DescribeVpcPeeringConnectionsCommand,
    type TransitGateway,
    type TransitGatewayAttachment,
    type VpcPeeringConnection,
} from '@aws-sdk/client-ec2';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { getConfig } from '../../config.js';
import { globalClient, regionalClient } from '../../aws/scan-scope.js';

const route53Client = globalClient(Route53Client); // Route 53 is global
const ec2Client = regionalClient(EC2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);

// Transit Gateway Pricing (US East - Ohio region baseline)
const TRANSIT_GATEWAY_PRICING = {
    ATTACHMENT_HOURLY: 0.05, // $0.05 per hour per attachment
    ATTACHMENT_MONTHLY: 36.50, // ~$36.50 per month per attachment (0.05 * 24 * 30.4)
    DATA_PROCESSING_GB: 0.02, // $0.02 per GB processed
    INTER_REGION_GB: 0.02, // Additional $0.02 per GB for cross-region peering
};

// VPC Peering Pricing
const VPC_PEERING_PRICING = {
    CONNECTION_COST: 0, // Free to establish
    SAME_AZ: 0, // Free within same AZ
    CROSS_AZ: 0.01, // $0.01 per GB in/out for cross-AZ
    CROSS_REGION: 0.02, // $0.02 per GB for cross-region
};

// Thresholds for optimization recommendations
const OPTIMIZATION_THRESHOLDS = {
    LOW_DATA_VOLUME_GB: 10, // Below this, VPC peering is usually more cost-effective
    MIN_VPCS_FOR_TGW: 4, // Minimum VPCs where Transit Gateway becomes efficient
    ZERO_TRAFFIC_DAYS: 30, // Days of zero traffic to consider attachment unused
    HIGH_ATTACHMENT_COUNT: 10, // Consider consolidation opportunities above this
};

/**
 * Analyze Route 53 hosted zones
 */
async function analyzeRoute53Zones(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const zones = await getAllRoute53Zones();
        logger.info(`Found ${zones.length} Route 53 hosted zones`);

        for (const zone of zones) {
            if (!zone.Id) continue;

            try {
                const rec = await analyzeRoute53Zone(zone);
                if (rec) {
                    recommendations.push(rec);
                }
            } catch (error) {
                logger.error(`Error analyzing Route 53 zone ${zone.Id}:`, error);
            }
        }
    } catch (error) {
        logger.error('Route 53 analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze Direct Connect connections
 * Note: Direct Connect requires special permissions and may not be available in all accounts
 */
async function analyzeDirectConnect(): Promise<OptimizationRecommendation[]> {
    try {
        // Import and use the dedicated Direct Connect analyzer
        const { analyzeDirectConnect: analyzeDX } = await import('./directconnect-analyzer.js');
        return await analyzeDX();
    } catch (error) {
        logger.error('Direct Connect analysis failed:', error);
        return [];
    }
}

/**
 * Analyze Transit Gateways
 */
async function analyzeTransitGateways(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const gateways = await getAllTransitGateways();
        logger.info(`Found ${gateways.length} Transit Gateways`);

        for (const gateway of gateways) {
            if (!gateway.TransitGatewayId) continue;

            try {
                const attachments = await getTransitGatewayAttachments(gateway.TransitGatewayId);
                const recs = await analyzeTransitGateway(gateway, attachments);
                recommendations.push(...recs);
            } catch (error) {
                logger.error(`Error analyzing Transit Gateway ${gateway.TransitGatewayId}:`, error);
            }
        }
    } catch (error) {
        logger.error('Transit Gateway analysis failed:', error);
    }

    return recommendations;
}

/**
 * Main analyzer function for all networking services
 */
export async function analyzeNetworkingServices(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting networking services analysis (Route 53, Direct Connect, Transit Gateway)...');

    try {
        const [route53Recs, directConnectRecs, transitGatewayRecs] = await Promise.all([
            analyzeRoute53Zones(),
            analyzeDirectConnect(),
            analyzeTransitGateways(),
        ]);

        const allRecommendations = [...route53Recs, ...directConnectRecs, ...transitGatewayRecs];
        logger.info(`Generated ${allRecommendations.length} networking service recommendations`);

        return allRecommendations;
    } catch (error) {
        logger.error('Networking services analysis failed:', error);
        return [];
    }
}

// Route 53 Helper Functions
async function getAllRoute53Zones(): Promise<HostedZone[]> {
    const zones: HostedZone[] = [];
    let marker: string | undefined;

    do {
        const command = new ListHostedZonesCommand({ Marker: marker, MaxItems: 100 });
        const response = await route53Client.send(command);

        if (response.HostedZones) {
            for (const zone of response.HostedZones) {
                zones.push(zone);
            }
        }

        marker = response.NextMarker;
    } while (marker);

    return zones;
}

async function analyzeRoute53Zone(zone: HostedZone): Promise<OptimizationRecommendation | null> {
    if (!zone.Id) return null;

    try {
        // Get record sets to check for unused zones
        const recordSetsCommand = new ListResourceRecordSetsCommand({
            HostedZoneId: zone.Id,
            MaxItems: 100,
        });
        const recordSetsResponse = await route53Client.send(recordSetsCommand);

        const recordCount = recordSetsResponse.ResourceRecordSets?.length || 0;

        // Check for empty or minimal zones
        if (recordCount <= 2) {
            // Only NS and SOA records (default records)
            const monthlyCost = 0.50; // Route 53 hosted zone cost per month

            return {
                resourceId: zone.Id,
                resourceType: 'ROUTE53',
                actionType: 'TERMINATE',
                estimatedMonthlySavings: monthlyCost,
                confidence: 'MEDIUM',
                reasoning: `Route 53 hosted zone has minimal records (${recordCount}). Consider deleting if unused.`,
                autoExecutable: false,
                currentConfiguration: {},
                recommendedConfiguration: {},
                tags: {},
            };
        }

        // Check for zones with many unused records (would require more detailed analysis)
        // This is a simplified check
        return null;
    } catch (error) {
        logger.warn(`Could not analyze Route 53 zone ${zone.Id}:`, error);
        return null;
    }
}

// Transit Gateway Helper Functions
async function getAllTransitGateways(): Promise<TransitGateway[]> {
    const gateways: TransitGateway[] = [];
    let nextToken: string | undefined;

    do {
        const command = new DescribeTransitGatewaysCommand({ NextToken: nextToken, MaxResults: 100 });
        const response = await ec2Client.send(command);

        if (response.TransitGateways) {
            for (const gateway of response.TransitGateways) {
                if (gateway.State === 'available') {
                    gateways.push(gateway);
                }
            }
        }

        nextToken = response.NextToken;
    } while (nextToken);

    return gateways;
}

async function getTransitGatewayAttachments(transitGatewayId: string): Promise<TransitGatewayAttachment[]> {
    try {
        const attachments: TransitGatewayAttachment[] = [];
        let nextToken: string | undefined;

        do {
            const command = new DescribeTransitGatewayAttachmentsCommand({
                Filters: [{ Name: 'transit-gateway-id', Values: [transitGatewayId] }],
                MaxResults: 100,
                NextToken: nextToken,
            });
            const response = await ec2Client.send(command);

            if (response.TransitGatewayAttachments) {
                attachments.push(...response.TransitGatewayAttachments);
            }

            nextToken = response.NextToken;
        } while (nextToken);

        return attachments;
    } catch (error) {
        logger.warn(`Could not get Transit Gateway attachments for ${transitGatewayId}:`, error);
        return [];
    }
}

async function getVpcPeeringConnections(): Promise<VpcPeeringConnection[]> {
    try {
        const connections: VpcPeeringConnection[] = [];
        let nextToken: string | undefined;

        do {
            const command = new DescribeVpcPeeringConnectionsCommand({
                MaxResults: 100,
                NextToken: nextToken,
            });
            const response = await ec2Client.send(command);

            if (response.VpcPeeringConnections) {
                connections.push(...response.VpcPeeringConnections);
            }

            nextToken = response.NextToken;
        } while (nextToken);

        return connections;
    } catch (error) {
        logger.warn('Could not get VPC peering connections:', error);
        return [];
    }
}

async function getTransitGatewayDataTransfer(transitGatewayId: string, days: number = 30): Promise<number> {
    try {
        const endTime = new Date();
        const startTime = new Date(endTime.getTime() - days * 24 * 60 * 60 * 1000);

        const command = new GetMetricStatisticsCommand({
            Namespace: 'AWS/TransitGateway',
            MetricName: 'BytesIn',
            Dimensions: [
                {
                    Name: 'TransitGateway',
                    Value: transitGatewayId,
                },
            ],
            StartTime: startTime,
            EndTime: endTime,
            Period: 86400, // Daily
            Statistics: ['Sum'],
        });

        const response = await cloudwatchClient.send(command);
        const totalBytes = (response.Datapoints || []).reduce(
            (sum, dp) => sum + (dp.Sum || 0),
            0
        );

        // Return GB
        return totalBytes / (1024 * 1024 * 1024);
    } catch (error) {
        logger.warn(`Could not get data transfer metrics for ${transitGatewayId}:`, error);
        return 0;
    }
}

async function getAttachmentDataTransfer(transitGatewayId: string, attachmentId: string, days: number = 30): Promise<number> {
    try {
        const endTime = new Date();
        const startTime = new Date(endTime.getTime() - days * 24 * 60 * 60 * 1000);

        const command = new GetMetricStatisticsCommand({
            Namespace: 'AWS/TransitGateway',
            MetricName: 'BytesIn',
            Dimensions: [
                {
                    Name: 'TransitGateway',
                    Value: transitGatewayId,
                },
                {
                    Name: 'TransitGatewayAttachment',
                    Value: attachmentId,
                },
            ],
            StartTime: startTime,
            EndTime: endTime,
            Period: 86400, // Daily
            Statistics: ['Sum'],
        });

        const response = await cloudwatchClient.send(command);
        const totalBytes = (response.Datapoints || []).reduce(
            (sum, dp) => sum + (dp.Sum || 0),
            0
        );

        // Return GB
        return totalBytes / (1024 * 1024 * 1024);
    } catch (error) {
        // Silently fail for individual attachments to avoid excessive logging
        return 0;
    }
}

// Cost calculation helper functions
function calculateTransitGatewayCost(attachmentCount: number, dataTransferGB: number): number {
    const attachmentCost = attachmentCount * TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY;
    const dataProcessingCost = dataTransferGB * TRANSIT_GATEWAY_PRICING.DATA_PROCESSING_GB;
    return attachmentCost + dataProcessingCost;
}

function calculateVpcPeeringCost(vpcCount: number, dataTransferGB: number, crossAZ: boolean = true): number {
    // VPC peering connection itself is free
    // Assume cross-AZ traffic for conservative estimate
    const dataTransferRate = crossAZ ? VPC_PEERING_PRICING.CROSS_AZ : VPC_PEERING_PRICING.SAME_AZ;
    return dataTransferGB * dataTransferRate;
}

function compareTransitGatewayVsVpcPeering(
    attachmentCount: number,
    dataTransferGB: number
): { tgwCost: number; vpcPeeringCost: number; savings: number; recommendation: string } {
    const tgwCost = calculateTransitGatewayCost(attachmentCount, dataTransferGB);
    const vpcPeeringCost = calculateVpcPeeringCost(attachmentCount, dataTransferGB, true);
    const savings = tgwCost - vpcPeeringCost;

    let recommendation: string;
    if (attachmentCount <= 3 && dataTransferGB < OPTIMIZATION_THRESHOLDS.LOW_DATA_VOLUME_GB) {
        recommendation = 'VPC Peering recommended: Low attachment count and low data volume';
    } else if (attachmentCount >= OPTIMIZATION_THRESHOLDS.MIN_VPCS_FOR_TGW) {
        recommendation = 'Transit Gateway appropriate: High attachment count benefits from centralized routing';
    } else {
        recommendation = 'Marginal case: Consider network topology complexity and future growth';
    }

    return {
        tgwCost,
        vpcPeeringCost,
        savings,
        recommendation,
    };
}

/**
 * Detect attachment consolidation opportunities
 * Analyzes attachment patterns to identify redundant or inefficient configurations
 */
async function detectAttachmentConsolidationOpportunities(
    transitGatewayId: string,
    attachments: TransitGatewayAttachment[]
): Promise<{
    hasOpportunity: boolean;
    potentialSavings: number;
    details: string;
    attachmentsByType: Record<string, number>;
}> {
    // Group attachments by resource type
    const attachmentsByType: Record<string, number> = {};
    const attachmentsByResourceId: Record<string, TransitGatewayAttachment[]> = {};

    for (const attachment of attachments) {
        const type = attachment.ResourceType || 'unknown';
        const resourceId = attachment.ResourceId || 'unknown';

        attachmentsByType[type] = (attachmentsByType[type] || 0) + 1;

        if (!attachmentsByResourceId[resourceId]) {
            attachmentsByResourceId[resourceId] = [];
        }
        attachmentsByResourceId[resourceId].push(attachment);
    }

    // Check for duplicate attachments to the same resource
    const duplicates = Object.entries(attachmentsByResourceId).filter(([_, atts]) => atts.length > 1);

    if (duplicates.length > 0) {
        const redundantAttachmentCount = duplicates.reduce((sum, [_, atts]) => sum + (atts.length - 1), 0);
        const potentialSavings = redundantAttachmentCount * TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY;

        return {
            hasOpportunity: true,
            potentialSavings,
            details: `Found ${redundantAttachmentCount} potentially redundant attachment(s) to the same resources. Each duplicate attachment costs $${TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY.toFixed(2)}/month.`,
            attachmentsByType,
        };
    }

    // Check for high number of VPC attachments (might benefit from hub-and-spoke optimization)
    if (attachmentsByType['vpc']! >= 15) {
        return {
            hasOpportunity: true,
            potentialSavings: 0, // Architecture recommendation, not direct cost savings
            details: `High number of VPC attachments (${attachmentsByType['vpc']}). Consider implementing a hub-and-spoke architecture with shared services VPC to reduce complexity and potentially consolidate routes.`,
            attachmentsByType,
        };
    }

    return {
        hasOpportunity: false,
        potentialSavings: 0,
        details: 'No obvious consolidation opportunities detected',
        attachmentsByType,
    };
}

async function analyzeTransitGateway(
    gateway: TransitGateway,
    attachments: TransitGatewayAttachment[]
): Promise<OptimizationRecommendation[]> {
    if (!gateway.TransitGatewayId) return [];

    const recommendations: OptimizationRecommendation[] = [];
    const transitGatewayId = gateway.TransitGatewayId;
    const attachmentCount = attachments.length;

    // Get tags for the gateway
    const tags: Record<string, string> = {};
    if (gateway.Tags) {
        for (const tag of gateway.Tags) {
            if (tag.Key && tag.Value) {
                tags[tag.Key] = tag.Value;
            }
        }
    }

    // Check for Transit Gateway with no attachments
    if (attachmentCount === 0) {
        const monthlyCost = TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY;

        recommendations.push({
            resourceId: transitGatewayId,
            resourceType: 'TRANSIT_GATEWAY',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: monthlyCost,
            confidence: 'HIGH',
            reasoning: `Transit Gateway has no attachments and is incurring $${monthlyCost.toFixed(2)}/month in base costs. Consider deleting if unused.`,
            autoExecutable: false,
            currentConfiguration: {
                attachmentCount: 0,
                monthlyCost,
            },
            recommendedConfiguration: {
                action: 'Delete Transit Gateway',
            },
            tags,
        });

        return recommendations;
    }

    // Get data transfer metrics for the gateway
    const monthlyDataTransferGB = await getTransitGatewayDataTransfer(transitGatewayId, 30);

    // Calculate current costs
    const currentTGWCost = calculateTransitGatewayCost(attachmentCount, monthlyDataTransferGB);

    // Analyze each attachment for usage
    const attachmentAnalysis = await Promise.all(
        attachments.map(async (attachment) => {
            const attachmentId = attachment.TransitGatewayAttachmentId || '';
            const dataTransferGB = await getAttachmentDataTransfer(transitGatewayId, attachmentId, 30);

            return {
                id: attachmentId,
                resourceId: attachment.ResourceId,
                resourceType: attachment.ResourceType,
                state: attachment.State,
                dataTransferGB,
            };
        })
    );

    // Check for unused attachments (zero traffic over 30 days)
    const unusedAttachments = attachmentAnalysis.filter(a => a.dataTransferGB === 0 && a.state === 'available');

    if (unusedAttachments.length > 0) {
        const savingsPerAttachment = TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY;
        const totalSavings = unusedAttachments.length * savingsPerAttachment;

        recommendations.push({
            resourceId: transitGatewayId,
            resourceType: 'TRANSIT_GATEWAY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: totalSavings,
            confidence: 'HIGH',
            reasoning: `Transit Gateway has ${unusedAttachments.length} attachment(s) with zero data transfer over the last 30 days. Removing unused attachments would save $${totalSavings.toFixed(2)}/month.`,
            autoExecutable: false,
            currentConfiguration: {
                totalAttachments: attachmentCount,
                unusedAttachments: unusedAttachments.length,
                unusedAttachmentIds: unusedAttachments.map(a => a.id),
                costPerAttachment: savingsPerAttachment,
            },
            recommendedConfiguration: {
                action: 'Remove unused attachments',
                attachmentsToRemove: unusedAttachments.map(a => ({
                    id: a.id,
                    resourceId: a.resourceId,
                    resourceType: a.resourceType,
                })),
            },
            tags,
        });
    }

    // Compare with VPC Peering for small deployments
    if (attachmentCount <= 3 && monthlyDataTransferGB < OPTIMIZATION_THRESHOLDS.LOW_DATA_VOLUME_GB) {
        const comparison = compareTransitGatewayVsVpcPeering(attachmentCount, monthlyDataTransferGB);

        if (comparison.savings > 0) {
            recommendations.push({
                resourceId: transitGatewayId,
                resourceType: 'TRANSIT_GATEWAY',
                actionType: 'MODIFY',
                estimatedMonthlySavings: comparison.savings,
                confidence: 'MEDIUM',
                reasoning: `Transit Gateway with ${attachmentCount} attachment(s) and ${monthlyDataTransferGB.toFixed(2)} GB/month data transfer costs $${comparison.tgwCost.toFixed(2)}/month. VPC Peering would cost $${comparison.vpcPeeringCost.toFixed(2)}/month, saving $${comparison.savings.toFixed(2)}/month. ${comparison.recommendation}`,
                autoExecutable: false,
                currentConfiguration: {
                    solution: 'Transit Gateway',
                    attachmentCount,
                    monthlyDataTransferGB: Math.round(monthlyDataTransferGB * 100) / 100,
                    monthlyCost: Math.round(comparison.tgwCost * 100) / 100,
                    attachmentCost: Math.round(attachmentCount * TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY * 100) / 100,
                    dataProcessingCost: Math.round(monthlyDataTransferGB * TRANSIT_GATEWAY_PRICING.DATA_PROCESSING_GB * 100) / 100,
                },
                recommendedConfiguration: {
                    solution: 'VPC Peering',
                    estimatedMonthlyCost: Math.round(comparison.vpcPeeringCost * 100) / 100,
                    peeringConnectionsNeeded: attachmentCount <= 2 ? 1 : attachmentCount,
                    note: 'VPC Peering is free to establish. Data transfer costs apply only for cross-AZ traffic.',
                },
                tags,
            });
        }
    }

    // Check for high attachment counts (consolidation opportunities)
    if (attachmentCount >= OPTIMIZATION_THRESHOLDS.HIGH_ATTACHMENT_COUNT) {
        const consolidation = await detectAttachmentConsolidationOpportunities(transitGatewayId, attachments);

        if (consolidation.hasOpportunity && consolidation.potentialSavings > 0) {
            recommendations.push({
                resourceId: transitGatewayId,
                resourceType: 'TRANSIT_GATEWAY',
                actionType: 'MODIFY',
                estimatedMonthlySavings: consolidation.potentialSavings,
                confidence: 'MEDIUM',
                reasoning: `Transit Gateway has ${attachmentCount} attachments. ${consolidation.details}`,
                autoExecutable: false,
                currentConfiguration: {
                    totalAttachments: attachmentCount,
                    attachmentsByType: consolidation.attachmentsByType,
                    monthlyAttachmentCost: Math.round(attachmentCount * TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY * 100) / 100,
                    monthlyDataProcessingCost: Math.round(monthlyDataTransferGB * TRANSIT_GATEWAY_PRICING.DATA_PROCESSING_GB * 100) / 100,
                    totalMonthlyCost: Math.round(currentTGWCost * 100) / 100,
                },
                recommendedConfiguration: {
                    action: 'Consolidate redundant attachments',
                    potentialSavings: Math.round(consolidation.potentialSavings * 100) / 100,
                },
                tags,
            });
        } else {
            // General review recommendation for high attachment count
            recommendations.push({
                resourceId: transitGatewayId,
                resourceType: 'TRANSIT_GATEWAY',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `Transit Gateway has ${attachmentCount} attachments. ${consolidation.details} Review the network topology to ensure efficient routing.`,
                autoExecutable: false,
                currentConfiguration: {
                    totalAttachments: attachmentCount,
                    attachmentsByType: consolidation.attachmentsByType,
                    monthlyAttachmentCost: Math.round(attachmentCount * TRANSIT_GATEWAY_PRICING.ATTACHMENT_MONTHLY * 100) / 100,
                    monthlyDataProcessingCost: Math.round(monthlyDataTransferGB * TRANSIT_GATEWAY_PRICING.DATA_PROCESSING_GB * 100) / 100,
                    totalMonthlyCost: Math.round(currentTGWCost * 100) / 100,
                },
                recommendedConfiguration: {
                    action: 'Review network topology',
                    suggestion: 'Consider optimizing routing patterns or implementing hub-and-spoke architecture',
                },
                tags,
            });
        }
    }

    // If minimal attachments but not covered by VPC peering comparison above
    if (attachmentCount === 1 && monthlyDataTransferGB >= OPTIMIZATION_THRESHOLDS.LOW_DATA_VOLUME_GB) {
        recommendations.push({
            resourceId: transitGatewayId,
            resourceType: 'TRANSIT_GATEWAY',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'LOW',
            reasoning: `Transit Gateway has only ${attachmentCount} attachment with ${monthlyDataTransferGB.toFixed(2)} GB/month data transfer. While data volume justifies the data processing costs, consider if Transit Gateway complexity is necessary for a single connection.`,
            autoExecutable: false,
            currentConfiguration: {
                attachmentCount,
                monthlyDataTransferGB: Math.round(monthlyDataTransferGB * 100) / 100,
                monthlyCost: Math.round(currentTGWCost * 100) / 100,
            },
            recommendedConfiguration: {
                reviewNecessity: true,
                note: 'Single attachment may indicate over-engineering unless planned for future growth',
            },
            tags,
        });
    }

    return recommendations;
}

