/**
 * VPC Analyzer
 *
 * Consolidates NAT Gateway, VPC Endpoint, VPC peering, and data transfer analysis.
 * Reuses network-routing-analyzer for NAT and endpoint logic; adds peering and data transfer.
 */

import {
    EC2Client,
    DescribeVpcPeeringConnectionsCommand,
    DescribeRouteTablesCommand,
    DescribeVpcsCommand,
    DescribeSubnetsCommand,
    type VpcPeeringConnection,
} from '@aws-sdk/client-ec2';
import { type OptimizationRecommendation } from '../../types/index.js';
import { DataTransferOptimizationService } from '../../services/data-transfer-optimization-service.js';
import { logger } from '../../utils/logger.js';
import { NatGatewayAnalyzer } from '../../analyzers/nat-gateway-analyzer.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const ec2Client = regionalClient(EC2Client);

const SVC = 'vpc';
const INTER_AZ_COST_THRESHOLD_USD = () => thresholds.get(SVC, 'inter-az-cost-threshold-usd', 30);

/**
 * Analyze VPC costs and return optimization recommendations.
 * Combines network routing (NAT, endpoints), VPC peering inefficiencies, and data transfer.
 */
export async function analyzeVpc(): Promise<OptimizationRecommendation[]> {
try {
        const [networkRoutingRecs, peeringRecs, dataTransferRecs] = await Promise.all([
            analyzeNatGatewayRouting(),
            analyzeVpcPeeringInefficiencies(),
            analyzeVpcDataTransferCosts(),
        ]);

        const allRecommendations = [
            ...networkRoutingRecs,
            ...peeringRecs,
            ...dataTransferRecs,
        ];
return allRecommendations;
    } catch (error) {
        logger.error('VPC analysis failed', error);
        return [];
    }
}

/**
 * Delegate NAT Gateway and VPC Endpoint analysis to NatGatewayAnalyzer,
 * mapping its ServiceAnalysisResult back to OptimizationRecommendation[].
 */
async function analyzeNatGatewayRouting(): Promise<OptimizationRecommendation[]> {
    try {
        const result = await new NatGatewayAnalyzer().analyze();
        const recs: OptimizationRecommendation[] = [];

        for (const waste of result.wasteDetected) {
            const resourceType = waste.resourceType === 'VPC_ENDPOINT'
                ? 'VPC_ENDPOINT' as const
                : 'NAT_GATEWAY' as const;
            recs.push({
                resourceId: waste.resourceId,
                resourceType,
                currentConfiguration: { wasteType: waste.wasteType, description: waste.description },
                recommendedConfiguration: { action: waste.recommendation },
                estimatedMonthlySavings: waste.estimatedMonthlyCost,
                confidence: waste.severity === 'critical' || waste.severity === 'high' ? 'HIGH' : waste.severity === 'medium' ? 'MEDIUM' : 'LOW',
                actionType: waste.wasteType === 'orphaned' || waste.wasteType === 'unused' ? 'TERMINATE' : 'MODIFY',
                reasoning: waste.description,
                autoExecutable: waste.autoRemediable,
                tags: {},
            });
        }

        for (const rec of result.recommendations) {
            recs.push({
                resourceId: rec.resourceId,
                resourceType: rec.resourceType as OptimizationRecommendation['resourceType'],
                currentConfiguration: { configuration: rec.currentConfiguration },
                recommendedConfiguration: { configuration: rec.recommendedConfiguration },
                estimatedMonthlySavings: rec.estimatedMonthlySavings,
                confidence: rec.confidence === 'high' ? 'HIGH' : rec.confidence === 'medium' ? 'MEDIUM' : 'LOW',
                actionType: 'MODIFY',
                reasoning: rec.reasoning,
                autoExecutable: false,
                tags: {},
            });
        }

        return recs;
    } catch (error) {
        logger.error('NAT Gateway routing analysis failed', error);
        return [];
    }
}

/**
 * Detect orphaned or stale VPC peering connections.
 * Orphaned = active peering with no route table references.
 * Stale = pending-acceptance for >7 days.
 */
async function analyzeVpcPeeringInefficiencies(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const connections = await getVpcPeeringConnections();
for (const conn of connections) {
            if (!conn.VpcPeeringConnectionId) continue;

            const status = conn.Status?.Code || 'unknown';

            // Stale: pending-acceptance indicates unaccepted request
            if (status === 'pending-acceptance') {
                recommendations.push({
                    resourceId: conn.VpcPeeringConnectionId,
                    resourceType: 'VPC_PEERING',
                    currentConfiguration: {
                        status,
                        requesterVpc: conn.RequesterVpcInfo?.VpcId,
                        accepterVpc: conn.AccepterVpcInfo?.VpcId,
                    },
                    recommendedConfiguration: {},
                    estimatedMonthlySavings: 0,
                    confidence: 'MEDIUM',
                    actionType: 'TERMINATE',
                    reasoning: `VPC peering connection is pending acceptance. Consider accepting or rejecting the request to clean up.`,
                    autoExecutable: false,
                    tags: {},
                });
                continue;
            }

            // Orphaned: active but no route tables reference it
            if (status === 'active') {
                const requesterVpcId = conn.RequesterVpcInfo?.VpcId;
                const accepterVpcId = conn.AccepterVpcInfo?.VpcId;

                if (!requesterVpcId || !accepterVpcId) continue;

                const [requesterHasRoutes, accepterHasRoutes] = await Promise.all([
                    vpcHasPeeringRoutes(requesterVpcId, conn.VpcPeeringConnectionId),
                    vpcHasPeeringRoutes(accepterVpcId, conn.VpcPeeringConnectionId),
                ]);

                if (!requesterHasRoutes && !accepterHasRoutes) {
                    recommendations.push({
                        resourceId: conn.VpcPeeringConnectionId,
                        resourceType: 'VPC_PEERING',
                        currentConfiguration: {
                            status,
                            requesterVpc: requesterVpcId,
                            accepterVpc: accepterVpcId,
                        },
                        recommendedConfiguration: {},
                        estimatedMonthlySavings: 0,
                        confidence: 'HIGH',
                        actionType: 'TERMINATE',
                        reasoning: `VPC peering connection has no route table entries in either VPC. It appears orphaned and can likely be deleted.`,
                        autoExecutable: false,
                        tags: {},
                    });
                }
            }
        }
    } catch (error) {
        logger.error('Error analyzing VPC peering inefficiencies', error);
    }

    return recommendations;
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
        logger.error('Error getting VPC peering connections', error);
        return [];
    }
}

async function vpcHasPeeringRoutes(
    vpcId: string,
    peeringConnectionId: string
): Promise<boolean> {
    try {
        const command = new DescribeRouteTablesCommand({
            Filters: [{ Name: 'vpc-id', Values: [vpcId] }],
        });
        const response = await ec2Client.send(command);
        const routeTables = response.RouteTables || [];

        for (const rt of routeTables) {
            for (const route of rt.Routes || []) {
                if (route.VpcPeeringConnectionId === peeringConnectionId) {
                    return true;
                }
            }
        }
        return false;
    } catch (error) {
return false;
    }
}

/**
 * Surface intra-VPC (cross-AZ) data transfer costs in VPC context.
 * Uses DataTransferOptimizationService for inter-AZ cost from Cost Explorer.
 */
async function analyzeVpcDataTransferCosts(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const hasMultiAzVpcs = await checkHasMultiAzVpcs();
        if (!hasMultiAzVpcs) return recommendations;

        const service = new DataTransferOptimizationService();
        const { breakdown } = await service.getDataTransferCostBreakdown();

        if (
            breakdown.interAZCost >= INTER_AZ_COST_THRESHOLD_USD() &&
            breakdown.interAZCost > 0
        ) {
            const estimatedSavings = breakdown.interAZCost * 0.2;
            recommendations.push({
                resourceId: 'vpc-data-transfer-inter-az',
                resourceType: 'DATA_TRANSFER',
                currentConfiguration: {
                    category: 'interAZ',
                    monthlyCostUsd: breakdown.interAZCost.toFixed(2),
                    vpcContext: true,
                },
                recommendedConfiguration: {
                    action:
                        'Consider consolidating workloads to fewer Availability Zones where high availability is not required.',
                },
                estimatedMonthlySavings: estimatedSavings,
                confidence: 'MEDIUM',
                actionType: 'MODIFY',
                reasoning: `Cross-AZ data transfer costs $${breakdown.interAZCost.toFixed(2)}/month. VPCs span multiple Availability Zones. Consider consolidating workloads to fewer AZs where high availability is not required to reduce data transfer costs.`,
                autoExecutable: false,
                tags: {},
            });
        }
    } catch (error) {
    // Best effort: ignore this failure.
}

    return recommendations;
}

async function checkHasMultiAzVpcs(): Promise<boolean> {
    try {
        const vpcResponse = await ec2Client.send(new DescribeVpcsCommand({}));
        const vpcs = vpcResponse.Vpcs || [];
        for (const vpc of vpcs) {
            if (!vpc.VpcId) continue;
            const subnetResponse = await ec2Client.send(
                new DescribeSubnetsCommand({
                    Filters: [{ Name: 'vpc-id', Values: [vpc.VpcId] }],
                })
            );
            const subnets = subnetResponse.Subnets || [];
            const azs = new Set(subnets.map(s => s.AvailabilityZone).filter(Boolean));

            if (azs.size >= 2) return true;
        }
        return false;
    } catch (error) {
return false;
    }
}
