/**
 * NAT Gateway Analyzer
 *
 * Analyzes NAT Gateways and VPC Endpoints for cost optimization opportunities.
 * Translated from src/lambdas/analyzers/network-routing-analyzer.ts.
 */

import {
    EC2Client,
    DescribeVpcsCommand,
    DescribeVpcEndpointsCommand,
    DescribeNatGatewaysCommand,
    DescribeSubnetsCommand,
    type VpcEndpoint,
    type NatGateway,
    type Vpc,
} from '@aws-sdk/client-ec2';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
} from '@aws-sdk/client-cloudwatch';
import {
    type ServiceAnalyzer,
    type ServiceAnalysisResult,
    type WasteDetectionResult,
    type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { logger } from '../utils/logger.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { recordIdentity } from '../identity.js';

const NETWORK_PRICING = {
    NAT_GATEWAY_HOUR: 0.045,
    NAT_GATEWAY_DATA_GB: 0.045,
    VPC_ENDPOINT_HOUR: 0.01,
    VPC_ENDPOINT_DATA_GB: 0.01,
};

const NAT_INSTANCE_PRICING = {
    T3_NANO_MONTHLY: 3.8,
    T3_MICRO_MONTHLY: 7.6,
};

const NAT_INSTANCE_DATA_GB = 0.09;

const THRESHOLDS = {
    IDLE_DAILY_GB: 0.1,
    LOW_TRAFFIC_DAILY_GB: 15,
    MULTI_AZ_MIN_NAT_COUNT: 2,
    MIN_NAT_INSTANCE_SAVINGS: 10,
    NAT_GATEWAY_MONTHLY_FIXED: 32.85,
};

export class NatGatewayAnalyzer implements ServiceAnalyzer {
    serviceName = 'NAT Gateway';
    version = '2.0.0';
    enabled = true;
    priority = 7;

    private ec2Client: EC2Client;
    private cloudwatchClient: CloudWatchClient;

    constructor() {
        this.ec2Client = regionalClient(EC2Client);
        this.cloudwatchClient = regionalClient(CloudWatchClient);
    }

    async analyze(): Promise<ServiceAnalysisResult> {
        const startTime = Date.now();
        const wasteDetected: WasteDetectionResult[] = [];
        const recommendations: RightSizingRecommendation[] = [];
        let resourceCount = 0;
        let totalMonthlyCost = 0;

        try {
            const vpcs = await this.getAllVpcs();

            for (const vpc of vpcs) {
                if (!vpc.VpcId) continue;

                try {
                    const natGateways = await this.getNatGatewaysForVpc(vpc.VpcId);
                    const vpcEndpoints = await this.getVpcEndpointsForVpc(vpc.VpcId);

                    resourceCount += natGateways.length;

                    const subnetIds = natGateways
                        .map(ng => ng.SubnetId)
                        .filter((id): id is string => !!id);
                    const subnetAzMap = await this.getSubnetAzMap(subnetIds);

                    for (const nat of natGateways) {
                        const [natWaste, natRecs] = await this.analyzeNatGateway(nat, vpc.VpcId);
                        wasteDetected.push(...natWaste);
                        recommendations.push(...natRecs);

                        // Estimate monthly cost for total (fixed hourly + data charges)
                        totalMonthlyCost += THRESHOLDS.NAT_GATEWAY_MONTHLY_FIXED;
                    }

                    const multiAzRecs = this.analyzeMultiAzNatGateways(vpc.VpcId, natGateways, subnetAzMap);
                    recommendations.push(...multiAzRecs);

                    const endpointRecs = await this.analyzeVpcEndpointOpportunities(vpc.VpcId, natGateways, vpcEndpoints);
                    recommendations.push(...endpointRecs.recommendations);
                    wasteDetected.push(...endpointRecs.waste);
                } catch (error) {
                    logger.error(`Error analyzing VPC ${vpc.VpcId}:`, error);
                }
            }

            return {
                serviceName: this.serviceName,
                analyzed: true,
                resourceCount,
                totalMonthlyCost,
                recommendations,
                wasteDetected,
                metrics: {
                    idleResources: wasteDetected.filter(w => w.wasteType === 'idle').length,
                },
                analysisTime: Date.now() - startTime,
            };
        } catch (error) {
            logger.error('NAT Gateway analysis failed', error);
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

    private async getAllVpcs(): Promise<Vpc[]> {
        try {
            const command = new DescribeVpcsCommand({});
            const response = await this.ec2Client.send(command);

            return response.Vpcs || [];
        } catch (error) {
            logger.error('Error getting VPCs', error);
            return [];
        }
    }

    private async getNatGatewaysForVpc(vpcId: string): Promise<NatGateway[]> {
        try {
            const command = new DescribeNatGatewaysCommand({
                Filter: [
                    { Name: 'vpc-id', Values: [vpcId] },
                    { Name: 'state', Values: ['available'] },
                ],
            });
            const response = await this.ec2Client.send(command);
            for (const nat of response.NatGateways ?? []) recordIdentity({ id: nat.NatGatewayId, tags: nat.Tags ?? [] });
            return response.NatGateways || [];
        } catch (error) {
            logger.error(`Error getting NAT Gateways for VPC ${vpcId}:`, error);
            return [];
        }
    }

    private async getVpcEndpointsForVpc(vpcId: string): Promise<VpcEndpoint[]> {
        try {
            const command = new DescribeVpcEndpointsCommand({
                Filters: [{ Name: 'vpc-id', Values: [vpcId] }],
            });
            const response = await this.ec2Client.send(command);
            for (const endpoint of response.VpcEndpoints ?? []) recordIdentity({ id: endpoint.VpcEndpointId, tags: endpoint.Tags ?? [] });
            return response.VpcEndpoints || [];
        } catch (error) {
            logger.error(`Error getting VPC Endpoints for VPC ${vpcId}:`, error);
            return [];
        }
    }

    private async getSubnetAzMap(subnetIds: string[]): Promise<Record<string, string>> {
        if (subnetIds.length === 0) return {};
        try {
            const command = new DescribeSubnetsCommand({ SubnetIds: subnetIds });
            const response = await this.ec2Client.send(command);
            const map: Record<string, string> = {};
            for (const subnet of response.Subnets || []) {
                if (subnet.SubnetId && subnet.AvailabilityZone) {
                    map[subnet.SubnetId] = subnet.AvailabilityZone;
                }
            }
            return map;
        } catch (error) {
            logger.error('Error getting subnet AZ map', error);
            return {};
        }
    }

    private getUtilizationTier(avgDailyDataGB: number): 'IDLE' | 'LOW' | 'MODERATE' | 'HIGH' {
        if (avgDailyDataGB < THRESHOLDS.IDLE_DAILY_GB) return 'IDLE';
        if (avgDailyDataGB < THRESHOLDS.LOW_TRAFFIC_DAILY_GB) return 'LOW';
        if (avgDailyDataGB < 100) return 'MODERATE';
        return 'HIGH';
    }

    private async analyzeNatGateway(
        natGateway: NatGateway,
        vpcId: string
    ): Promise<[WasteDetectionResult[], RightSizingRecommendation[]]> {
        const waste: WasteDetectionResult[] = [];
        const recs: RightSizingRecommendation[] = [];

        try {
            if (!natGateway.NatGatewayId) return [waste, recs];

            const endTime = new Date();
            const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000);

            const bytesOutCommand = new GetMetricStatisticsCommand({
                Namespace: 'AWS/NatGateway',
                MetricName: 'BytesOutToDestination',
                Dimensions: [{ Name: 'NatGatewayId', Value: natGateway.NatGatewayId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            });

            const bytesOutResponse = await this.cloudwatchClient.send(bytesOutCommand);
            const totalBytesOut = (bytesOutResponse.Datapoints || []).reduce(
                (sum, dp) => sum + (dp.Sum || 0),
                0
            );

            const monthlyDataGB = (totalBytesOut / (1024 * 1024 * 1024)) * (30 / 7);
            const avgDailyDataGB = monthlyDataGB / 30;

            const monthlyHours = 24 * 30;
            const currentMonthlyCost =
                (NETWORK_PRICING.NAT_GATEWAY_HOUR * monthlyHours) +
                (NETWORK_PRICING.NAT_GATEWAY_DATA_GB * monthlyDataGB);

            const utilizationTier = this.getUtilizationTier(avgDailyDataGB);

            const baseConfiguration = JSON.stringify({
                vpcId,
                state: natGateway.State,
                avgDailyDataGB: avgDailyDataGB.toFixed(2),
                currentMonthlyCost: Math.round(currentMonthlyCost * 100) / 100,
                utilizationTier,
            });

            if (utilizationTier === 'IDLE') {
                waste.push({
                    resourceId: natGateway.NatGatewayId,
                    resourceType: 'NAT_GATEWAY',
                    wasteType: 'idle',
                    severity: 'high',
                    estimatedMonthlyCost: Math.round(currentMonthlyCost * 100) / 100,
                    description: `NAT Gateway has no traffic over the last 7 days (${avgDailyDataGB.toFixed(2)} GB/day).`,
                    recommendation: 'Consider terminating if no longer needed.',
                    autoRemediable: false,
                });
                return [waste, recs];
            }

            if (utilizationTier === 'LOW') {
                const suggestedType = avgDailyDataGB < 5 ? 't3.nano' : 't3.micro';
                const natInstanceBase =
                    suggestedType === 't3.nano'
                        ? NAT_INSTANCE_PRICING.T3_NANO_MONTHLY
                        : NAT_INSTANCE_PRICING.T3_MICRO_MONTHLY;
                const natInstanceDataCost = monthlyDataGB * NAT_INSTANCE_DATA_GB;
                const natInstanceMonthlyCost = natInstanceBase + natInstanceDataCost;
                const savings = currentMonthlyCost - natInstanceMonthlyCost;

                if (savings > THRESHOLDS.MIN_NAT_INSTANCE_SAVINGS) {
                    recs.push({
                        resourceId: natGateway.NatGatewayId,
                        resourceType: 'NAT_GATEWAY',
                        currentConfiguration: baseConfiguration,
                        recommendedConfiguration: JSON.stringify({
                            convertToNatInstance: true,
                            suggestedType,
                            estimatedMonthlyCost: Math.round(natInstanceMonthlyCost * 100) / 100,
                        }),
                        estimatedMonthlySavings: Math.round(savings * 100) / 100,
                        confidence: 'medium',
                        reasoning: `NAT Gateway has low traffic (${avgDailyDataGB.toFixed(2)} GB/day). Converting to NAT Instance (${suggestedType}) could save ~$${savings.toFixed(2)}/month. Note: NAT Instance requires maintenance and does not scale automatically.`,
                    });
                }
            }
        } catch (error) {
            logger.error(`Error analyzing NAT Gateway ${natGateway.NatGatewayId}:`, error);
        }

        return [waste, recs];
    }

    private analyzeMultiAzNatGateways(
        vpcId: string,
        natGateways: NatGateway[],
        subnetAzMap: Record<string, string>
    ): RightSizingRecommendation[] {
        const recs: RightSizingRecommendation[] = [];
        if (natGateways.length < THRESHOLDS.MULTI_AZ_MIN_NAT_COUNT) return recs;

        const azs = new Set<string>();
        for (const ng of natGateways) {
            const subnetId = ng.SubnetId;
            const az = subnetId ? subnetAzMap[subnetId] : undefined;
            if (az) azs.add(az);
        }
        if (azs.size < 2) return recs;

        const estimatedMonthlySavings = (natGateways.length - 1) * THRESHOLDS.NAT_GATEWAY_MONTHLY_FIXED;

        recs.push({
            resourceId: `${vpcId}/multi-az-nat`,
            resourceType: 'NETWORK_ROUTING',
            currentConfiguration: JSON.stringify({
                vpcId,
                natGateways: natGateways.length,
                availabilityZones: Array.from(azs),
            }),
            recommendedConfiguration: JSON.stringify({
                consolidateToSingleNat: true,
                estimatedNatCountAfterConsolidation: 1,
            }),
            estimatedMonthlySavings,
            confidence: 'medium',
            reasoning: `VPC has NAT Gateways in ${azs.size} Availability Zones (${natGateways.length} total). For non-critical workloads, consolidating to a single NAT Gateway can reduce costs by ~$${estimatedMonthlySavings.toFixed(2)}/month.`,
        });

        return recs;
    }

    private async analyzeVpcEndpointOpportunities(
        vpcId: string,
        natGateways: NatGateway[],
        vpcEndpoints: VpcEndpoint[]
    ): Promise<{ recommendations: RightSizingRecommendation[]; waste: WasteDetectionResult[] }> {
        const recommendations: RightSizingRecommendation[] = [];
        const waste: WasteDetectionResult[] = [];

        try {
            if (natGateways.length > 0) {
                const natGateway = natGateways[0];
                if (natGateway && natGateway.NatGatewayId) {
                    const endTime = new Date();
                    const startTime = new Date(endTime.getTime() - 30 * 24 * 60 * 60 * 1000);

                    const bytesOutCommand = new GetMetricStatisticsCommand({
                        Namespace: 'AWS/NatGateway',
                        MetricName: 'BytesOutToDestination',
                        Dimensions: [{ Name: 'NatGatewayId', Value: natGateway.NatGatewayId }],
                        StartTime: startTime,
                        EndTime: endTime,
                        Period: 86400,
                        Statistics: ['Sum'],
                    });

                    const bytesOutResponse = await this.cloudwatchClient.send(bytesOutCommand);
                    const totalBytesOut = (bytesOutResponse.Datapoints || []).reduce(
                        (sum, dp) => sum + (dp.Sum || 0),
                        0
                    );

                    const monthlyDataGB = totalBytesOut / (1024 * 1024 * 1024);
                    const estimatedEndpointableTraffic = monthlyDataGB * 0.4;

                    if (estimatedEndpointableTraffic > 100) {
                        const natGatewayDataCost = NETWORK_PRICING.NAT_GATEWAY_DATA_GB * estimatedEndpointableTraffic;
                        const interfaceEndpointCost = NETWORK_PRICING.VPC_ENDPOINT_HOUR * 24 * 30 * 2;
                        const interfaceEndpointDataCost = NETWORK_PRICING.VPC_ENDPOINT_DATA_GB * estimatedEndpointableTraffic * 0.5;
                        const endpointMonthlyCost = interfaceEndpointCost + interfaceEndpointDataCost;
                        const monthlySavings = natGatewayDataCost - endpointMonthlyCost;

                        if (monthlySavings > 20) {
                            recommendations.push({
                                resourceId: `${vpcId}/network-routing`,
                                resourceType: 'NETWORK_ROUTING',
                                currentConfiguration: JSON.stringify({
                                    vpcId,
                                    natGateways: natGateways.length,
                                    estimatedMonthlyDataGB: monthlyDataGB.toFixed(2),
                                    natGatewayDataCost: natGatewayDataCost.toFixed(2),
                                    natGatewayHourlyCost: (NETWORK_PRICING.NAT_GATEWAY_HOUR * 24 * 30).toFixed(2),
                                }),
                                recommendedConfiguration: JSON.stringify({
                                    vpcEndpoints: 'S3 (Gateway - free), DynamoDB (Gateway - free), EC2/Lambda (Interface)',
                                    estimatedMonthlyCost: endpointMonthlyCost.toFixed(2),
                                    estimatedSavings: monthlySavings.toFixed(2),
                                }),
                                estimatedMonthlySavings: monthlySavings,
                                confidence: 'medium',
                                reasoning: `VPC Endpoints could save ~$${monthlySavings.toFixed(2)}/month by avoiding NAT Gateway data charges for AWS services.`,
                            });
                        }
                    }
                }
            }

            for (const endpoint of vpcEndpoints) {
                const endpointWaste = await this.analyzeIdleEndpoint(endpoint);
                if (endpointWaste) {
                    waste.push(endpointWaste);
                }
            }
        } catch (error) {
            logger.error(`Error analyzing VPC Endpoint opportunities for VPC ${vpcId}:`, error);
        }

        return { recommendations, waste };
    }

    private async analyzeIdleEndpoint(endpoint: VpcEndpoint): Promise<WasteDetectionResult | null> {
        if (endpoint.VpcEndpointType !== 'Interface' || !endpoint.VpcEndpointId) return null;

        try {
            const endTime = new Date();
            const startTime = new Date(endTime.getTime() - 30 * 24 * 60 * 60 * 1000);

            const bytesCommand = new GetMetricStatisticsCommand({
                Namespace: 'AWS/PrivateLinkEndpoints',
                MetricName: 'BytesProcessed',
                Dimensions: [{ Name: 'VpcEndpointId', Value: endpoint.VpcEndpointId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: ['Sum'],
            });

            const bytesResponse = await this.cloudwatchClient.send(bytesCommand);
            const totalBytes = (bytesResponse.Datapoints || []).reduce(
                (sum, dp) => sum + (dp.Sum || 0),
                0
            );

            const monthlyDataGB = totalBytes / (1024 * 1024 * 1024);
            const monthlyCost =
                (NETWORK_PRICING.VPC_ENDPOINT_HOUR * 24 * 30) +
                (NETWORK_PRICING.VPC_ENDPOINT_DATA_GB * monthlyDataGB);

            if (monthlyDataGB < 1 && monthlyCost > 5) {
                return {
                    resourceId: endpoint.VpcEndpointId,
                    resourceType: 'VPC_ENDPOINT',
                    wasteType: 'unused',
                    severity: 'medium',
                    estimatedMonthlyCost: monthlyCost,
                    description: `VPC Endpoint has minimal usage (${monthlyDataGB.toFixed(2)} GB/month).`,
                    recommendation: 'Consider removing if no longer needed, or use NAT Gateway instead if traffic is low.',
                    autoRemediable: false,
                };
            }
        } catch {
            // Metrics might not be available, skip
        }

        return null;
    }

}
