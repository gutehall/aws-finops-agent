/**
 * AWS Direct Connect Analyzer
 * 
 * Analyzes Direct Connect connections and virtual interfaces for cost optimization opportunities
 * - Port utilization analysis
 * - Virtual interface optimization
 * - Data transfer cost analysis
 * - Redundancy recommendations
 */

import {
    DirectConnectClient,
    DescribeConnectionsCommand,
    DescribeVirtualInterfacesCommand,
    type Connection,
    type VirtualInterface,
} from '@aws-sdk/client-direct-connect';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
    type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';

import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';
import { isExcluded } from '../../identity.js';

const directConnectClient = regionalClient(DirectConnectClient);
const cloudwatchClient = regionalClient(CloudWatchClient);

// Direct Connect Pricing (US East region baseline)
const DIRECT_CONNECT_PRICING = {
    PORT_HOURS: {
        '1Gbps': 0.30,      // $0.30/hour
        '10Gbps': 2.25,     // $2.25/hour
        '100Gbps': 22.50,   // $22.50/hour (hosted connections may vary)
    } as Record<string, number>,
    PORT_MONTHLY: {
        '1Gbps': 219,       // ~$219/month (0.30 * 24 * 30.4)
        '10Gbps': 1642.50,  // ~$1,642.50/month (2.25 * 24 * 30.4)
        '100Gbps': 16425,   // ~$16,425/month (22.50 * 24 * 30.4)
    } as Record<string, number>,
    DATA_TRANSFER_OUT: 0.02, // $0.02/GB (to internet, varies by region)
    VPN_HOURLY: 0.05,        // VPN Gateway pricing for comparison
    VPN_MONTHLY: 36.50,      // ~$36.50/month
};

const SVC = 'directconnect';

// Optimization thresholds — defaults from src/config/threshold-config.ts
const THRESHOLDS = {
    get LOW_UTILIZATION() { return thresholds.get(SVC, 'low-utilization-threshold-pct', 30) / 100; },
    get VERY_LOW_UTILIZATION() { return thresholds.get(SVC, 'very-low-utilization-threshold-pct', 5) / 100; },
    get HIGH_UTILIZATION() { return thresholds.get(SVC, 'high-utilization-threshold-pct', 80) / 100; },
    LOW_DATA_VOLUME_TB: 1,           // 1TB/month - VPN might be more cost-effective
    get ZERO_TRAFFIC_DAYS() { return thresholds.get(SVC, 'idle-days-threshold', 30); },
    LOW_TRAFFIC_DAYS: 30,            // Days to analyze for low utilization
    HIGH_TRAFFIC_DAYS: 7,            // Days to analyze for high utilization
};

// Port capacity in bits per second
const PORT_CAPACITY_BPS: Record<string, number> = {
    '1Gbps': 1_000_000_000,
    '10Gbps': 10_000_000_000,
    '100Gbps': 100_000_000_000,
};

interface ConnectionMetrics {
    avgBpsEgress: number;
    avgBpsIngress: number;
    maxBpsEgress: number;
    maxBpsIngress: number;
    totalDataTransferGB: number;
    errorCount: number;
    dataPointsCount: number;
}

interface RedundancyAnalysis {
    locationGroups: Map<string, Connection[]>;
    singleConnections: Connection[];
    redundantConnections: Connection[];
    excessiveRedundancy: { location: string; count: number; connections: Connection[] }[];
}

/**
 * Main analyzer function for Direct Connect
 */
export async function analyzeDirectConnect(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Direct Connect analysis...');

    try {
        const connections = await getAllDirectConnectConnections();
        logger.info(`Found ${connections.length} Direct Connect connections`);

        if (connections.length === 0) {
            logger.info('No Direct Connect connections found or no permissions');
            return [];
        }

        const recommendations: OptimizationRecommendation[] = [];

        // Analyze each connection
        for (const connection of connections) {
            if (!connection.connectionId) continue;

            try {
                const connectionRecs = await analyzeConnection(connection);
                recommendations.push(...connectionRecs);
            } catch (error) {
                logger.error(`Error analyzing connection ${connection.connectionId}:`, error);
            }
        }

        // Perform redundancy analysis across all connections
        const redundancyRecs = await analyzeRedundancySetup(connections);
        recommendations.push(...redundancyRecs);

        logger.info(`Generated ${recommendations.length} Direct Connect recommendations`);
        return recommendations;
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error('Direct Connect analysis failed', { error, message });
        throw new Error(`DirectConnect analysis failed: ${message}`, { cause: error });
    }
}

/**
 * Get all Direct Connect connections
 */
async function getAllDirectConnectConnections(): Promise<Connection[]> {
    const connections: Connection[] = [];

    try {
        const command = new DescribeConnectionsCommand({});
        const response = await directConnectClient.send(command);

        if (response.connections) {
            connections.push(...response.connections);
        }
    } catch (error) {
        logger.error('Error fetching Direct Connect connections:', error);
        throw error;
    }

    return connections;
}

/**
 * Get virtual interfaces for a connection
 */
async function getVirtualInterfaces(connectionId: string): Promise<VirtualInterface[]> {
    try {
        const command = new DescribeVirtualInterfacesCommand({
            connectionId,
        });
        const response = await directConnectClient.send(command);
        return response.virtualInterfaces || [];
    } catch (error) {
        logger.warn(`Error fetching virtual interfaces for ${connectionId}:`, error);
        return [];
    }
}

/**
 * Get all virtual interfaces (for cross-connection analysis)
 */
async function getAllVirtualInterfaces(): Promise<VirtualInterface[]> {
    try {
        const command = new DescribeVirtualInterfacesCommand({});
        const response = await directConnectClient.send(command);
        return response.virtualInterfaces || [];
    } catch (error) {
        logger.warn('Error fetching all virtual interfaces:', error);
        return [];
    }
}

/**
 * Fetch connection metrics from CloudWatch
 */
async function getDirectConnectMetrics(
    connectionId: string,
    days: number = 30
): Promise<ConnectionMetrics> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - days * 24 * 60 * 60 * 1000);

    try {
        const [egressResponse, ingressResponse, errorResponse] = await Promise.all([
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DX',
                MetricName: 'ConnectionBpsEgress',
                Dimensions: [{ Name: 'ConnectionId', Value: connectionId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600, // 1 hour
                Statistics: ['Average', 'Maximum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DX',
                MetricName: 'ConnectionBpsIngress',
                Dimensions: [{ Name: 'ConnectionId', Value: connectionId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600, // 1 hour
                Statistics: ['Average', 'Maximum'],
            })),
            cloudwatchClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/DX',
                MetricName: 'ConnectionErrorCount',
                Dimensions: [{ Name: 'ConnectionId', Value: connectionId }],
                StartTime: startTime,
                EndTime: endTime,
                Period: 3600, // 1 hour
                Statistics: ['Sum'],
            })),
        ]);

        const egressDatapoints = egressResponse.Datapoints || [];
        const ingressDatapoints = ingressResponse.Datapoints || [];
        const errorDatapoints = errorResponse.Datapoints || [];

        const avgBpsEgress = calculateAverage(egressDatapoints);
        const avgBpsIngress = calculateAverage(ingressDatapoints);
        const maxBpsEgress = calculateMaximum(egressDatapoints);
        const maxBpsIngress = calculateMaximum(ingressDatapoints);

        // Calculate total data transfer (convert bps to GB over the period)
        const totalEgressGB = egressDatapoints.reduce((sum, dp) => {
            const bps = dp.Average || 0;
            const hours = 1; // Period is 1 hour
            const gb = (bps * hours * 3600) / (8 * 1024 * 1024 * 1024);
            return sum + gb;
        }, 0);

        const totalIngressGB = ingressDatapoints.reduce((sum, dp) => {
            const bps = dp.Average || 0;
            const hours = 1;
            const gb = (bps * hours * 3600) / (8 * 1024 * 1024 * 1024);
            return sum + gb;
        }, 0);

        const totalDataTransferGB = totalEgressGB + totalIngressGB;
        const errorCount = errorDatapoints.reduce((sum, dp) => sum + (dp.Sum || 0), 0);

        return {
            avgBpsEgress,
            avgBpsIngress,
            maxBpsEgress,
            maxBpsIngress,
            totalDataTransferGB,
            errorCount,
            dataPointsCount: egressDatapoints.length,
        };
    } catch (error) {
        logger.warn(`Could not fetch metrics for connection ${connectionId}:`, error);
        return {
            avgBpsEgress: 0,
            avgBpsIngress: 0,
            maxBpsEgress: 0,
            maxBpsIngress: 0,
            totalDataTransferGB: 0,
            errorCount: 0,
            dataPointsCount: 0,
        };
    }
}

/**
 * Calculate port utilization percentage
 */
function calculatePortUtilization(bitsPerSecond: number, portSpeed: string): number {
    const capacity = PORT_CAPACITY_BPS[portSpeed];
    if (!capacity) return 0;
    return (bitsPerSecond / capacity) * 100;
}

/**
 * Estimate monthly Direct Connect cost
 */
function calculateDirectConnectCost(portSpeed: string, dataTransferGB: number): number {
    const portCost = DIRECT_CONNECT_PRICING.PORT_MONTHLY[portSpeed] || 0;
    const dataTransferCost = dataTransferGB * DIRECT_CONNECT_PRICING.DATA_TRANSFER_OUT;
    return portCost + dataTransferCost;
}

/**
 * Calculate average from CloudWatch datapoints
 */
function calculateAverage(datapoints: Datapoint[]): number {
    if (datapoints.length === 0) return 0;
    const sum = datapoints.reduce((acc, dp) => acc + (dp.Average || 0), 0);
    return sum / datapoints.length;
}

/**
 * Calculate maximum from CloudWatch datapoints
 */
function calculateMaximum(datapoints: Datapoint[]): number {
    if (datapoints.length === 0) return 0;
    return Math.max(...datapoints.map(dp => dp.Maximum || 0));
}

/**
 * Analyze a single Direct Connect connection
 */
async function analyzeConnection(connection: Connection): Promise<OptimizationRecommendation[]> {
    if (!connection.connectionId || !connection.connectionName) return [];

    const recommendations: OptimizationRecommendation[] = [];
    const connectionId = connection.connectionId;
    const connectionName = connection.connectionName;
    const bandwidth = connection.bandwidth || 'unknown';
    const connectionState = connection.connectionState;

    // Skip connections that are not available
    if (connectionState !== 'available') {
        logger.info(`Skipping connection ${connectionId} in state: ${connectionState}`);
        return [];
    }

    // Get tags
    const tags: Record<string, string> = {};
    if (connection.tags) {
        for (const tag of connection.tags) {
            if (tag.key && tag.value) {
                tags[tag.key] = tag.value;
            }
        }
    }

    // Check for exclusion tags
    if (isExcluded(tags)) {
        return [];
    }

    // Get metrics for the connection
    const metrics = await getDirectConnectMetrics(connectionId, THRESHOLDS.LOW_TRAFFIC_DAYS);

    // If no metrics available, log and skip detailed analysis
    if (metrics.dataPointsCount === 0) {
        logger.warn(`No CloudWatch metrics available for connection ${connectionId}`);
    }

    // Analyze port utilization
    const portUtilizationRecs = await analyzePortUtilization(
        connection,
        metrics,
        tags
    );
    recommendations.push(...portUtilizationRecs);

    // Analyze virtual interfaces
    const vifs = await getVirtualInterfaces(connectionId);
    const vifRecs = await analyzeVirtualInterfaces(connection, vifs, tags);
    recommendations.push(...vifRecs);

    // Analyze data transfer costs
    const dataTransferRecs = await analyzeDataTransferCosts(connection, metrics, tags);
    recommendations.push(...dataTransferRecs);

    // Check for connection errors
    if (metrics.errorCount > 1000) {
        recommendations.push({
            resourceId: connectionName,
            resourceType: 'DIRECT_CONNECT',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0,
            confidence: 'MEDIUM',
            reasoning: `Connection has ${metrics.errorCount} errors over the last ${THRESHOLDS.LOW_TRAFFIC_DAYS} days. Review connection health and consider investigating physical layer issues.`,
            autoExecutable: false,
            currentConfiguration: {
                connectionId,
                bandwidth,
                errorCount: metrics.errorCount,
                analysisWindow: `${THRESHOLDS.LOW_TRAFFIC_DAYS} days`,
            },
            recommendedConfiguration: {
                action: 'Investigate connection errors',
                suggestion: 'Check physical layer, cross-connect, or hardware issues',
            },
            tags,
        });
    }

    return recommendations;
}

/**
 * Analyze port utilization and recommend right-sizing
 */
async function analyzePortUtilization(
    connection: Connection,
    metrics: ConnectionMetrics,
    tags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
    if (!connection.connectionId || !connection.connectionName) return [];

    const recommendations: OptimizationRecommendation[] = [];
    const connectionId = connection.connectionId;
    const connectionName = connection.connectionName;
    const bandwidth = connection.bandwidth || 'unknown';

    // Calculate utilization percentages
    const avgEgressUtil = calculatePortUtilization(metrics.avgBpsEgress, bandwidth);
    const avgIngressUtil = calculatePortUtilization(metrics.avgBpsIngress, bandwidth);
    const maxEgressUtil = calculatePortUtilization(metrics.maxBpsEgress, bandwidth);
    const maxIngressUtil = calculatePortUtilization(metrics.maxBpsIngress, bandwidth);
    const avgUtilization = Math.max(avgEgressUtil, avgIngressUtil);
    const maxUtilization = Math.max(maxEgressUtil, maxIngressUtil);

    const currentMonthlyCost = DIRECT_CONNECT_PRICING.PORT_MONTHLY[bandwidth] || 0;

    // Check for very low utilization - consider terminating
    if (avgUtilization < THRESHOLDS.VERY_LOW_UTILIZATION * 100 && metrics.dataPointsCount > 0) {
        recommendations.push({
            resourceId: connectionName,
            resourceType: 'DIRECT_CONNECT',
            actionType: 'TERMINATE',
            estimatedMonthlySavings: currentMonthlyCost,
            confidence: 'HIGH',
            reasoning: `Connection has very low utilization (${avgUtilization.toFixed(2)}% average) over the last ${THRESHOLDS.LOW_TRAFFIC_DAYS} days. Consider terminating if not needed.`,
            autoExecutable: false,
            currentConfiguration: {
                connectionId,
                bandwidth,
                avgUtilization: `${avgUtilization.toFixed(2)}%`,
                maxUtilization: `${maxUtilization.toFixed(2)}%`,
                monthlyCost: currentMonthlyCost,
                dataTransferGB: metrics.totalDataTransferGB.toFixed(2),
            },
            recommendedConfiguration: {
                action: 'Delete connection',
                alternativeSolution: 'Consider VPN Gateway or AWS Site-to-Site VPN',
            },
            tags,
        });
    }
    // Check for low utilization - consider downsizing
    else if (avgUtilization < THRESHOLDS.LOW_UTILIZATION * 100 && maxUtilization < 50 && metrics.dataPointsCount > 0) {
        // Determine if we can downsize
        const lowerBandwidth = getSmallerPortSize(bandwidth);
        if (lowerBandwidth) {
            const lowerMonthlyCost = DIRECT_CONNECT_PRICING.PORT_MONTHLY[lowerBandwidth] || 0;
            const potentialSavings = currentMonthlyCost - lowerMonthlyCost;

            // Check if max utilization would fit in lower bandwidth
            const lowerCapacity = PORT_CAPACITY_BPS[lowerBandwidth]!;
            const wouldFitInLower = metrics.maxBpsEgress < lowerCapacity * 0.8 &&
                metrics.maxBpsIngress < lowerCapacity * 0.8;

            if (wouldFitInLower && potentialSavings > 0) {
                recommendations.push({
                    resourceId: connectionName,
                    resourceType: 'DIRECT_CONNECT',
                    actionType: 'RESIZE',
                    estimatedMonthlySavings: potentialSavings,
                    confidence: 'MEDIUM',
                    reasoning: `Connection is underutilized (${avgUtilization.toFixed(2)}% average, ${maxUtilization.toFixed(2)}% peak). Downgrading from ${bandwidth} to ${lowerBandwidth} would save $${potentialSavings.toFixed(2)}/month.`,
                    autoExecutable: false,
                    currentConfiguration: {
                        connectionId,
                        bandwidth,
                        avgUtilization: `${avgUtilization.toFixed(2)}%`,
                        maxUtilization: `${maxUtilization.toFixed(2)}%`,
                        monthlyCost: currentMonthlyCost,
                    },
                    recommendedConfiguration: {
                        bandwidth: lowerBandwidth,
                        monthlyCost: lowerMonthlyCost,
                        projectedUtilization: `${(maxUtilization * (PORT_CAPACITY_BPS[bandwidth]! / lowerCapacity)).toFixed(2)}%`,
                    },
                    tags,
                });
            }
        }
    }
    // Check for high utilization - consider upsizing
    else if (maxUtilization > THRESHOLDS.HIGH_UTILIZATION * 100 && metrics.dataPointsCount > 0) {
        const higherBandwidth = getLargerPortSize(bandwidth);
        if (higherBandwidth) {
            const higherMonthlyCost = DIRECT_CONNECT_PRICING.PORT_MONTHLY[higherBandwidth] || 0;
            const additionalCost = higherMonthlyCost - currentMonthlyCost;

            recommendations.push({
                resourceId: connectionName,
                resourceType: 'DIRECT_CONNECT',
                actionType: 'SCALE',
                estimatedMonthlySavings: -additionalCost, // Negative because it's a cost increase
                confidence: 'HIGH',
                reasoning: `Connection is highly utilized (${maxUtilization.toFixed(2)}% peak) over the last ${THRESHOLDS.HIGH_TRAFFIC_DAYS} days. Consider upgrading from ${bandwidth} to ${higherBandwidth} to prevent performance issues. Additional cost: $${additionalCost.toFixed(2)}/month.`,
                autoExecutable: false,
                currentConfiguration: {
                    connectionId,
                    bandwidth,
                    avgUtilization: `${avgUtilization.toFixed(2)}%`,
                    maxUtilization: `${maxUtilization.toFixed(2)}%`,
                    monthlyCost: currentMonthlyCost,
                },
                recommendedConfiguration: {
                    bandwidth: higherBandwidth,
                    monthlyCost: higherMonthlyCost,
                    projectedUtilization: `${(maxUtilization * (PORT_CAPACITY_BPS[bandwidth]! / PORT_CAPACITY_BPS[higherBandwidth]!)).toFixed(2)}%`,
                },
                tags,
            });
        }
    }

    return recommendations;
}

/**
 * Analyze virtual interfaces for optimization opportunities
 */
async function analyzeVirtualInterfaces(
    connection: Connection,
    vifs: VirtualInterface[],
    tags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
    if (!connection.connectionId || !connection.connectionName) return [];

    const recommendations: OptimizationRecommendation[] = [];
    const connectionName = connection.connectionName;

    // Check for unused VIFs
    const unusedVifs: VirtualInterface[] = [];
    for (const vif of vifs) {
        if (vif.virtualInterfaceState === 'down' || vif.virtualInterfaceState === 'pending') {
            unusedVifs.push(vif);
        }
    }

    if (unusedVifs.length > 0) {
        recommendations.push({
            resourceId: connectionName,
            resourceType: 'DIRECT_CONNECT',
            actionType: 'MODIFY',
            estimatedMonthlySavings: 0, // VIFs don't have direct cost but simplify management
            confidence: 'MEDIUM',
            reasoning: `Connection has ${unusedVifs.length} virtual interface(s) in down or pending state. Consider removing unused VIFs to simplify management.`,
            autoExecutable: false,
            currentConfiguration: {
                totalVifs: vifs.length,
                unusedVifs: unusedVifs.length,
                unusedVifIds: unusedVifs.map(v => v.virtualInterfaceId).filter(Boolean),
            },
            recommendedConfiguration: {
                action: 'Remove unused virtual interfaces',
                vifIds: unusedVifs.map(v => ({
                    id: v.virtualInterfaceId,
                    name: v.virtualInterfaceName,
                    state: v.virtualInterfaceState,
                })),
            },
            tags,
        });
    }

    // Check for duplicate VIFs to same destination
    const vifsByDestination = new Map<string, VirtualInterface[]>();
    for (const vif of vifs) {
        if (vif.virtualInterfaceState === 'available') {
            const key = `${vif.virtualGatewayId || ''}-${vif.directConnectGatewayId || ''}`;
            if (!vifsByDestination.has(key)) {
                vifsByDestination.set(key, []);
            }
            vifsByDestination.get(key)!.push(vif);
        }
    }

    for (const [destination, destVifs] of vifsByDestination.entries()) {
        if (destVifs.length > 1 && destination !== '-') {
            recommendations.push({
                resourceId: connectionName,
                resourceType: 'DIRECT_CONNECT',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `Connection has ${destVifs.length} virtual interfaces to the same destination. Review if consolidation is possible.`,
                autoExecutable: false,
                currentConfiguration: {
                    duplicateVifCount: destVifs.length,
                    vifIds: destVifs.map(v => v.virtualInterfaceId).filter(Boolean),
                },
                recommendedConfiguration: {
                    action: 'Review and consolidate virtual interfaces',
                    suggestion: 'Multiple VIFs to same destination may be intentional for redundancy',
                },
                tags,
            });
        }
    }

    return recommendations;
}

/**
 * Analyze data transfer costs and compare with VPN
 */
async function analyzeDataTransferCosts(
    connection: Connection,
    metrics: ConnectionMetrics,
    tags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
    if (!connection.connectionId || !connection.connectionName) return [];

    const recommendations: OptimizationRecommendation[] = [];
    const connectionName = connection.connectionName;
    const bandwidth = connection.bandwidth || 'unknown';

    // Calculate monthly data transfer (extrapolate from analysis period)
    const analysisWindowDays = THRESHOLDS.LOW_TRAFFIC_DAYS;
    const monthlyDataTransferGB = (metrics.totalDataTransferGB / analysisWindowDays) * 30.4;

    // Calculate costs
    const dxMonthlyCost = calculateDirectConnectCost(bandwidth, monthlyDataTransferGB);
    const vpnMonthlyCost = DIRECT_CONNECT_PRICING.VPN_MONTHLY +
        (monthlyDataTransferGB * 0.05); // VPN data processing costs

    // Compare with VPN for low volume connections
    if (monthlyDataTransferGB < THRESHOLDS.LOW_DATA_VOLUME_TB * 1024) {
        const potentialSavings = dxMonthlyCost - vpnMonthlyCost;

        if (potentialSavings > 0) {
            recommendations.push({
                resourceId: connectionName,
                resourceType: 'DIRECT_CONNECT',
                actionType: 'MODIFY',
                estimatedMonthlySavings: potentialSavings,
                confidence: 'MEDIUM',
                reasoning: `Low data volume (${monthlyDataTransferGB.toFixed(2)} GB/month). VPN Gateway ($${vpnMonthlyCost.toFixed(2)}/month) would be more cost-effective than Direct Connect ($${dxMonthlyCost.toFixed(2)}/month), saving $${potentialSavings.toFixed(2)}/month.`,
                autoExecutable: false,
                currentConfiguration: {
                    solution: 'Direct Connect',
                    bandwidth,
                    monthlyDataTransferGB: monthlyDataTransferGB.toFixed(2),
                    monthlyCost: dxMonthlyCost.toFixed(2),
                },
                recommendedConfiguration: {
                    solution: 'AWS Site-to-Site VPN',
                    monthlyCost: vpnMonthlyCost.toFixed(2),
                    note: 'VPN provides up to 1.25 Gbps per tunnel, consider if latency requirements allow',
                },
                tags,
            });
        }
    }

    return recommendations;
}

/**
 * Analyze redundancy configuration across all connections
 */
async function analyzeRedundancySetup(connections: Connection[]): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    // Group connections by location
    const locationGroups = new Map<string, Connection[]>();
    for (const conn of connections) {
        if (conn.connectionState === 'available' && conn.location) {
            if (!locationGroups.has(conn.location)) {
                locationGroups.set(conn.location, []);
            }
            locationGroups.get(conn.location)!.push(conn);
        }
    }

    // Analyze each location
    for (const [location, conns] of locationGroups.entries()) {
        const tags: Record<string, string> = {};
        if (conns[0]!.tags) {
            for (const tag of conns[0]!.tags) {
                if (tag.key && tag.value) {
                    tags[tag.key] = tag.value;
                }
            }
        }

        // Single connection without redundancy
        if (conns.length === 1) {
            const conn = conns[0]!;
            recommendations.push({
                resourceId: conn.connectionName || conn.connectionId || '',
                resourceType: 'DIRECT_CONNECT',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `Single Direct Connect connection at location ${location} without redundancy. Consider adding a redundant connection for high availability.`,
                autoExecutable: false,
                currentConfiguration: {
                    location,
                    connectionCount: 1,
                    bandwidth: conn.bandwidth,
                    connectionId: conn.connectionId,
                },
                recommendedConfiguration: {
                    action: 'Add redundant connection',
                    suggestion: 'Deploy second connection for HA, consider different service provider',
                    additionalMonthlyCost: DIRECT_CONNECT_PRICING.PORT_MONTHLY[conn.bandwidth || ''] || 0,
                },
                tags,
            });
        }
        // Excessive redundancy (more than 3 connections)
        else if (conns.length > 3) {
            const totalMonthlyCost = conns.reduce((sum, conn) => {
                return sum + (DIRECT_CONNECT_PRICING.PORT_MONTHLY[conn.bandwidth || ''] || 0);
            }, 0);

            recommendations.push({
                resourceId: `${location}-excessive-redundancy`,
                resourceType: 'DIRECT_CONNECT',
                actionType: 'MODIFY',
                estimatedMonthlySavings: 0,
                confidence: 'LOW',
                reasoning: `Location ${location} has ${conns.length} connections. Consider if this level of redundancy is necessary. Typical HA setup uses 2 connections.`,
                autoExecutable: false,
                currentConfiguration: {
                    location,
                    connectionCount: conns.length,
                    connections: conns.map(c => ({
                        id: c.connectionId,
                        name: c.connectionName,
                        bandwidth: c.bandwidth,
                    })),
                    totalMonthlyCost,
                },
                recommendedConfiguration: {
                    action: 'Review redundancy requirements',
                    suggestion: 'Consider consolidating to 2 connections if appropriate',
                },
                tags,
            });
        }
    }

    return recommendations;
}

/**
 * Get the next smaller port size
 */
function getSmallerPortSize(currentSize: string): string | null {
    const sizes = ['100Gbps', '10Gbps', '1Gbps'];
    const currentIndex = sizes.indexOf(currentSize);
    if (currentIndex > 0 && currentIndex < sizes.length) {
        return sizes[currentIndex + 1]!;
    }
    return null;
}

/**
 * Get the next larger port size
 */
function getLargerPortSize(currentSize: string): string | null {
    const sizes = ['1Gbps', '10Gbps', '100Gbps'];
    const currentIndex = sizes.indexOf(currentSize);
    if (currentIndex >= 0 && currentIndex < sizes.length - 1) {
        return sizes[currentIndex + 1]!;
    }
    return null;
}
