/**
 * Route53 Analyzer
 * 
 * Analyzes Route 53 for cost optimization opportunities including:
 * - Hosted zones (empty, unused, duplicate)
 * - Health checks (orphaned, redundant)
 * - Query costs and patterns
 * - Record set optimization (CNAME vs Alias)
 */

import {
    Route53Client,
    ListHostedZonesCommand,
    ListResourceRecordSetsCommand,
    ListHealthChecksCommand,
    GetHealthCheckCommand,
    type HostedZone,
    type HealthCheck,
    type ResourceRecordSet,
} from '@aws-sdk/client-route-53';
import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
    type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { getConfig } from '../../config.js';
import { globalClient } from '../../aws/scan-scope.js';

const route53Client = globalClient(Route53Client); // Route 53 is global
const cloudwatchClient = globalClient(CloudWatchClient); // Route53 metrics in us-east-1

// Route53 Pricing (US-based, consistent globally)
const ROUTE53_PRICING = {
    HOSTED_ZONE_MONTHLY: 0.50, // $0.50 per hosted zone per month
    HEALTH_CHECK_BASIC_MONTHLY: 0.50, // $0.50 per health check (AWS endpoint)
    HEALTH_CHECK_HTTPS_MONTHLY: 0.75, // $0.75 per health check with HTTPS
    HEALTH_CHECK_CALCULATED_MONTHLY: 2.00, // $2.00 per calculated health check
    QUERIES_PER_MILLION: {
        FIRST_BILLION: 0.40, // $0.40 per million for first 1 billion queries/month
        OVER_BILLION: 0.20, // $0.20 per million for over 1 billion queries/month
    },
    TRAFFIC_FLOW_POLICY_MONTHLY: 50.00, // $50.00 per policy record per month
    ALIAS_RECORD_COST: 0, // Alias records are free for AWS resources
    GEOPROXIMITY_BIAS_COST: 0.70, // $0.70 per million queries for geoproximity routing with bias
};

// Optimization thresholds
const OPTIMIZATION_THRESHOLDS = {
    MIN_RECORDS_FOR_ACTIVE_ZONE: 3, // Zones with <= 2 records (NS + SOA) are considered empty
    HIGH_QUERY_VOLUME_MILLION: 100, // Consider CloudFront if > 100M queries/month
    ZERO_QUERIES_DAYS: 30, // Flag zone if no queries for 30 days
    HIGH_HEALTH_CHECK_COUNT: 20, // Review if more than 20 health checks
    STALE_RECORD_DAYS: 90, // Consider record stale if not queried in 90 days
};

/**
 * Main analyzer function for Route53
 */
export async function analyzeRoute53(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Route 53 analysis...');

    try {
        const [
            hostedZoneRecommendations,
            healthCheckRecommendations,
            queryCostRecommendations,
            recordSetRecommendations,
        ] = await Promise.all([
            analyzeHostedZones(),
            analyzeHealthChecks(),
            analyzeQueryCosts(),
            analyzeRecordSets(),
        ]);

        const allRecommendations = [
            ...hostedZoneRecommendations,
            ...healthCheckRecommendations,
            ...queryCostRecommendations,
            ...recordSetRecommendations,
        ];

        logger.info(`Generated ${allRecommendations.length} Route 53 optimization recommendations`);
        return allRecommendations;

    } catch (error) {
        logger.error('Route 53 analysis failed:', error);
        return [];
    }
}

/**
 * Analyze hosted zones for optimization opportunities
 */
async function analyzeHostedZones(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const zones = await getAllHostedZones();
        logger.info(`Found ${zones.length} Route 53 hosted zones`);

        // Track zone names to detect duplicates
        const zoneNameMap = new Map<string, HostedZone[]>();

        for (const zone of zones) {
            if (!zone.Id || !zone.Name) continue;

            // Track zone names for duplicate detection
            const zoneName = zone.Name.toLowerCase();
            if (!zoneNameMap.has(zoneName)) {
                zoneNameMap.set(zoneName, []);
            }
            zoneNameMap.get(zoneName)!.push(zone);

            try {
                // Get record sets for this zone
                const recordSets = await getRecordSetsForZone(zone.Id);
                const recordCount = recordSets.length;

                // Check for empty or minimal zones
                if (recordCount <= OPTIMIZATION_THRESHOLDS.MIN_RECORDS_FOR_ACTIVE_ZONE) {
                    // Check query metrics to confirm it's unused
                    const queryCount = await getZoneQueryCount(zone.Id, OPTIMIZATION_THRESHOLDS.ZERO_QUERIES_DAYS);
                    
                    if (queryCount === 0) {
                        recommendations.push({
                            resourceId: zone.Id,
                            resourceType: 'ROUTE53',
                            actionType: 'TERMINATE',
                            estimatedMonthlySavings: ROUTE53_PRICING.HOSTED_ZONE_MONTHLY,
                            confidence: 'high',
                            reasoning: `Hosted zone "${zone.Name}" has only ${recordCount} records (likely just NS and SOA) with zero queries in ${OPTIMIZATION_THRESHOLDS.ZERO_QUERIES_DAYS} days. Consider deleting if no longer needed.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                recordCount,
                                queryCount,
                                privateZone: zone.Config?.PrivateZone || false,
                            },
                            recommendedConfiguration: {
                                action: 'Delete hosted zone',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                            },
                        });
                    } else if (queryCount < 100) {
                        // Low usage zone
                        recommendations.push({
                            resourceId: zone.Id,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings: ROUTE53_PRICING.HOSTED_ZONE_MONTHLY,
                            confidence: 'medium',
                            reasoning: `Hosted zone "${zone.Name}" has minimal records (${recordCount}) and low query volume (${queryCount} queries in 30 days). Review if zone is still needed.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                recordCount,
                                queryCount,
                            },
                            recommendedConfiguration: {
                                action: 'Review and consider consolidation or deletion',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                            },
                        });
                    }
                }

                // Check for zones with no queries despite having records
                if (recordCount > OPTIMIZATION_THRESHOLDS.MIN_RECORDS_FOR_ACTIVE_ZONE) {
                    const queryCount = await getZoneQueryCount(zone.Id, OPTIMIZATION_THRESHOLDS.ZERO_QUERIES_DAYS);
                    if (queryCount === 0) {
                        recommendations.push({
                            resourceId: zone.Id,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings: ROUTE53_PRICING.HOSTED_ZONE_MONTHLY,
                            confidence: 'medium',
                            reasoning: `Hosted zone "${zone.Name}" has ${recordCount} DNS records but received zero queries in ${OPTIMIZATION_THRESHOLDS.ZERO_QUERIES_DAYS} days. Verify if zone is actively used.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                recordCount,
                                queryCount: 0,
                            },
                            recommendedConfiguration: {
                                action: 'Investigate and potentially delete if unused',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                            },
                        });
                    }
                }

            } catch (error) {
                logger.error(`Error analyzing hosted zone ${zone.Id}:`, error);
            }
        }

        // Check for duplicate zones
        for (const [zoneName, duplicateZones] of zoneNameMap.entries()) {
            if (duplicateZones.length > 1) {
                const privateZones = duplicateZones.filter(z => z.Config?.PrivateZone);
                const publicZones = duplicateZones.filter(z => !z.Config?.PrivateZone);

                // Flag if there are multiple public zones with the same name
                if (publicZones.length > 1) {
                    const zoneIds = publicZones.map(z => z.Id).join(', ');
                    recommendations.push({
                        resourceId: publicZones[0]!.Id!,
                        resourceType: 'ROUTE53',
                        actionType: 'MODIFY',
                        estimatedMonthlySavings: ROUTE53_PRICING.HOSTED_ZONE_MONTHLY * (publicZones.length - 1),
                        confidence: 'low',
                        reasoning: `Multiple public hosted zones found for domain "${zoneName}" (${publicZones.length} zones). This may indicate duplicate zones that can be consolidated. Zone IDs: ${zoneIds}`,
                        autoExecutable: false,
                        currentConfiguration: {
                            zoneName,
                            duplicateCount: publicZones.length,
                            zoneIds: publicZones.map(z => z.Id),
                        },
                        recommendedConfiguration: {
                            action: 'Review and consolidate duplicate zones',
                        },
                        tags: {
                            zoneName,
                            duplicateZones: 'true',
                        },
                    });
                }
            }
        }

    } catch (error) {
        logger.error('Hosted zone analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze health checks for optimization opportunities
 */
async function analyzeHealthChecks(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const healthChecks = await getAllHealthChecks();
        logger.info(`Found ${healthChecks.length} Route 53 health checks`);

        if (healthChecks.length === 0) {
            return recommendations;
        }

        // Get all record sets across all zones to find health check associations
        const allZones = await getAllHostedZones();
        const healthCheckUsage = new Map<string, { zones: string[], records: string[] }>();

        for (const zone of allZones) {
            if (!zone.Id) continue;
            try {
                const recordSets = await getRecordSetsForZone(zone.Id);
                for (const record of recordSets) {
                    if (record.HealthCheckId) {
                        if (!healthCheckUsage.has(record.HealthCheckId)) {
                            healthCheckUsage.set(record.HealthCheckId, { zones: [], records: [] });
                        }
                        const usage = healthCheckUsage.get(record.HealthCheckId)!;
                        if (!usage.zones.includes(zone.Name || '')) {
                            usage.zones.push(zone.Name || '');
                        }
                        usage.records.push(record.Name || '');
                    }
                }
            } catch (error) {
                logger.warn(`Could not get record sets for zone ${zone.Id}:`, error);
            }
        }

        // Analyze each health check
        for (const healthCheck of healthChecks) {
            if (!healthCheck.Id) continue;

            try {
                const usage = healthCheckUsage.get(healthCheck.Id);
                const isOrphaned = !usage || usage.records.length === 0;

                if (isOrphaned) {
                    // Calculate cost based on health check type
                    let monthlyCost = ROUTE53_PRICING.HEALTH_CHECK_BASIC_MONTHLY;
                    if (healthCheck.HealthCheckConfig?.Type === 'CALCULATED') {
                        monthlyCost = ROUTE53_PRICING.HEALTH_CHECK_CALCULATED_MONTHLY;
                    } else if (healthCheck.HealthCheckConfig?.Type === 'HTTPS' || 
                               healthCheck.HealthCheckConfig?.Type === 'HTTPS_STR_MATCH') {
                        monthlyCost = ROUTE53_PRICING.HEALTH_CHECK_HTTPS_MONTHLY;
                    }

                    recommendations.push({
                        resourceId: healthCheck.Id,
                        resourceType: 'ROUTE53',
                        actionType: 'TERMINATE',
                        estimatedMonthlySavings: monthlyCost,
                        confidence: 'high',
                        reasoning: `Health check is not associated with any DNS records. It may be orphaned and can be deleted to save costs.`,
                        autoExecutable: false,
                        currentConfiguration: {
                            healthCheckId: healthCheck.Id,
                            type: healthCheck.HealthCheckConfig?.Type || 'unknown',
                            resourcePath: healthCheck.HealthCheckConfig?.ResourcePath,
                            fullyQualifiedDomainName: healthCheck.HealthCheckConfig?.FullyQualifiedDomainName,
                        },
                        recommendedConfiguration: {
                            action: 'Delete orphaned health check',
                        },
                        tags: {
                            healthCheckId: healthCheck.Id,
                            orphaned: 'true',
                        },
                    });
                }

            } catch (error) {
                logger.error(`Error analyzing health check ${healthCheck.Id}:`, error);
            }
        }

        // Flag if there are too many health checks
        if (healthChecks.length > OPTIMIZATION_THRESHOLDS.HIGH_HEALTH_CHECK_COUNT) {
            const totalCost = healthChecks.length * ROUTE53_PRICING.HEALTH_CHECK_BASIC_MONTHLY;
            recommendations.push({
                resourceId: 'route53-health-checks',
                resourceType: 'ROUTE53',
                actionType: 'MODIFY',
                estimatedMonthlySavings: totalCost * 0.2, // Assume 20% can be consolidated
                confidence: 'low',
                reasoning: `Account has ${healthChecks.length} health checks, which may indicate opportunities for consolidation. Review for redundant or unnecessary health checks.`,
                autoExecutable: false,
                currentConfiguration: {
                    totalHealthChecks: healthChecks.length,
                    estimatedMonthlyCost: totalCost,
                },
                recommendedConfiguration: {
                    action: 'Review and consolidate health checks where possible',
                },
                tags: {
                    healthCheckCount: healthChecks.length.toString(),
                },
            });
        }

    } catch (error) {
        logger.error('Health check analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze query costs and patterns
 */
async function analyzeQueryCosts(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const zones = await getAllHostedZones();
        
        for (const zone of zones) {
            if (!zone.Id || !zone.Name) continue;

            try {
                // Get query count for the last 30 days
                const queryCount = await getZoneQueryCount(zone.Id, 30);
                
                if (queryCount > 0) {
                    const queryCountMillions = queryCount / 1_000_000;
                    
                    // Calculate query costs
                    let queryCost = 0;
                    if (queryCountMillions <= 1000) { // First 1 billion
                        queryCost = queryCountMillions * ROUTE53_PRICING.QUERIES_PER_MILLION.FIRST_BILLION;
                    } else { // Over 1 billion
                        queryCost = (1000 * ROUTE53_PRICING.QUERIES_PER_MILLION.FIRST_BILLION) +
                                   ((queryCountMillions - 1000) * ROUTE53_PRICING.QUERIES_PER_MILLION.OVER_BILLION);
                    }

                    // Recommend CloudFront for high-traffic domains
                    if (queryCountMillions > OPTIMIZATION_THRESHOLDS.HIGH_QUERY_VOLUME_MILLION) {
                        const potentialSavings = queryCost * 0.4; // Assume 40% query reduction with CloudFront
                        
                        recommendations.push({
                            resourceId: zone.Id,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings: potentialSavings,
                            confidence: 'medium',
                            reasoning: `Domain "${zone.Name}" receives high query volume (${queryCountMillions.toFixed(1)}M queries/month, costing ~$${queryCost.toFixed(2)}/month). Consider using CloudFront distribution to cache content and reduce Route 53 query costs.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                monthlyQueries: queryCount,
                                queryCountMillions: parseFloat(queryCountMillions.toFixed(2)),
                                estimatedMonthlyCost: parseFloat(queryCost.toFixed(2)),
                            },
                            recommendedConfiguration: {
                                action: 'Implement CloudFront distribution',
                                expectedQueryReduction: '40%',
                                expectedSavings: potentialSavings,
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                                highTraffic: 'true',
                            },
                        });
                    }

                    // Recommend query logging for cost analysis if queries are moderate-high
                    if (queryCountMillions > 10 && queryCountMillions <= OPTIMIZATION_THRESHOLDS.HIGH_QUERY_VOLUME_MILLION) {
                        recommendations.push({
                            resourceId: zone.Id,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings: queryCost * 0.1, // Potential 10% savings from optimization
                            confidence: 'low',
                            reasoning: `Domain "${zone.Name}" has moderate query volume (${queryCountMillions.toFixed(1)}M queries/month). Enable Route 53 query logging to CloudWatch to analyze query patterns and optimize DNS configuration.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                monthlyQueries: queryCount,
                                queryCountMillions: parseFloat(queryCountMillions.toFixed(2)),
                            },
                            recommendedConfiguration: {
                                action: 'Enable query logging for analysis',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                            },
                        });
                    }
                }

            } catch (error) {
                logger.error(`Error analyzing query costs for zone ${zone.Id}:`, error);
            }
        }

    } catch (error) {
        logger.error('Query cost analysis failed:', error);
    }

    return recommendations;
}

/**
 * Analyze record sets for optimization opportunities
 */
async function analyzeRecordSets(): Promise<OptimizationRecommendation[]> {
    const recommendations: OptimizationRecommendation[] = [];

    try {
        const zones = await getAllHostedZones();
        
        for (const zone of zones) {
            if (!zone.Id || !zone.Name) continue;

            try {
                const recordSets = await getRecordSetsForZone(zone.Id);
                
                // Track CNAME records that could potentially be Alias records
                const cnameRecords = recordSets.filter(r => r.Type === 'CNAME');
                const aliasRecords = recordSets.filter(r => r.AliasTarget);

                for (const cname of cnameRecords) {
                    if (!cname.Name || !cname.ResourceRecords || cname.ResourceRecords.length === 0) continue;

                    const target = cname.ResourceRecords[0]!.Value;
                    
                    // Check if CNAME points to AWS resources that support Alias records
                    const awsServiceDomains = [
                        '.cloudfront.net',
                        '.elb.amazonaws.com',
                        '.elasticbeanstalk.com',
                        '.s3-website',
                        '.execute-api.amazonaws.com',
                        '.cloudfront.com',
                    ];

                    const pointsToAWSService = awsServiceDomains.some(domain => 
                        target?.toLowerCase().includes(domain)
                    );

                    if (pointsToAWSService) {
                        // Alias records are free for AWS resources, CNAME records incur query charges
                        // Estimate savings based on typical query volume
                        const estimatedMonthlySavings = 0.10; // Conservative estimate

                        recommendations.push({
                            resourceId: `${zone.Id}/${cname.Name}`,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings,
                            confidence: 'high',
                            reasoning: `CNAME record "${cname.Name}" points to AWS service "${target}". Convert to Alias record to eliminate query charges for this record.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                recordName: cname.Name,
                                recordType: 'CNAME',
                                target,
                            },
                            recommendedConfiguration: {
                                recordType: 'A (Alias)',
                                action: 'Convert CNAME to Alias record',
                                benefit: 'No query charges for Alias records to AWS services',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                                recordName: cname.Name,
                            },
                        });
                    }
                }

                // Check for excessively long TTLs that might cause issues
                for (const record of recordSets) {
                    if (record.TTL && record.TTL > 86400 && record.Type !== 'NS' && record.Type !== 'SOA') {
                        // TTL > 24 hours for non-NS/SOA records
                        recommendations.push({
                            resourceId: `${zone.Id}/${record.Name}`,
                            resourceType: 'ROUTE53',
                            actionType: 'MODIFY',
                            estimatedMonthlySavings: 0, // No direct cost savings, but operational improvement
                            confidence: 'low',
                            reasoning: `Record "${record.Name}" (${record.Type}) has a very long TTL (${record.TTL} seconds / ${(record.TTL / 3600).toFixed(1)} hours). This may delay DNS changes. Consider reducing to 3600-14400 seconds for better flexibility.`,
                            autoExecutable: false,
                            currentConfiguration: {
                                zoneName: zone.Name,
                                recordName: record.Name || '',
                                recordType: record.Type,
                                ttl: record.TTL,
                            },
                            recommendedConfiguration: {
                                ttl: 3600,
                                action: 'Reduce TTL for operational flexibility',
                            },
                            tags: {
                                zoneId: zone.Id,
                                zoneName: zone.Name,
                                recordName: record.Name || '',
                            },
                        });
                    }
                }

            } catch (error) {
                logger.error(`Error analyzing record sets for zone ${zone.Id}:`, error);
            }
        }

    } catch (error) {
        logger.error('Record set analysis failed:', error);
    }

    return recommendations;
}

// ==================== Helper Functions ====================

/**
 * Get all Route53 hosted zones
 */
async function getAllHostedZones(): Promise<HostedZone[]> {
    const zones: HostedZone[] = [];
    let marker: string | undefined;

    try {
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
    } catch (error) {
        logger.error('Error listing hosted zones:', error);
        throw error;
    }

    return zones;
}

/**
 * Get all health checks
 */
async function getAllHealthChecks(): Promise<HealthCheck[]> {
    const healthChecks: HealthCheck[] = [];
    let marker: string | undefined;

    try {
        do {
            const command = new ListHealthChecksCommand({ Marker: marker, MaxItems: 100 });
            const response = await route53Client.send(command);

            if (response.HealthChecks) {
                healthChecks.push(...response.HealthChecks);
            }

            marker = response.NextMarker;
        } while (marker);
    } catch (error) {
        logger.error('Error listing health checks:', error);
        // Return empty array if health checks can't be listed (permissions, etc.)
        return [];
    }

    return healthChecks;
}

/**
 * Get all record sets for a hosted zone
 */
async function getRecordSetsForZone(hostedZoneId: string): Promise<ResourceRecordSet[]> {
    const recordSets: ResourceRecordSet[] = [];
    let nextRecordName: string | undefined;
    let nextRecordType: string | undefined;

    try {
        do {
            const command = new ListResourceRecordSetsCommand({
                HostedZoneId: hostedZoneId,
                MaxItems: 100,
                StartRecordName: nextRecordName,
                StartRecordType: nextRecordType as any,
            });
            const response = await route53Client.send(command);

            if (response.ResourceRecordSets) {
                recordSets.push(...response.ResourceRecordSets);
            }

            if (response.IsTruncated) {
                nextRecordName = response.NextRecordName;
                nextRecordType = response.NextRecordType;
            } else {
                break;
            }
        } while (nextRecordName && nextRecordType);
    } catch (error) {
        logger.warn(`Could not get record sets for zone ${hostedZoneId}:`, error);
        return [];
    }

    return recordSets;
}

/**
 * Get query count for a hosted zone from CloudWatch metrics
 */
async function getZoneQueryCount(hostedZoneId: string, days: number): Promise<number> {
    try {
        const endTime = new Date();
        const startTime = new Date(endTime.getTime() - days * 24 * 60 * 60 * 1000);

        // Clean up hosted zone ID (remove /hostedzone/ prefix if present)
        const cleanZoneId = hostedZoneId.replace('/hostedzone/', '');

        const command = new GetMetricStatisticsCommand({
            Namespace: 'AWS/Route53',
            MetricName: 'QueryCount',
            Dimensions: [
                {
                    Name: 'HostedZoneId',
                    Value: cleanZoneId,
                },
            ],
            StartTime: startTime,
            EndTime: endTime,
            Period: 86400, // Daily
            Statistics: ['Sum'],
        });

        const response = await cloudwatchClient.send(command);
        const totalQueries = (response.Datapoints || []).reduce(
            (sum, dp) => sum + (dp.Sum || 0),
            0
        );

        return Math.round(totalQueries);
    } catch (error) {
        // CloudWatch metrics might not be available for all zones
        logger.warn(`Could not get query metrics for zone ${hostedZoneId}:`, error);
        return -1; // Return -1 to indicate metrics unavailable (don't assume zero)
    }
}
