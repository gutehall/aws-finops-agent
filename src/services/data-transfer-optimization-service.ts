/**
 * Data Transfer Optimization Service
 *
 * Aggregates data transfer costs from Cost Explorer (by USAGE_TYPE_GROUP and REGION)
 * across all services. Data transfer in AWS is not a separate service—it appears
 * under each service (EC2, S3, CloudFront, etc.) with usage types like
 * "DataTransfer-Out-Bytes", "Region to Region (Out)", "Inter-Availability Zone".
 */

import {
    CostExplorerClient,
    GetCostAndUsageCommand,
    type GetCostAndUsageCommandInput,
    type GetCostAndUsageCommandOutput,
} from '@aws-sdk/client-cost-explorer';
import { globalClient } from '../aws/scan-scope.js';

/**
 * Cost Explorer for the profile's own account only; the scan never assumes
 * roles into other accounts.
 */
class SingleAccountCostExplorer {
    private readonly client = globalClient(CostExplorerClient);

    async getCostAndUsage(input: GetCostAndUsageCommandInput): Promise<GetCostAndUsageCommandOutput[]> {
        const result = await this.client.send(new GetCostAndUsageCommand(input));
        return [Object.assign(result, { accountId: 'current' })];
    }
}

export interface DataTransferCostBreakdown {
    total: number;
    byUsageTypeGroup: Record<string, number>;
    crossRegionCost: number;
    interAZCost: number;
    internetOutCost: number;
    s3EgressCost: number;
    cloudFrontOriginCost: number;
    natCost: number;
    otherDataTransferCost: number;
    byRegion: Record<string, number>;
}

export interface DataTransferCostResponse {
    breakdown: DataTransferCostBreakdown;
    accountId?: string;
    timePeriod: { start: string; end: string };
}

/** Keywords that indicate data transfer usage in Cost Explorer USAGE_TYPE_GROUP. */
const DATA_TRANSFER_KEYWORDS = [
    'data transfer',
    'datatransfer',
    'data-transfer',
    'region to region',
    'region-to-region',
    'inter-availability zone',
    'inter-az',
    'interavailability',
    'internet out',
    'internet (out)',
    'bytes out',
    'egress',
    'nat gateway',
    'natgateway',
    'cloudfront',
    'origin',
    'transfer out',
    'transfer in',
    'availability zone',
    'data out',
    'data in',
];

function isDataTransferUsageType(key: string): boolean {
    if (!key || typeof key !== 'string') return false;
    const lower = key.toLowerCase();
    if (DATA_TRANSFER_KEYWORDS.some((k) => lower.includes(k))) return true;
    // Broader fallback: single words that commonly appear in data transfer usage types
    return (
        lower.includes('transfer') ||
        lower.includes('bytes') ||
        (lower.includes('data') && (lower.includes('out') || lower.includes('in'))) ||
        lower.includes('region') ||
        lower.includes('zone') ||
        lower.includes('internet') ||
        lower.includes('nat') ||
        lower.includes('cloudfront') ||
        lower.includes('egress')
    );
}

function categorizeUsageType(
    key: string,
): 'crossRegion' | 'interAZ' | 'internetOut' | 's3Egress' | 'cloudFrontOrigin' | 'nat' | 'other' {
    const lower = key.toLowerCase();
    if (
        lower.includes('region to region') ||
        lower.includes('region-to-region') ||
        lower.includes('cross-region')
    )
        return 'crossRegion';
    if (
        lower.includes('inter-availability') ||
        lower.includes('inter-az') ||
        lower.includes('interavailability')
    )
        return 'interAZ';
    if (
        lower.includes('internet out') ||
        lower.includes('internet-out') ||
        lower.includes('bytes out')
    )
        return 'internetOut';
    if (lower.includes('s3') && (lower.includes('transfer') || lower.includes('egress')))
        return 's3Egress';
    if (
        lower.includes('cloudfront') &&
        (lower.includes('origin') || lower.includes('fetch'))
    )
        return 'cloudFrontOrigin';
    if (lower.includes('nat') || lower.includes('natgateway')) return 'nat';
    return 'other';
}

function getLastMonthTimePeriod(): { start: string; end: string } {
    const now = new Date();
    const year = now.getUTCFullYear();
    const month = now.getUTCMonth();
    const startDate =
        month === 0
            ? new Date(Date.UTC(year - 1, 11, 1))
            : new Date(Date.UTC(year, month - 1, 1));
    const endDate = new Date(Date.UTC(year, month, 1));
    const format = (d: Date) => d.toISOString().slice(0, 10);
    return { start: format(startDate), end: format(endDate) };
}

export interface DataTransferOptimizationServiceParams {
    region?: string;
}

export class DataTransferOptimizationService {
    private readonly costExplorer: SingleAccountCostExplorer;

    constructor(_params: DataTransferOptimizationServiceParams = {}) {
        this.costExplorer = new SingleAccountCostExplorer();
    }

    /**
     * Get data transfer cost breakdown for last full month.
     * If accountId is provided, returns data for that account only; otherwise aggregates all configured accounts.
     */
    async getDataTransferCostBreakdown(
        accountId?: string,
    ): Promise<DataTransferCostResponse> {
        const { start, end } = getLastMonthTimePeriod();

        // Query all services; data transfer appears under multiple services (S3, EC2, CloudFront, etc.)
        const inputByUsageType: GetCostAndUsageCommandInput = {
            TimePeriod: { Start: start, End: end },
            Granularity: 'MONTHLY',
            Metrics: ['UnblendedCost'],
            GroupBy: [{ Type: 'DIMENSION', Key: 'USAGE_TYPE_GROUP' }],
        };

        const inputByRegion: GetCostAndUsageCommandInput = {
            TimePeriod: { Start: start, End: end },
            Granularity: 'MONTHLY',
            Metrics: ['UnblendedCost'],
            GroupBy: [
                { Type: 'DIMENSION', Key: 'REGION' },
                { Type: 'DIMENSION', Key: 'USAGE_TYPE_GROUP' },
            ],
        };

        const [resultsByUsageType, resultsByRegion] = await Promise.all([
            this.costExplorer.getCostAndUsage(inputByUsageType),
            this.costExplorer.getCostAndUsage(inputByRegion),
        ]);

        const resultsToUse =
            accountId !== undefined
                ? resultsByUsageType.filter((r) => {
                    const id = (r as any).accountId;
                    return id === accountId || (accountId === 'self' && id === 'current');
                })
                : resultsByUsageType;

        const resultsByRegionToUse =
            accountId !== undefined
                ? resultsByRegion.filter((r) => {
                    const id = (r as any).accountId;
                    return id === accountId || (accountId === 'self' && id === 'current');
                })
                : resultsByRegion;

        const breakdown = this.aggregateBreakdown(
            resultsToUse,
            resultsByRegionToUse,
        );

        return {
            breakdown,
            accountId: accountId ?? (resultsToUse.length === 1 ? (resultsToUse[0] as any).accountId : undefined),
            timePeriod: { start, end },
        };
    }

    private aggregateBreakdown(
        resultsByUsageType: any[],
        resultsByRegion: any[],
    ): DataTransferCostBreakdown {
        const byUsageTypeGroup: Record<string, number> = {};
        let crossRegionCost = 0;
        let interAZCost = 0;
        let internetOutCost = 0;
        let s3EgressCost = 0;
        let cloudFrontOriginCost = 0;
        let natCost = 0;
        let otherDataTransferCost = 0;
        const byRegion: Record<string, number> = {};

        for (const result of resultsByUsageType) {
            const groups = result.ResultsByTime?.[0]?.Groups ?? [];
            for (const group of groups) {
                const key = group.Keys?.[0] ?? '';
                const amount =
                    parseFloat(group.Metrics?.UnblendedCost?.Amount ?? '0') || 0;
                if (amount <= 0) continue;
                const lower = key.toLowerCase();
                const isDataTransfer =
                    isDataTransferUsageType(key) ||
                    lower.includes('transfer') ||
                    lower.includes('bytes') ||
                    lower.includes('data');
                if (!isDataTransfer) continue;
                byUsageTypeGroup[key] = (byUsageTypeGroup[key] ?? 0) + amount;
                const cat = categorizeUsageType(key);
                if (cat === 'crossRegion') crossRegionCost += amount;
                else if (cat === 'interAZ') interAZCost += amount;
                else if (cat === 'internetOut') internetOutCost += amount;
                else if (cat === 's3Egress') s3EgressCost += amount;
                else if (cat === 'cloudFrontOrigin') cloudFrontOriginCost += amount;
                else if (cat === 'nat') natCost += amount;
                else otherDataTransferCost += amount;
            }
        }

        for (const result of resultsByRegion) {
            const groups = result.ResultsByTime?.[0]?.Groups ?? [];
            for (const group of groups) {
                const region = group.Keys?.[0] ?? '';
                const usageTypeKey = group.Keys?.[1] ?? '';
                const amount =
                    parseFloat(group.Metrics?.UnblendedCost?.Amount ?? '0') || 0;
                if (region && amount > 0) {
                    if (usageTypeKey && isDataTransferUsageType(usageTypeKey)) {
                        byRegion[region] = (byRegion[region] ?? 0) + amount;
                    } else if (!usageTypeKey) {
                        byRegion[region] = (byRegion[region] ?? 0) + amount;
                    }
                }
            }
        }

        const total =
            crossRegionCost +
            interAZCost +
            internetOutCost +
            s3EgressCost +
            cloudFrontOriginCost +
            natCost +
            otherDataTransferCost;

        return {
            total,
            byUsageTypeGroup,
            crossRegionCost,
            interAZCost,
            internetOutCost,
            s3EgressCost,
            cloudFrontOriginCost,
            natCost,
            otherDataTransferCost,
            byRegion,
        };
    }

    /**
     * Thin wrapper: cross-region transfer cost for last month (single account or aggregated).
     */
    async getCrossRegionTransferCost(accountId?: string): Promise<number> {
        const { breakdown } = await this.getDataTransferCostBreakdown(accountId);
        return breakdown.crossRegionCost;
    }

    /**
     * Thin wrapper: inter-AZ transfer cost for last month.
     */
    async getInterAZTransferCost(accountId?: string): Promise<number> {
        const { breakdown } = await this.getDataTransferCostBreakdown(accountId);
        return breakdown.interAZCost;
    }
}
