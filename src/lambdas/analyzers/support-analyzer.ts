/**
 * AWS Support Plan Analyzer
 *
 * Analyzes the AWS Support plan in use, calculates actual monthly spend via
 * Cost Explorer, simulates downgrade costs, checks utilization (cases opened,
 * Trusted Advisor usage, severity levels), and generates a concrete
 * recommendation when a downgrade is viable.
 */

import {
    SupportClient,
    DescribeSeverityLevelsCommand,
    DescribeTrustedAdvisorChecksCommand,
    DescribeCasesCommand,
} from '@aws-sdk/client-support';
import {
    CostExplorerClient,
    GetCostAndUsageCommand,
} from '@aws-sdk/client-cost-explorer';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { globalClient } from '../../aws/scan-scope.js';

// Support API is a global service — must use us-east-1
const supportClient = globalClient(SupportClient);
const ceClient = globalClient(CostExplorerClient);

type SupportPlan = 'ENTERPRISE' | 'ENTERPRISE_ON_RAMP' | 'BUSINESS' | 'DEVELOPER' | 'BASIC' | 'UNKNOWN';

// Cost Explorer service names for each support tier
const SUPPORT_PLAN_CE_NAMES: Record<string, SupportPlan> = {
    'AWS Support (Enterprise)': 'ENTERPRISE',
    'AWS Support (Enterprise On-Ramp)': 'ENTERPRISE_ON_RAMP',
    'AWS Support (Business)': 'BUSINESS',
    'AWS Support (Developer)': 'DEVELOPER',
    'AWS Support (Basic)': 'BASIC',
};

// Business plan tiered rates against total monthly AWS bill
const BUSINESS_TIERS = [
    { threshold: 10_000, rate: 0.10 },
    { threshold: 80_000, rate: 0.07 },
    { threshold: 250_000, rate: 0.05 },
    { threshold: Infinity, rate: 0.03 },
];
const BUSINESS_MIN = 100;
const DEVELOPER_MIN = 29;
const DEVELOPER_RATE = 0.03;
const ENTERPRISE_ON_RAMP_MIN = 5_500;
const ENTERPRISE_MIN = 15_000;

const SVC = 'support';
// Only generate recommendations when monthly support spend is material
const MIN_ACTIONABLE_COST = () => thresholds.get(SVC, 'min-actionable-cost', 100);

interface SupportCostData {
    plan: SupportPlan;
    monthlySupportCost: number;
    totalAWSBill: number;
    periodLabel: string;
}

interface SupportUtilization {
    severityLevelCount: number;   // 3 = Developer, 5 = Business/Enterprise
    trustedAdvisorCheckCount: number; // ~7 = Basic, 115+ = Business/Enterprise
    casesLast90Days: number;
    highSeverityCasesLast90Days: number; // urgent or critical
}

/**
 * Calculate Business-tier cost for a given total AWS monthly bill.
 */
function calculateBusinessCost(totalBill: number): number {
    let cost = 0;
    let remaining = totalBill;
    let prev = 0;

    for (const tier of BUSINESS_TIERS) {
        const band = Math.min(remaining, tier.threshold - prev);
        if (band <= 0) break;
        cost += band * tier.rate;
        remaining -= band;
        prev = tier.threshold;
        if (remaining <= 0) break;
    }

    return Math.max(BUSINESS_MIN, cost);
}

/**
 * Calculate Developer-tier cost for a given total AWS monthly bill.
 */
function calculateDeveloperCost(totalBill: number): number {
    return Math.max(DEVELOPER_MIN, totalBill * DEVELOPER_RATE);
}

/**
 * Get last full calendar month's date range (YYYY-MM-DD).
 */
function lastMonthRange(): { start: string; end: string; label: string } {
    const now = new Date();
    const firstOfThisMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const firstOfLastMonth = new Date(now.getFullYear(), now.getMonth() - 1, 1);

    const fmt = (d: Date) => d.toISOString().split('T')[0]!;
    return {
        start: fmt(firstOfLastMonth),
        end: fmt(firstOfThisMonth),
        label: firstOfLastMonth.toLocaleString('default', { month: 'long', year: 'numeric' }),
    };
}

/**
 * Query Cost Explorer for actual support spend and total AWS bill last month.
 * Returns null if Cost Explorer is inaccessible.
 */
async function getSupportCostData(): Promise<SupportCostData | null> {
    const { start, end, label } = lastMonthRange();

    try {
        // Query all support line items and total bill in one call using GROUP BY
        const response = await ceClient.send(new GetCostAndUsageCommand({
            TimePeriod: { Start: start, End: end },
            Granularity: 'MONTHLY',
            Metrics: ['UnblendedCost'],
            GroupBy: [{ Type: 'DIMENSION', Key: 'SERVICE' }],
        }));

        const results = response.ResultsByTime?.[0]?.Groups ?? [];

        let monthlySupportCost = 0;
        let detectedPlan: SupportPlan = 'UNKNOWN';

        for (const group of results) {
            const serviceName = group.Keys?.[0] ?? '';
            const cost = parseFloat(group.Metrics?.UnblendedCost?.Amount ?? '0');

            const plan = SUPPORT_PLAN_CE_NAMES[serviceName];
            if (plan && cost > 0) {
                monthlySupportCost += cost;
                // Use highest plan found (Enterprise > Enterprise On-Ramp > Business > Developer)
                if (detectedPlan === 'UNKNOWN' ||
                    planRank(plan) > planRank(detectedPlan)) {
                    detectedPlan = plan;
                }
            }
        }

        // Sum all services for total bill
        const totalAWSBill = results.reduce((sum, g) => {
            return sum + parseFloat(g.Metrics?.UnblendedCost?.Amount ?? '0');
        }, 0);

        logger.info('Support cost data retrieved', {
            plan: detectedPlan,
            monthlySupportCost: monthlySupportCost.toFixed(2),
            totalAWSBill: totalAWSBill.toFixed(2),
            period: label,
        });

        return { plan: detectedPlan, monthlySupportCost, totalAWSBill, periodLabel: label };
    } catch (error) {
        logger.warn('Could not retrieve support cost data from Cost Explorer', { error });
        return null;
    }
}

function planRank(plan: SupportPlan): number {
    const ranks: Record<SupportPlan, number> = {
        ENTERPRISE: 4, ENTERPRISE_ON_RAMP: 3, BUSINESS: 2, DEVELOPER: 1, BASIC: 0, UNKNOWN: -1,
    };
    return ranks[plan];
}

/**
 * Check Support API to assess plan utilization.
 * Returns null if the Support API is inaccessible (Basic plan or no permission).
 */
async function getSupportUtilization(): Promise<SupportUtilization | null> {
    try {
        const [severityResponse, taResponse] = await Promise.all([
            supportClient.send(new DescribeSeverityLevelsCommand({ language: 'en' }))
                .catch(() => null),
            supportClient.send(new DescribeTrustedAdvisorChecksCommand({ language: 'en' }))
                .catch(() => null),
        ]);

        const severityLevelCount = severityResponse?.severityLevels?.length ?? 0;
        const trustedAdvisorCheckCount = taResponse?.checks?.length ?? 0;

        // Fetch cases from last 90 days
        const ninetyDaysAgo = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000)
            .toISOString()
            .replace(/\.\d{3}Z$/, 'Z');

        const casesResponse = await supportClient.send(new DescribeCasesCommand({
            includeResolvedCases: true,
            afterTime: ninetyDaysAgo,
            maxResults: 100,
        })).catch(() => null);

        const cases = casesResponse?.cases ?? [];
        const highSeverityCodes = new Set(['urgent', 'critical']);
        const highSeverityCasesLast90Days = cases.filter(
            c => highSeverityCodes.has(c.severityCode?.toLowerCase() ?? '')
        ).length;

        logger.info('Support utilization retrieved', {
            severityLevelCount,
            trustedAdvisorCheckCount,
            casesLast90Days: cases.length,
            highSeverityCasesLast90Days,
        });

        return {
            severityLevelCount,
            trustedAdvisorCheckCount,
            casesLast90Days: cases.length,
            highSeverityCasesLast90Days,
        };
    } catch (error) {
        logger.warn('Could not retrieve support utilization data', { error });
        return null;
    }
}

/**
 * Determine if utilization justifies the current plan tier.
 * Returns true if the plan appears to be actively used.
 */
function isPlanWellUtilized(utilization: SupportUtilization, plan: SupportPlan): boolean {
    // Any urgent/critical cases in last 90 days = plan is justified
    if (utilization.highSeverityCasesLast90Days > 0) return true;

    // Business/Enterprise with active case volume = justified
    if (utilization.casesLast90Days >= 5) return true;

    // Enterprise with moderate TA usage = give benefit of doubt
    if ((plan === 'ENTERPRISE' || plan === 'ENTERPRISE_ON_RAMP') &&
        utilization.casesLast90Days >= 2) return true;

    return false;
}

/**
 * Main support analyzer function.
 */
export async function analyzeSupport(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Support plan analysis');

    try {
        const [costData, utilization] = await Promise.all([
            getSupportCostData(),
            getSupportUtilization(),
        ]);

        if (!costData) {
            logger.warn('Support analysis skipped: Cost Explorer data unavailable');
            return [];
        }

        const { plan, monthlySupportCost, totalAWSBill, periodLabel } = costData;

        if (plan === 'UNKNOWN' || plan === 'BASIC') {
            logger.info('No paid Support plan detected — no recommendations to generate');
            return [];
        }

        if (monthlySupportCost < MIN_ACTIONABLE_COST()) {
            logger.info('Support spend below actionable threshold', { monthlySupportCost });
            return [];
        }

        const recommendations: OptimizationRecommendation[] = [];

        // If utilization data shows the plan is well used, still surface an informational item
        if (utilization && isPlanWellUtilized(utilization, plan)) {
            logger.info('Support plan appears well-utilized — no downgrade recommendation');
            return [];
        }

        // Generate downgrade recommendation based on current plan
        const downgradeRec = buildDowngradeRecommendation(
            plan, monthlySupportCost, totalAWSBill, periodLabel, utilization
        );
        if (downgradeRec) {
            recommendations.push(downgradeRec);
        }

        logger.info('Support analysis complete', { recommendations: recommendations.length });
        return recommendations;
    } catch (error) {
        logger.error('Support analysis failed', error);
        return [];
    }
}

function buildDowngradeRecommendation(
    plan: SupportPlan,
    currentCost: number,
    totalAWSBill: number,
    periodLabel: string,
    utilization: SupportUtilization | null,
): OptimizationRecommendation | null {
    const utilizationSummary = utilization
        ? `${utilization.casesLast90Days} cases in last 90 days, ` +
          `${utilization.highSeverityCasesLast90Days} high-severity, ` +
          `${utilization.trustedAdvisorCheckCount} Trusted Advisor checks accessible`
        : 'utilization data unavailable';

    if (plan === 'ENTERPRISE' || plan === 'ENTERPRISE_ON_RAMP') {
        const businessCost = calculateBusinessCost(totalAWSBill);
        const savings = currentCost - businessCost;

        if (savings <= 0) return null;

        const tierLabel = plan === 'ENTERPRISE' ? 'Enterprise' : 'Enterprise On-Ramp';
        const planMin = plan === 'ENTERPRISE' ? ENTERPRISE_MIN : ENTERPRISE_ON_RAMP_MIN;

        return {
            resourceId: 'AWS-Support-Plan',
            resourceType: 'SUPPORT',
            actionType: 'MODIFY',
            estimatedMonthlySavings: savings,
            confidence: 'MEDIUM',
            reasoning:
                `${tierLabel} Support is costing ~$${currentCost.toFixed(0)}/month ` +
                `(min $${planMin.toLocaleString()}/month, period: ${periodLabel}). ` +
                `Business Support would cost ~$${businessCost.toFixed(0)}/month based on ` +
                `your $${totalAWSBill.toFixed(0)} AWS bill — saving ~$${savings.toFixed(0)}/month. ` +
                `Utilization: ${utilizationSummary}. ` +
                `Downgrade if you do not require TAM/Concierge, <15-min critical response, ` +
                `or proactive review services.`,
            autoExecutable: false,
            currentConfiguration: {
                plan: tierLabel,
                monthlyCost: currentCost.toFixed(2),
                totalAWSBill: totalAWSBill.toFixed(2),
                period: periodLabel,
                casesLast90Days: utilization?.casesLast90Days ?? 'unknown',
                highSeverityCases: utilization?.highSeverityCasesLast90Days ?? 'unknown',
            },
            recommendedConfiguration: {
                plan: 'Business',
                estimatedMonthlyCost: businessCost.toFixed(2),
                action: 'Downgrade to Business Support via AWS Console → Support → Support plans',
            },
            tags: {},
        };
    }

    if (plan === 'BUSINESS') {
        const developerCost = calculateDeveloperCost(totalAWSBill);
        const savings = currentCost - developerCost;

        if (savings <= 0) return null;

        return {
            resourceId: 'AWS-Support-Plan',
            resourceType: 'SUPPORT',
            actionType: 'MODIFY',
            estimatedMonthlySavings: savings,
            confidence: 'LOW',
            reasoning:
                `Business Support is costing ~$${currentCost.toFixed(0)}/month ` +
                `(period: ${periodLabel}, AWS bill: $${totalAWSBill.toFixed(0)}). ` +
                `Developer Support would cost ~$${developerCost.toFixed(0)}/month — ` +
                `saving ~$${savings.toFixed(0)}/month. ` +
                `Utilization: ${utilizationSummary}. ` +
                `Consider Developer if you have no production workloads requiring 24/7 support ` +
                `or full Trusted Advisor access.`,
            autoExecutable: false,
            currentConfiguration: {
                plan: 'Business',
                monthlyCost: currentCost.toFixed(2),
                totalAWSBill: totalAWSBill.toFixed(2),
                period: periodLabel,
                casesLast90Days: utilization?.casesLast90Days ?? 'unknown',
                trustedAdvisorChecks: utilization?.trustedAdvisorCheckCount ?? 'unknown',
            },
            recommendedConfiguration: {
                plan: 'Developer',
                estimatedMonthlyCost: developerCost.toFixed(2),
                action: 'Downgrade to Developer Support via AWS Console → Support → Support plans',
                caveat: 'Developer plan limits response time to 12h (business hours) for system impaired',
            },
            tags: {},
        };
    }

    return null;
}
