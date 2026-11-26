/**
 * Amazon Bedrock Analyzer
 *
 * Analyzes Amazon Bedrock usage for cost optimization:
 * 1. Per-model token pricing — accurate cost per model from CloudWatch dimensions
 * 2. Model efficiency      — recommend cheaper models where appropriate
 * 3. Batch inference       — detect on-demand workloads eligible for ~50% batch discount
 * 4. Prompt caching        — detect repeated system prompts that caching would reduce
 * 5. Cross-region inference — check whether inference profiles offer lower cost
 */

import {
    CloudWatchClient,
    GetMetricStatisticsCommand,
    ListMetricsCommand,
    type Metric,
} from '@aws-sdk/client-cloudwatch';
import {
    BedrockClient,
    ListModelInvocationJobsCommand,
    ListInferenceProfilesCommand,
} from '@aws-sdk/client-bedrock';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { regionalClient } from '../../aws/scan-scope.js';

const cwClient = regionalClient(CloudWatchClient);
const bedrockClient = regionalClient(BedrockClient);

// ─── Model pricing (per 1 000 tokens, on-demand, us-east-1 as of 2026-01) ──
// Prices: https://aws.amazon.com/bedrock/pricing/
interface ModelPrice {
    inputPer1K: number;
    outputPer1K: number;
    /** Batch inference discount vs on-demand (0.5 = 50% off) */
    batchDiscountPct: number;
    /** Prompt caching: read price per 1K tokens (0 = not supported) */
    cacheReadPer1K: number;
    /** Prompt caching: write price per 1K tokens (same as input if not supported) */
    cacheWritePer1K: number;
    tier: 'expensive' | 'mid' | 'cheap';
}

const MODEL_PRICING: Record<string, ModelPrice> = {
    // Claude 3 / 3.5
    'anthropic.claude-3-opus-20240229-v1:0':     { inputPer1K: 0.015,  outputPer1K: 0.075,  batchDiscountPct: 0.50, cacheReadPer1K: 0.0015, cacheWritePer1K: 0.01875, tier: 'expensive' },
    'anthropic.claude-3-sonnet-20240229-v1:0':   { inputPer1K: 0.003,  outputPer1K: 0.015,  batchDiscountPct: 0.50, cacheReadPer1K: 0.0003, cacheWritePer1K: 0.00375, tier: 'mid' },
    'anthropic.claude-3-haiku-20240307-v1:0':    { inputPer1K: 0.00025,outputPer1K: 0.00125,batchDiscountPct: 0.50, cacheReadPer1K: 0.00003, cacheWritePer1K: 0.0003, tier: 'cheap' },
    'anthropic.claude-3-5-sonnet-20240620-v1:0': { inputPer1K: 0.003,  outputPer1K: 0.015,  batchDiscountPct: 0.50, cacheReadPer1K: 0.0003, cacheWritePer1K: 0.00375, tier: 'mid' },
    'anthropic.claude-3-5-sonnet-20241022-v2:0': { inputPer1K: 0.003,  outputPer1K: 0.015,  batchDiscountPct: 0.50, cacheReadPer1K: 0.0003, cacheWritePer1K: 0.00375, tier: 'mid' },
    'anthropic.claude-3-5-haiku-20241022-v1:0':  { inputPer1K: 0.0008, outputPer1K: 0.004,  batchDiscountPct: 0.50, cacheReadPer1K: 0.00008, cacheWritePer1K: 0.001, tier: 'cheap' },
    // Claude 2
    'anthropic.claude-v2:1':                     { inputPer1K: 0.008,  outputPer1K: 0.024,  batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'expensive' },
    'anthropic.claude-instant-v1':               { inputPer1K: 0.0008, outputPer1K: 0.0024, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    // Titan
    'amazon.titan-text-express-v1':              { inputPer1K: 0.0002, outputPer1K: 0.0006, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    'amazon.titan-text-lite-v1':                 { inputPer1K: 0.00015,outputPer1K: 0.0002, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    'amazon.titan-text-premier-v1:0':            { inputPer1K: 0.0005, outputPer1K: 0.0015, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'mid' },
    // Llama 3
    'meta.llama3-8b-instruct-v1:0':              { inputPer1K: 0.0003, outputPer1K: 0.0006, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    'meta.llama3-70b-instruct-v1:0':             { inputPer1K: 0.00265,outputPer1K: 0.0035, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'mid' },
    'meta.llama3-1-8b-instruct-v1:0':            { inputPer1K: 0.00022,outputPer1K: 0.00022,batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    'meta.llama3-1-70b-instruct-v1:0':           { inputPer1K: 0.00099,outputPer1K: 0.00099,batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'mid' },
    // Mistral
    'mistral.mistral-7b-instruct-v0:2':          { inputPer1K: 0.00015,outputPer1K: 0.0002, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'cheap' },
    'mistral.mixtral-8x7b-instruct-v0:1':        { inputPer1K: 0.00045,outputPer1K: 0.0007, batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'mid' },
    'mistral.mistral-large-2402-v1:0':           { inputPer1K: 0.004,  outputPer1K: 0.012,  batchDiscountPct: 0.50, cacheReadPer1K: 0, cacheWritePer1K: 0, tier: 'expensive' },
};

/** Cheaper alternatives for each expensive/mid model */
const MODEL_ALTERNATIVES: Record<string, string[]> = {
    'anthropic.claude-3-opus-20240229-v1:0':     ['anthropic.claude-3-5-sonnet-20241022-v2:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-v2:1':                     ['anthropic.claude-3-5-haiku-20241022-v1:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-3-sonnet-20240229-v1:0':   ['anthropic.claude-3-5-haiku-20241022-v1:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-3-5-sonnet-20241022-v2:0': ['anthropic.claude-3-5-haiku-20241022-v1:0'],
    'anthropic.claude-3-5-sonnet-20240620-v1:0': ['anthropic.claude-3-5-haiku-20241022-v1:0'],
    'mistral.mistral-large-2402-v1:0':           ['mistral.mixtral-8x7b-instruct-v0:1', 'mistral.mistral-7b-instruct-v0:2'],
    'meta.llama3-70b-instruct-v1:0':             ['meta.llama3-1-8b-instruct-v1:0'],
};

// Only flag batch opportunity when monthly invocations exceed this threshold
const BATCH_MIN_INVOCATIONS = 1000;
// Flag prompt caching when cache-miss rate > this fraction
const PROMPT_CACHE_MIN_MISS_RATE = 0.8;
// Flag high token cost when monthly spend exceeds this
const MODEL_COST_THRESHOLD_USD = 50;

// ─── Main analyzer ───────────────────────────────────────────────────────────

export async function analyzeBedrock(): Promise<OptimizationRecommendation[]> {
    logger.info('Starting Amazon Bedrock analysis...');

    try {
        const recommendations: OptimizationRecommendation[] = [];

        const [activeModels, batchJobsExist, inferenceProfiles] = await Promise.all([
            getActiveModelIds(),
            hasBatchJobs(),
            getInferenceProfiles(),
        ]);

        if (activeModels.length === 0) {
            return [];
        }

        for (const modelId of activeModels) {
            const metrics = await getPerModelMetrics(modelId);
            const pricing = MODEL_PRICING[modelId];

            const monthlyCost = pricing
                ? ((metrics.inputTokens / 1000) * pricing.inputPer1K) +
                  ((metrics.outputTokens / 1000) * pricing.outputPer1K)
                : estimateCostFallback(metrics.inputTokens, metrics.outputTokens);

            if (monthlyCost < 1) continue; // skip negligible

            // 1. Model efficiency
            const efficiencyRec = makeModelEfficiencyRecommendation(modelId, metrics, monthlyCost, pricing);
            if (efficiencyRec) recommendations.push(efficiencyRec);

            // 2. Batch inference opportunity
            const batchRec = makeBatchInferenceRecommendation(modelId, metrics, monthlyCost, batchJobsExist);
            if (batchRec) recommendations.push(batchRec);

            // 3. Prompt caching
            const cacheRec = makePromptCachingRecommendation(modelId, metrics, monthlyCost, pricing);
            if (cacheRec) recommendations.push(cacheRec);
        }

        // 4. Cross-region inference
        const crossRegionRec = makeCrossRegionRecommendation(activeModels, inferenceProfiles);
        if (crossRegionRec) recommendations.push(crossRegionRec);

        logger.info(`Generated ${recommendations.length} Amazon Bedrock recommendations`);
        return recommendations;
    } catch (error) {
        logger.error('Amazon Bedrock analysis failed', error);
        return [];
    }
}

// ─── Per-model metrics ───────────────────────────────────────────────────────

async function getActiveModelIds(): Promise<string[]> {
    try {
        const resp = await cwClient.send(new ListMetricsCommand({
            Namespace: 'AWS/Bedrock',
            MetricName: 'Invocations',
        }));

        const modelIds = new Set<string>();
        for (const metric of resp.Metrics ?? []) {
            const dim = metric.Dimensions?.find((d) => d.Name === 'ModelId');
            if (dim?.Value) modelIds.add(dim.Value);
        }
        return [...modelIds];
    } catch (err) {
        logger.warn('Could not list Bedrock model metrics', { error: (err as Error).message });
        return [];
    }
}

interface PerModelMetrics {
    inputTokens: number;
    outputTokens: number;
    invocations: number;
    cacheReadInputTokens: number;
    cacheWriteInputTokens: number;
    avgLatencyMs: number;
}

async function getPerModelMetrics(modelId: string): Promise<PerModelMetrics> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 30 * 24 * 60 * 60 * 1000); // 30 days
    const dimensions = [{ Name: 'ModelId', Value: modelId }];

    const metricNames = [
        'InputTokens',
        'OutputTokens',
        'Invocations',
        'CacheReadInputTokenCount',
        'CacheWriteInputTokenCount',
        'InvocationLatency',
    ];

    const responses = await Promise.allSettled(
        metricNames.map((MetricName) =>
            cwClient.send(new GetMetricStatisticsCommand({
                Namespace: 'AWS/Bedrock',
                MetricName,
                Dimensions: dimensions,
                StartTime: startTime,
                EndTime: endTime,
                Period: 86400,
                Statistics: MetricName === 'InvocationLatency' ? ['Average'] : ['Sum'],
            })),
        ),
    );

    const sum = (idx: number): number => {
        const r = responses[idx]!;
        if (r.status !== 'fulfilled') return 0;
        return (r.value.Datapoints ?? []).reduce((s, dp) => s + (dp.Sum ?? dp.Average ?? 0), 0);
    };

    return {
        inputTokens:           sum(0),
        outputTokens:          sum(1),
        invocations:           sum(2),
        cacheReadInputTokens:  sum(3),
        cacheWriteInputTokens: sum(4),
        avgLatencyMs:          sum(5),
    };
}

// ─── Batch jobs detection ────────────────────────────────────────────────────

async function hasBatchJobs(): Promise<boolean> {
    try {
        const resp = await bedrockClient.send(new ListModelInvocationJobsCommand({ maxResults: 1 }));
        return (resp.invocationJobSummaries?.length ?? 0) > 0;
    } catch {
        return false;
    }
}

// ─── Inference profiles ───────────────────────────────────────────────────────

async function getInferenceProfiles(): Promise<string[]> {
    try {
        const resp = await bedrockClient.send(new ListInferenceProfilesCommand({ maxResults: 50 }));
        return (resp.inferenceProfileSummaries ?? [])
            .map((p) => p.inferenceProfileId ?? '')
            .filter(Boolean);
    } catch {
        return [];
    }
}

// ─── Recommendation builders ─────────────────────────────────────────────────

function makeModelEfficiencyRecommendation(
    modelId: string,
    metrics: PerModelMetrics,
    monthlyCost: number,
    pricing: ModelPrice | undefined,
): OptimizationRecommendation | null {
    if (monthlyCost < MODEL_COST_THRESHOLD_USD) return null;
    if (!pricing || pricing.tier === 'cheap') return null;

    const alternatives = MODEL_ALTERNATIVES[modelId];
    if (!alternatives?.length) return null;

    const cheapestAlt = alternatives[alternatives.length - 1];
    const altPricing = MODEL_PRICING[cheapestAlt!];
    if (!altPricing) return null;

    const altCost = ((metrics.inputTokens / 1000) * altPricing.inputPer1K) +
                    ((metrics.outputTokens / 1000) * altPricing.outputPer1K);
    const savings = monthlyCost - altCost;
    if (savings < 10) return null;

    return {
        resourceId: `bedrock-model-${modelId}`,
        resourceType: 'BEDROCK',
        actionType: 'MODIFY',
        estimatedMonthlySavings: savings,
        confidence: 'MEDIUM',
        reasoning: `Model ${modelId} costs ~$${monthlyCost.toFixed(2)}/month for ${(metrics.invocations).toFixed(0)} invocations. Switching to ${cheapestAlt} for suitable workloads could save ~$${savings.toFixed(2)}/month (${((savings / monthlyCost) * 100).toFixed(0)}%).`,
        autoExecutable: false,
        currentConfiguration: {
            modelId,
            monthlyCostUsd: monthlyCost.toFixed(2),
            inputTokens: metrics.inputTokens,
            outputTokens: metrics.outputTokens,
            invocations: metrics.invocations,
        },
        recommendedConfiguration: {
            alternativeModels: alternatives,
            estimatedCostWithCheapestAlt: altCost.toFixed(2),
        },
        tags: {},
    };
}

function makeBatchInferenceRecommendation(
    modelId: string,
    metrics: PerModelMetrics,
    monthlyCost: number,
    batchJobsAlreadyExist: boolean,
): OptimizationRecommendation | null {
    if (metrics.invocations < BATCH_MIN_INVOCATIONS) return null;
    if (monthlyCost < MODEL_COST_THRESHOLD_USD) return null;
    if (batchJobsAlreadyExist) return null; // already using batch

    const pricing = MODEL_PRICING[modelId];
    const batchDiscount = pricing?.batchDiscountPct ?? 0.5;
    const savings = monthlyCost * batchDiscount;

    return {
        resourceId: `bedrock-batch-${modelId}`,
        resourceType: 'BEDROCK',
        actionType: 'MODIFY',
        estimatedMonthlySavings: savings,
        confidence: 'MEDIUM',
        reasoning: `${modelId} had ${metrics.invocations.toFixed(0)} on-demand invocations/month (~$${monthlyCost.toFixed(2)}). Async/batch-eligible workloads qualify for Bedrock Batch Inference at ~${(batchDiscount * 100).toFixed(0)}% off on-demand pricing, saving ~$${savings.toFixed(2)}/month.`,
        autoExecutable: false,
        currentConfiguration: {
            modelId,
            invocations: metrics.invocations,
            inferenceMode: 'ON_DEMAND',
            monthlyCostUsd: monthlyCost.toFixed(2),
        },
        recommendedConfiguration: {
            action: 'Migrate async/non-latency-sensitive workloads to Bedrock Batch Inference (CreateModelInvocationJob)',
            estimatedBatchCostUsd: (monthlyCost * (1 - batchDiscount)).toFixed(2),
        },
        tags: {},
    };
}

function makePromptCachingRecommendation(
    modelId: string,
    metrics: PerModelMetrics,
    monthlyCost: number,
    pricing: ModelPrice | undefined,
): OptimizationRecommendation | null {
    if (!pricing || pricing.cacheReadPer1K === 0) return null; // model doesn't support caching
    if (metrics.inputTokens === 0) return null;

    const totalCacheTokens = metrics.cacheReadInputTokens + metrics.cacheWriteInputTokens;
    const cacheMissRate = totalCacheTokens === 0
        ? 1 // no cache activity at all
        : 1 - (metrics.cacheReadInputTokens / metrics.inputTokens);

    if (cacheMissRate < PROMPT_CACHE_MIN_MISS_RATE) return null; // already caching well

    // Estimate: if 30% of input tokens were repeated system prompts and could be cached
    const cacheableTokenFraction = 0.3;
    const potentialCacheHits = metrics.inputTokens * cacheableTokenFraction;
    const savingsFromCaching =
        (potentialCacheHits / 1000) * (pricing.inputPer1K - pricing.cacheReadPer1K);

    if (savingsFromCaching < 5) return null;

    return {
        resourceId: `bedrock-cache-${modelId}`,
        resourceType: 'BEDROCK',
        actionType: 'MODIFY',
        estimatedMonthlySavings: savingsFromCaching,
        confidence: 'LOW',
        reasoning: `${modelId} has ${(cacheMissRate * 100).toFixed(0)}% cache-miss rate (${(metrics.cacheReadInputTokens / 1000).toFixed(0)}K cached vs ${(metrics.inputTokens / 1000).toFixed(0)}K total input tokens). Enabling Bedrock Prompt Caching for repeated system prompts could save ~$${savingsFromCaching.toFixed(2)}/month.`,
        autoExecutable: false,
        currentConfiguration: {
            modelId,
            cacheReadTokens: metrics.cacheReadInputTokens,
            cacheWriteTokens: metrics.cacheWriteInputTokens,
            totalInputTokens: metrics.inputTokens,
            cacheMissRatePct: (cacheMissRate * 100).toFixed(1),
        },
        recommendedConfiguration: {
            action: 'Enable Bedrock prompt caching for stable system prompts using cache_control blocks',
            cacheReadPricePer1K: pricing.cacheReadPer1K,
        },
        tags: {},
    };
}

function makeCrossRegionRecommendation(
    activeModels: string[],
    inferenceProfiles: string[],
): OptimizationRecommendation | null {
    if (inferenceProfiles.length > 0) return null; // already using cross-region profiles
    if (activeModels.length === 0) return null;

    const expensiveModels = activeModels.filter((m) => MODEL_PRICING[m]?.tier === 'expensive');
    if (expensiveModels.length === 0) return null;

    return {
        resourceId: 'bedrock-cross-region-inference',
        resourceType: 'BEDROCK',
        actionType: 'MODIFY',
        estimatedMonthlySavings: 0, // cost reduction varies by traffic pattern
        confidence: 'LOW',
        reasoning: `${expensiveModels.length} expensive model(s) (${expensiveModels.join(', ')}) in use with no cross-region inference profiles configured. Bedrock cross-region inference profiles (e.g. us.anthropic.claude-3-opus...) provide automatic failover and may reduce throttling, improving cost efficiency under burst traffic.`,
        autoExecutable: false,
        currentConfiguration: {
            activeModels: expensiveModels,
            crossRegionProfiles: 0,
        },
        recommendedConfiguration: {
            action: 'Create cross-region inference profiles for high-volume models via Bedrock console',
        },
        tags: {},
    };
}

// ─── Fallback cost estimate (unknown model) ───────────────────────────────────

function estimateCostFallback(inputTokens: number, outputTokens: number): number {
    // Conservative average: $0.004/1K input, $0.012/1K output
    return ((inputTokens / 1000) * 0.004) + ((outputTokens / 1000) * 0.012);
}
