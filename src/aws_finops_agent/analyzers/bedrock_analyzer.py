"""Amazon Bedrock Analyzer.

Analyzes Amazon Bedrock usage for cost optimization:
1. Per-model token pricing — accurate cost per model from CloudWatch dimensions
2. Model efficiency      — recommend cheaper models where appropriate
3. Batch inference       — detect on-demand workloads eligible for ~50% batch discount
4. Prompt caching        — detect repeated system prompts that caching would reduce
5. Cross-region inference — check whether inference profiles offer lower cost
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from typing import TypedDict

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

cw_client = regional_client("cloudwatch")
bedrock_client = regional_client("bedrock")


# ─── Model pricing (per 1 000 tokens, on-demand, us-east-1 as of 2026-01) ──
# Prices: https://aws.amazon.com/bedrock/pricing/
class ModelPrice(TypedDict):
    inputPer1K: float
    outputPer1K: float
    # Batch inference discount vs on-demand (0.5 = 50% off)
    batchDiscountPct: float
    # Prompt caching: read price per 1K tokens (0 = not supported)
    cacheReadPer1K: float
    # Prompt caching: write price per 1K tokens (same as input if not supported)
    cacheWritePer1K: float
    tier: str  # 'expensive' | 'mid' | 'cheap'


# fmt: off
MODEL_PRICING: dict[str, ModelPrice] = {
    # Claude 4.5
    'anthropic.claude-sonnet-4-5-20250929-v1:0': { 'inputPer1K': 0.003,  'outputPer1K': 0.015,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0003, 'cacheWritePer1K': 0.00375, 'tier': 'mid' },
    'anthropic.claude-haiku-4-5-20251001-v1:0':  { 'inputPer1K': 0.001,  'outputPer1K': 0.005,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0001, 'cacheWritePer1K': 0.00125, 'tier': 'cheap' },
    # Claude 3 / 3.5
    'anthropic.claude-3-opus-20240229-v1:0':     { 'inputPer1K': 0.015,  'outputPer1K': 0.075,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0015, 'cacheWritePer1K': 0.01875, 'tier': 'expensive' },
    'anthropic.claude-3-sonnet-20240229-v1:0':   { 'inputPer1K': 0.003,  'outputPer1K': 0.015,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0003, 'cacheWritePer1K': 0.00375, 'tier': 'mid' },
    'anthropic.claude-3-haiku-20240307-v1:0':    { 'inputPer1K': 0.00025,'outputPer1K': 0.00125,'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.00003, 'cacheWritePer1K': 0.0003, 'tier': 'cheap' },
    'anthropic.claude-3-5-sonnet-20240620-v1:0': { 'inputPer1K': 0.003,  'outputPer1K': 0.015,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0003, 'cacheWritePer1K': 0.00375, 'tier': 'mid' },
    'anthropic.claude-3-5-sonnet-20241022-v2:0': { 'inputPer1K': 0.003,  'outputPer1K': 0.015,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.0003, 'cacheWritePer1K': 0.00375, 'tier': 'mid' },
    'anthropic.claude-3-5-haiku-20241022-v1:0':  { 'inputPer1K': 0.0008, 'outputPer1K': 0.004,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0.00008, 'cacheWritePer1K': 0.001, 'tier': 'cheap' },
    # Claude 2
    'anthropic.claude-v2:1':                     { 'inputPer1K': 0.008,  'outputPer1K': 0.024,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'expensive' },
    'anthropic.claude-instant-v1':               { 'inputPer1K': 0.0008, 'outputPer1K': 0.0024, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    # Titan
    'amazon.titan-text-express-v1':              { 'inputPer1K': 0.0002, 'outputPer1K': 0.0006, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    'amazon.titan-text-lite-v1':                 { 'inputPer1K': 0.00015,'outputPer1K': 0.0002, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    'amazon.titan-text-premier-v1:0':            { 'inputPer1K': 0.0005, 'outputPer1K': 0.0015, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'mid' },
    # Llama 3
    'meta.llama3-8b-instruct-v1:0':              { 'inputPer1K': 0.0003, 'outputPer1K': 0.0006, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    'meta.llama3-70b-instruct-v1:0':             { 'inputPer1K': 0.00265,'outputPer1K': 0.0035, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'mid' },
    'meta.llama3-1-8b-instruct-v1:0':            { 'inputPer1K': 0.00022,'outputPer1K': 0.00022,'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    'meta.llama3-1-70b-instruct-v1:0':           { 'inputPer1K': 0.00099,'outputPer1K': 0.00099,'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'mid' },
    # Mistral
    'mistral.mistral-7b-instruct-v0:2':          { 'inputPer1K': 0.00015,'outputPer1K': 0.0002, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'cheap' },
    'mistral.mixtral-8x7b-instruct-v0:1':        { 'inputPer1K': 0.00045,'outputPer1K': 0.0007, 'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'mid' },
    'mistral.mistral-large-2402-v1:0':           { 'inputPer1K': 0.004,  'outputPer1K': 0.012,  'batchDiscountPct': 0.50, 'cacheReadPer1K': 0, 'cacheWritePer1K': 0, 'tier': 'expensive' },
}

# Cheaper alternatives for each expensive/mid model
MODEL_ALTERNATIVES: dict[str, list[str]] = {
    'anthropic.claude-sonnet-4-5-20250929-v1:0': ['anthropic.claude-haiku-4-5-20251001-v1:0'],
    'anthropic.claude-3-opus-20240229-v1:0':     ['anthropic.claude-3-5-sonnet-20241022-v2:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-v2:1':                     ['anthropic.claude-3-5-haiku-20241022-v1:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-3-sonnet-20240229-v1:0':   ['anthropic.claude-3-5-haiku-20241022-v1:0', 'anthropic.claude-3-haiku-20240307-v1:0'],
    'anthropic.claude-3-5-sonnet-20241022-v2:0': ['anthropic.claude-3-5-haiku-20241022-v1:0'],
    'anthropic.claude-3-5-sonnet-20240620-v1:0': ['anthropic.claude-3-5-haiku-20241022-v1:0'],
    'mistral.mistral-large-2402-v1:0':           ['mistral.mixtral-8x7b-instruct-v0:1', 'mistral.mistral-7b-instruct-v0:2'],
    'meta.llama3-70b-instruct-v1:0':             ['meta.llama3-1-8b-instruct-v1:0'],
}
# fmt: on

# Inference profile ids put a geography before the model id (`eu.anthropic.claude-...`).
INFERENCE_PROFILE_PREFIXES = ("global.", "us.", "eu.", "apac.", "jp.", "au.", "ca.", "us-gov.")


def _base_model_id(model_id: str) -> str:
    """The model id without an inference-profile geography prefix."""
    for prefix in INFERENCE_PROFILE_PREFIXES:
        if model_id.startswith(prefix):
            return model_id[len(prefix):]
    return model_id


def _model_price(model_id: str) -> ModelPrice | None:
    """The base model's on-demand price; an inference profile is priced as its model."""
    return MODEL_PRICING.get(_base_model_id(model_id))

# Only flag batch opportunity when monthly invocations exceed this threshold
BATCH_MIN_INVOCATIONS = 1000
# Flag prompt caching when cache-miss rate > this fraction
PROMPT_CACHE_MIN_MISS_RATE = 0.8
# Flag high token cost when monthly spend exceeds this
MODEL_COST_THRESHOLD_USD = 50


@dataclass
class PerModelMetrics:
    input_tokens: float
    output_tokens: float
    invocations: float
    cache_read_input_tokens: float
    cache_write_input_tokens: float
    avg_latency_ms: float


# ─── Main analyzer ───────────────────────────────────────────────────────────


def analyze_bedrock() -> list[OptimizationRecommendation]:
    logger.info("Starting Amazon Bedrock analysis...")
    recommendations: list[OptimizationRecommendation] = []

    active_models = _get_active_model_ids()
    batch_jobs_exist = _has_batch_jobs()
    inference_profiles = _get_inference_profiles()

    if len(active_models) == 0:
        return []

    for model_id in active_models:
        metrics = _get_per_model_metrics(model_id)
        pricing = _model_price(model_id)

        monthly_cost = (
            ((metrics.input_tokens / 1000) * pricing["inputPer1K"])
            + ((metrics.output_tokens / 1000) * pricing["outputPer1K"])
            if pricing
            else _estimate_cost_fallback(metrics.input_tokens, metrics.output_tokens)
        )

        if monthly_cost < 1:
            continue  # skip negligible

        # 1. Model efficiency
        efficiency_rec = _make_model_efficiency_recommendation(
            model_id, metrics, monthly_cost, pricing
        )
        if efficiency_rec:
            recommendations.append(efficiency_rec)

        # 2. Batch inference opportunity
        batch_rec = _make_batch_inference_recommendation(
            model_id, metrics, monthly_cost, batch_jobs_exist
        )
        if batch_rec:
            recommendations.append(batch_rec)

        # 3. Prompt caching
        cache_rec = _make_prompt_caching_recommendation(model_id, metrics, monthly_cost, pricing)
        if cache_rec:
            recommendations.append(cache_rec)

    # 4. Cross-region inference
    cross_region_rec = (
        _make_cross_region_recommendation(active_models, inference_profiles)
        if inference_profiles is not None
        else None
    )
    if cross_region_rec:
        recommendations.append(cross_region_rec)

    logger.info("Generated %d Amazon Bedrock recommendations", len(recommendations))
    return recommendations


# ─── Per-model metrics ───────────────────────────────────────────────────────


def _get_active_model_ids() -> list[str]:
    model_ids: dict[str, None] = {}
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {
            "Namespace": "AWS/Bedrock",
            "MetricName": "Invocations",
        }
        if next_token:
            params["NextToken"] = next_token
        resp = cw_client.list_metrics(**params)
        for metric in resp.get("Metrics") or []:
            dim = next(
                (d for d in metric.get("Dimensions") or [] if d.get("Name") == "ModelId"),
                None,
            )
            if dim and dim.get("Value"):
                model_ids[dim["Value"]] = None
        next_token = resp.get("NextToken")
        if not next_token:
            break
    return list(model_ids)


def _get_per_model_metrics(model_id: str) -> PerModelMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=30)  # 30 days
    dimensions = [{"Name": "ModelId", "Value": model_id}]

    def fetch(metric_name: str, stat: str) -> list[dict[str, Any]]:
        try:
            response = cw_client.get_metric_statistics(
                Namespace="AWS/Bedrock",
                MetricName=metric_name,
                Dimensions=dimensions,
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=[stat],
            )
            return list(response.get("Datapoints") or [])
        except Exception:
            return []

    def total(metric_name: str) -> float:
        return sum(float(dp.get("Sum") or 0) for dp in fetch(metric_name, "Sum"))

    def average(metric_name: str) -> float:
        dps = fetch(metric_name, "Average")
        values = [float(dp["Average"]) for dp in dps if dp.get("Average") is not None]
        return sum(values) / len(values) if values else 0.0

    return PerModelMetrics(
        input_tokens=total("InputTokenCount"),
        output_tokens=total("OutputTokenCount"),
        invocations=total("Invocations"),
        cache_read_input_tokens=total("CacheReadInputTokenCount"),
        cache_write_input_tokens=total("CacheWriteInputTokenCount"),
        avg_latency_ms=average("InvocationLatency"),
    )


# ─── Batch jobs detection ────────────────────────────────────────────────────


def _has_batch_jobs() -> bool | None:
    """Whether any batch job exists; None when the lookup failed (unknown)."""
    try:
        resp = bedrock_client.list_model_invocation_jobs(maxResults=1)
        return len(resp.get("invocationJobSummaries") or []) > 0
    except Exception as error:
        logger.warning("Bedrock batch job lookup failed: %r", error)
        return None


# ─── Inference profiles ───────────────────────────────────────────────────────


def _get_inference_profiles() -> list[str] | None:
    """Every inference profile id; None when the listing failed (unknown)."""
    ids: list[str] = []
    try:
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {"maxResults": 50}
            if next_token:
                params["nextToken"] = next_token
            resp = bedrock_client.list_inference_profiles(**params)
            ids.extend(
                p.get("inferenceProfileId") or ""
                for p in resp.get("inferenceProfileSummaries") or []
            )
            next_token = resp.get("nextToken")
            if not next_token:
                break
    except Exception as error:
        logger.warning("Bedrock inference profile listing failed: %r", error)
        return None
    return [i for i in ids if i]


# ─── Recommendation builders ─────────────────────────────────────────────────


def _make_model_efficiency_recommendation(
    model_id: str,
    metrics: PerModelMetrics,
    monthly_cost: float,
    pricing: ModelPrice | None,
) -> OptimizationRecommendation | None:
    if monthly_cost < MODEL_COST_THRESHOLD_USD:
        return None
    if not pricing or pricing["tier"] == "cheap":
        return None

    alternatives = MODEL_ALTERNATIVES.get(_base_model_id(model_id))
    if not alternatives:
        return None

    cheapest_alt = alternatives[-1]
    alt_pricing = MODEL_PRICING.get(cheapest_alt)
    if not alt_pricing:
        return None

    alt_cost = ((metrics.input_tokens / 1000) * alt_pricing["inputPer1K"]) + (
        (metrics.output_tokens / 1000) * alt_pricing["outputPer1K"]
    )
    savings = monthly_cost - alt_cost
    if savings < 10:
        return None

    return OptimizationRecommendation(
        resource_id=f"bedrock-model-{model_id}",
        resource_type="BEDROCK",
        action_type="MODIFY",
        # Assumes the cheaper model serves every call equally well.
        estimated_monthly_savings=savings,
        evidence="share",
        confidence="MEDIUM",
        reasoning=(
            f"Model {model_id} costs ~${to_fixed(monthly_cost, 2)}/month for "
            f"{to_fixed(metrics.invocations, 0)} invocations. Switching to {cheapest_alt} for "
            f"suitable workloads could save ~${to_fixed(savings, 2)}/month "
            f"({to_fixed((savings / monthly_cost) * 100, 0)}%)."
        ),
        auto_executable=False,
        current_configuration={
            "modelId": model_id,
            "monthlyCostUsd": to_fixed(monthly_cost, 2),
            "inputTokens": metrics.input_tokens,
            "outputTokens": metrics.output_tokens,
            "invocations": metrics.invocations,
        },
        recommended_configuration={
            "alternativeModels": alternatives,
            "estimatedCostWithCheapestAlt": to_fixed(alt_cost, 2),
        },
        tags={},
    )


def _make_batch_inference_recommendation(
    model_id: str,
    metrics: PerModelMetrics,
    monthly_cost: float,
    batch_jobs_already_exist: bool | None,
) -> OptimizationRecommendation | None:
    if metrics.invocations < BATCH_MIN_INVOCATIONS:
        return None
    if monthly_cost < MODEL_COST_THRESHOLD_USD:
        return None
    if batch_jobs_already_exist is not False:
        return None  # already using batch, or unknown

    pricing = _model_price(model_id)
    batch_discount = pricing["batchDiscountPct"] if pricing else 0.5
    savings = monthly_cost * batch_discount

    return OptimizationRecommendation(
        resource_id=f"bedrock-batch-{model_id}",
        resource_type="BEDROCK",
        action_type="MODIFY",
        # Assumes every invocation could be batched.
        estimated_monthly_savings=savings,
        evidence="share",
        confidence="MEDIUM",
        reasoning=(
            f"{model_id} had {to_fixed(metrics.invocations, 0)} on-demand invocations/month "
            f"(~${to_fixed(monthly_cost, 2)}). Async/batch-eligible workloads qualify for Bedrock "
            f"Batch Inference at ~{to_fixed(batch_discount * 100, 0)}% off on-demand pricing, "
            f"saving ~${to_fixed(savings, 2)}/month."
        ),
        auto_executable=False,
        current_configuration={
            "modelId": model_id,
            "invocations": metrics.invocations,
            "inferenceMode": "ON_DEMAND",
            "monthlyCostUsd": to_fixed(monthly_cost, 2),
        },
        recommended_configuration={
            "action": (
                "Migrate async/non-latency-sensitive workloads to Bedrock Batch Inference "
                "(CreateModelInvocationJob)"
            ),
            "estimatedBatchCostUsd": to_fixed(monthly_cost * (1 - batch_discount), 2),
        },
        tags={},
    )


def _make_prompt_caching_recommendation(
    model_id: str,
    metrics: PerModelMetrics,
    monthly_cost: float,
    pricing: ModelPrice | None,
) -> OptimizationRecommendation | None:
    if not pricing or pricing["cacheReadPer1K"] == 0:
        return None  # model doesn't support caching
    if metrics.input_tokens == 0:
        return None

    total_cache_tokens = metrics.cache_read_input_tokens + metrics.cache_write_input_tokens
    cache_miss_rate = (
        1  # no cache activity at all
        if total_cache_tokens == 0
        else 1 - (metrics.cache_read_input_tokens / metrics.input_tokens)
    )

    if cache_miss_rate < PROMPT_CACHE_MIN_MISS_RATE:
        return None  # already caching well

    # Estimate: if 30% of input tokens were repeated system prompts and could be cached
    cacheable_token_fraction = 0.3
    potential_cache_hits = metrics.input_tokens * cacheable_token_fraction
    savings_from_caching = (potential_cache_hits / 1000) * (
        pricing["inputPer1K"] - pricing["cacheReadPer1K"]
    )

    if savings_from_caching < 5:
        return None

    return OptimizationRecommendation(
        resource_id=f"bedrock-cache-{model_id}",
        resource_type="BEDROCK",
        action_type="MODIFY",
        estimated_monthly_savings=savings_from_caching,  # assumes 30% cacheable input
        evidence="share",
        confidence="LOW",
        reasoning=(
            f"{model_id} has {to_fixed(cache_miss_rate * 100, 0)}% cache-miss rate "
            f"({to_fixed(metrics.cache_read_input_tokens / 1000, 0)}K cached vs "
            f"{to_fixed(metrics.input_tokens / 1000, 0)}K total input tokens). Enabling Bedrock "
            "Prompt Caching for repeated system prompts could save "
            f"~${to_fixed(savings_from_caching, 2)}/month."
        ),
        auto_executable=False,
        current_configuration={
            "modelId": model_id,
            "cacheReadTokens": metrics.cache_read_input_tokens,
            "cacheWriteTokens": metrics.cache_write_input_tokens,
            "totalInputTokens": metrics.input_tokens,
            "cacheMissRatePct": to_fixed(cache_miss_rate * 100, 1),
        },
        recommended_configuration={
            "action": (
                "Enable Bedrock prompt caching for stable system prompts using cache_control "
                "blocks"
            ),
            "cacheReadPricePer1K": pricing["cacheReadPer1K"],
        },
        tags={},
    )


def _make_cross_region_recommendation(
    active_models: list[str], inference_profiles: list[str]
) -> OptimizationRecommendation | None:
    if len(inference_profiles) > 0:
        return None  # already using cross-region profiles
    if len(active_models) == 0:
        return None

    expensive_models = [
        m for m in active_models
        if (price := _model_price(m)) is not None and price["tier"] == "expensive"
    ]
    if len(expensive_models) == 0:
        return None

    return OptimizationRecommendation(
        resource_id="bedrock-cross-region-inference",
        resource_type="BEDROCK",
        action_type="MODIFY",
        estimated_monthly_savings=0,  # cost reduction varies by traffic pattern
        confidence="LOW",
        reasoning=(
            f"{len(expensive_models)} expensive model(s) ({', '.join(expensive_models)}) in use "
            "with no cross-region inference profiles configured. Bedrock cross-region inference "
            "profiles (e.g. us.anthropic.claude-3-opus...) provide automatic failover and may "
            "reduce throttling, improving cost efficiency under burst traffic."
        ),
        auto_executable=False,
        current_configuration={
            "activeModels": expensive_models,
            "crossRegionProfiles": 0,
        },
        recommended_configuration={
            "action": (
                "Create cross-region inference profiles for high-volume models via Bedrock "
                "console"
            ),
        },
        tags={},
    )


# ─── Fallback cost estimate (unknown model) ───────────────────────────────────


def _estimate_cost_fallback(input_tokens: float, output_tokens: float) -> float:
    # Conservative average: $0.004/1K input, $0.012/1K output
    return ((input_tokens / 1000) * 0.004) + ((output_tokens / 1000) * 0.012)


