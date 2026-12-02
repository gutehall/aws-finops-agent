"""Lambda Analyzer.

Analyzes Lambda functions for memory, timeout and unused-function opportunities.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

lambda_client = regional_client("lambda")
cloudwatch_client = regional_client("cloudwatch")

# Legacy Lambda pricing data (per 1M requests and GB-second) - kept for backward compatibility
LAMBDA_PRICING_LEGACY: dict[str, float] = {
    "REQUEST_COST": 0.0000002,  # $0.20 per 1M requests
    "DURATION_COST_X86": 0.0000166667,  # $0.0000166667 per GB-second for x86
    "DURATION_COST_ARM": 0.0000133334,  # $0.0000133334 per GB-second for ARM (Graviton2)
}


@dataclass
class LambdaFunctionMetrics:
    function_name: str
    function_arn: str
    runtime: str
    memory_size: int
    timeout: int
    code_size: int
    last_modified: str
    average_duration: float
    average_memory_utilized: float
    invocation_count: float
    error_count: float
    throttle_count: float
    concurrent_executions: float
    dead_letter_errors: float
    tags: dict[str, str]
    monthly_cost: float
    analysis_date: str
    is_arm: bool = False


def _get_lambda_pricing() -> dict[str, float]:
    """Lambda pricing is consistent across regions, so the standard rates are returned."""
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        logger.info("Using Lambda pricing (consistent across regions)")
    return LAMBDA_PRICING_LEGACY


def analyze_lambda_functions() -> list[OptimizationRecommendation]:
    logger.info("Starting Lambda functions analysis...")
    try:
        functions = _get_all_lambda_functions()
        logger.info("Found %d Lambda functions to analyze", len(functions))

        recommendations: list[OptimizationRecommendation] = []
        for func in functions:
            if not func.get("FunctionName"):
                continue
            try:
                metrics = _get_lambda_metrics(func)
                recommendation = _analyze_lambda_function(metrics)
                if recommendation:
                    recommendations.append(recommendation)
            except Exception:
                logger.exception("Error analyzing Lambda function %s", func.get("FunctionName"))

        logger.info("Generated %d Lambda optimization recommendations", len(recommendations))
        return recommendations
    except Exception:
        # The TypeScript analyzer swallows a failed listing and reports no findings.
        logger.exception("Lambda analysis failed")
        return []


def _get_all_lambda_functions() -> list[dict[str, Any]]:
    functions: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxItems": 50}
        if marker:
            params["Marker"] = marker
        response = lambda_client.list_functions(**params)
        functions.extend(f for f in response.get("Functions") or [] if f.get("FunctionName"))
        marker = response.get("NextMarker")
        if not marker:
            break
    return functions


def _get_lambda_metrics(func: dict[str, Any]) -> LambdaFunctionMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    name: str = func["FunctionName"]

    invocations = _get_lambda_metric(name, "Invocations", start_time, end_time)
    duration = _get_lambda_metric(name, "Duration", start_time, end_time)
    errors = _get_lambda_metric(name, "Errors", start_time, end_time)
    throttles = _get_lambda_metric(name, "Throttles", start_time, end_time)
    concurrent = _get_lambda_metric(name, "ConcurrentExecutions", start_time, end_time)
    dead_letter = _get_lambda_metric(name, "DeadLetterErrors", start_time, end_time)

    total_invocations = _sum(invocations)
    avg_duration = (
        sum(dp.get("Average") or 0 for dp in duration) / len(duration) if duration else 0
    )
    total_errors = _sum(errors)
    total_throttles = _sum(throttles)
    max_concurrent = max((dp.get("Maximum") or 0 for dp in concurrent), default=0.0)
    total_dead_letter = _sum(dead_letter)

    pricing = _get_lambda_pricing()
    architectures = func.get("Architectures") or []
    is_arm = "arm64" in architectures
    duration_rate = pricing["DURATION_COST_ARM"] if is_arm else pricing["DURATION_COST_X86"]
    memory_gb = (func.get("MemorySize") or 128) / 1024
    duration_seconds = avg_duration / 1000
    gb_seconds = memory_gb * duration_seconds * total_invocations

    request_cost = total_invocations * pricing["REQUEST_COST"]
    duration_cost = gb_seconds * duration_rate
    monthly_cost = (request_cost + duration_cost) * (30 / 7)  # Extrapolate 7-day window to monthly

    tags: dict[str, str] = {}
    try:
        details = lambda_client.get_function(FunctionName=name)
        if details.get("Tags"):
            tags.update(details["Tags"])
        # GetFunction returns every tag; no Tags means none.
        record_identity(id=name, tags=details.get("Tags") or {})
    except Exception:
        logger.warning("Could not get tags for function %s", name)

    return LambdaFunctionMetrics(
        function_name=name,
        function_arn=func.get("FunctionArn") or "",
        runtime=func.get("Runtime") or "unknown",
        memory_size=func.get("MemorySize") or 128,
        timeout=func.get("Timeout") or 3,
        code_size=func.get("CodeSize") or 0,
        last_modified=func.get("LastModified") or "",
        average_duration=avg_duration,
        average_memory_utilized=0,  # Would need X-Ray tracing to get actual memory usage
        invocation_count=total_invocations,
        error_count=total_errors,
        throttle_count=total_throttles,
        concurrent_executions=max_concurrent,
        dead_letter_errors=total_dead_letter,
        tags=tags,
        monthly_cost=monthly_cost,
        analysis_date=datetime.now(timezone.utc).isoformat(),
        is_arm=is_arm,
    )


def _sum(datapoints: list[dict[str, Any]]) -> float:
    return sum(dp.get("Sum") or 0 for dp in datapoints)


def _get_lambda_metric(
    function_name: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/Lambda",
        MetricName=metric_name,
        Dimensions=[{"Name": "FunctionName", "Value": function_name}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Sum", "Average", "Maximum"],
    )
    return list(response.get("Datapoints") or [])


def _analyze_lambda_function(metrics: LambdaFunctionMetrics) -> OptimizationRecommendation | None:
    recommendations: list[OptimizationRecommendation] = []

    # Skip functions with exclusion tags
    if is_excluded(metrics.tags):
        return None

    # Memory optimization - if function consistently uses less memory
    if _should_optimize_memory(metrics):
        recommended_memory = _get_recommended_memory(metrics)
        current_cost = metrics.monthly_cost
        new_cost = _calculate_cost_with_new_memory(metrics, recommended_memory)
        savings = current_cost - new_cost

        if savings > 0.1:  # Only recommend if savings > $0.10/month
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=metrics.function_name,
                    resource_type="LAMBDA",
                    current_configuration={
                        "memorySize": metrics.memory_size,
                        "timeout": metrics.timeout,
                        "monthlyCost": current_cost,
                    },
                    recommended_configuration={
                        "memorySize": recommended_memory,
                        "timeout": metrics.timeout,
                    },
                    estimated_monthly_savings=savings,
                    confidence="HIGH" if metrics.average_duration > 0 else "LOW",
                    action_type="OPTIMIZE_MEMORY",
                    reasoning=(
                        f"Function averages {to_fixed(metrics.average_duration, 0)}ms execution "
                        f"time with {js_str(metrics.memory_size)}MB memory. Reducing to "
                        f"{js_str(recommended_memory)}MB could maintain performance while "
                        "reducing costs."
                    ),
                    auto_executable=False,
                    tags=metrics.tags,
                )
            )

    # Timeout optimization - if function never approaches timeout
    if _should_optimize_timeout(metrics):
        recommended_timeout = _get_recommended_timeout(metrics)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=metrics.function_name,
                resource_type="LAMBDA",
                current_configuration={
                    "memorySize": metrics.memory_size,
                    "timeout": metrics.timeout,
                    "monthlyCost": metrics.monthly_cost,
                },
                recommended_configuration={
                    "memorySize": metrics.memory_size,
                    "timeout": recommended_timeout,
                },
                # Timeout doesn't directly affect cost but reduces blast radius
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                action_type="REDUCE_TIMEOUT",
                reasoning=(
                    f"Function averages {to_fixed(metrics.average_duration, 0)}ms but has "
                    f"{js_str(metrics.timeout)}s timeout. Reducing timeout to "
                    f"{js_str(recommended_timeout)}s improves reliability without affecting "
                    "performance."
                ),
                auto_executable=False,
                tags=metrics.tags,
            )
        )

    # Dead function detection - hasn't been invoked recently
    if _is_dead_function(metrics):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=metrics.function_name,
                resource_type="LAMBDA",
                current_configuration={
                    "memorySize": metrics.memory_size,
                    "timeout": metrics.timeout,
                    "monthlyCost": metrics.monthly_cost,
                },
                recommended_configuration={},
                estimated_monthly_savings=metrics.monthly_cost,
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning=(
                    f"Function has had {js_str(metrics.invocation_count)} invocations in the "
                    "last 7 days. Consider removing if no longer needed."
                ),
                auto_executable=False,
                tags=metrics.tags,
            )
        )

    # Only the first finding is reported, as in the TypeScript analyzer.
    return recommendations[0] if recommendations else None


def _should_optimize_memory(metrics: LambdaFunctionMetrics) -> bool:
    # If function is very fast, it might not need much memory
    if metrics.average_duration < 1000 and metrics.memory_size > 256:
        return True
    # If function has consistent low duration relative to memory allocation
    duration_to_memory_ratio = metrics.average_duration / metrics.memory_size
    return duration_to_memory_ratio < 10 and metrics.memory_size > 512  # Less than 10ms per MB


def _get_recommended_memory(metrics: LambdaFunctionMetrics) -> int:
    current = metrics.memory_size
    # Conservative reduction based on execution patterns
    if metrics.average_duration < 500:
        return max(128, math.floor(current * 0.5))
    if metrics.average_duration < 2000:
        return max(128, math.floor(current * 0.75))
    return max(128, math.floor(current * 0.9))


def _calculate_cost_with_new_memory(metrics: LambdaFunctionMetrics, new_memory: int) -> float:
    pricing = _get_lambda_pricing()
    memory_ratio = new_memory / metrics.memory_size

    # Assume duration might increase slightly with less memory
    estimated_new_duration = metrics.average_duration * (1 + (1 - memory_ratio) * 0.1)

    memory_gb = new_memory / 1024
    duration_seconds = estimated_new_duration / 1000
    gb_seconds = memory_gb * duration_seconds * metrics.invocation_count

    request_cost = metrics.invocation_count * pricing["REQUEST_COST"]
    duration_rate = pricing["DURATION_COST_ARM"] if metrics.is_arm else pricing["DURATION_COST_X86"]
    duration_cost = gb_seconds * duration_rate
    return (request_cost + duration_cost) * (30 / 7)  # Extrapolate 7-day window to monthly


def _should_optimize_timeout(metrics: LambdaFunctionMetrics) -> bool:
    avg_duration_seconds = metrics.average_duration / 1000
    timeout_buffer = metrics.timeout - avg_duration_seconds
    # Recommend timeout optimization if timeout is more than 5x average duration
    return timeout_buffer > avg_duration_seconds * 4 and metrics.timeout > 30


def _get_recommended_timeout(metrics: LambdaFunctionMetrics) -> int:
    avg_duration_seconds = metrics.average_duration / 1000
    # Set timeout to 3x average duration, minimum 3 seconds, maximum 900 seconds
    return max(3, min(900, math.ceil(avg_duration_seconds * 3)))


def _is_dead_function(metrics: LambdaFunctionMetrics) -> bool:
    # Consider function dead if no invocations in the analysis period
    return metrics.invocation_count == 0
