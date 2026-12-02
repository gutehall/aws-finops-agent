"""Fargate Analyzer.

Analyzes running Fargate tasks for over-provisioned CPU and memory, long-running tasks,
and tasks without utilization metrics.
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, tag_map
from aws_finops_agent.models import OptimizationAction, OptimizationConfidence, OptimizationRecommendation
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_round, js_str, to_fixed

logger = logging.getLogger(__name__)

ecs_client = regional_client("ecs")
cloudwatch_client = regional_client("cloudwatch")

PricingType = Literal["vcpu", "memory"]
Architecture = Literal["x86_64", "arm64"]

# Embedded fallback prices (per-hour, updated 2026-03)
FARGATE_FALLBACK_PRICING: dict[str, dict[str, float]] = {
    "vcpu": {"x86_64": 0.04048, "arm64": 0.03238},
    "memory": {"x86_64": 0.004445, "arm64": 0.003560},
}

_INT_PREFIX = re.compile(r"\s*[+-]?\d+")


def _parse_int(value: str) -> float:
    """`parseInt(value)`: the leading integer, else NaN."""
    match = _INT_PREFIX.match(value)
    return float(int(match.group(0))) if match else math.nan


def _get_fargate_pricing(
    pricing_type: PricingType, region: str, architecture: Architecture = "x86_64"
) -> PriceQuote:
    """Fargate per-hour pricing (not monthly) for vCPU or memory."""
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            quote = get_pricing_service().quote_fargate_price(pricing_type, region, architecture)
            logger.info(
                "Dynamic Fargate pricing: %s %s in %s = $%s/hour",
                pricing_type, architecture, region, quote.price,
            )
            return quote
        except Exception as error:
            logger.warning(
                "Failed to fetch dynamic Fargate pricing, using embedded fallback: %s", error
            )
    return legacy_price(FARGATE_FALLBACK_PRICING[pricing_type][architecture])


def analyze_fargate_tasks() -> list[OptimizationRecommendation]:
    logger.info("Starting Fargate cost analysis...")
    tasks = _get_all_fargate_tasks()
    logger.info("Found %d Fargate tasks to analyze", len(tasks))

    recommendations: list[OptimizationRecommendation] = []
    for task in tasks:
        if not task.get("taskArn"):
            continue
        try:
            recommendation = _analyze_fargate_task(task)
            if recommendation:
                recommendations.append(recommendation)
        except Exception:
            logger.exception("Error analyzing Fargate task %s", task.get("taskArn"))
    return recommendations


def _get_all_fargate_tasks() -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    cluster_arns: list[str] = []
    cluster_token: str | None = None
    while True:
        cluster_params: dict[str, Any] = {"maxResults": 100}
        if cluster_token:
            cluster_params["nextToken"] = cluster_token
        clusters_response = ecs_client.list_clusters(**cluster_params)
        cluster_arns.extend(clusters_response.get("clusterArns") or [])
        cluster_token = clusters_response.get("nextToken")
        if not cluster_token:
            break

    for cluster_arn in cluster_arns:
        try:
            task_arns: list[str] = []
            task_token: str | None = None
            while True:
                task_params: dict[str, Any] = {
                    "cluster": cluster_arn,
                    "launchType": "FARGATE",
                    "maxResults": 100,
                }
                if task_token:
                    task_params["nextToken"] = task_token
                tasks_response = ecs_client.list_tasks(**task_params)
                task_arns.extend(tasks_response.get("taskArns") or [])
                task_token = tasks_response.get("nextToken")
                if not task_token:
                    break
            for start in range(0, len(task_arns), 100):
                batch = task_arns[start : start + 100]
                described = ecs_client.describe_tasks(
                    cluster=cluster_arn, tasks=batch, include=["TAGS"]
                )
                tasks.extend(described.get("tasks") or [])
        except Exception:
            logger.exception("Error getting tasks from cluster %s", cluster_arn)
    return tasks


def _analyze_fargate_task(task: dict[str, Any]) -> OptimizationRecommendation | None:
    task_arn = task.get("taskArn")
    task_definition_arn = task.get("taskDefinitionArn")
    if not task_arn or not task_definition_arn:
        return None

    # Skip tasks with exclusion tags
    if is_excluded(tag_map(task.get("tags"))):
        logger.info("Skipping Fargate task %s - has exclusion tag", task_arn)
        return None

    task_definition = _get_task_definition(task_definition_arn)
    if not task_definition:
        return None

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    task_id = _last_segment(task_arn)
    cluster_name = _last_segment(task.get("clusterArn") or "")
    if not task_id or not cluster_name:
        return None

    group = task.get("group") or ""
    service_name = group.removeprefix("service:") if group.startswith("service:") else None

    cpu_metrics = _get_fargate_task_metrics(
        cluster_name, service_name, task_id, "CPUUtilization", start_time, end_time
    )
    memory_metrics = _get_fargate_task_metrics(
        cluster_name, service_name, task_id, "MemoryUtilization", start_time, end_time
    )

    return _generate_fargate_recommendation(
        task_arn,
        task.get("clusterArn") or "",
        task_definition,
        avg_cpu=_calculate_average(cpu_metrics),
        max_cpu=_max_average(cpu_metrics),
        avg_memory=_calculate_average(memory_metrics),
        max_memory=_max_average(memory_metrics),
        task_status=task.get("lastStatus") or "unknown",
        created_at=task.get("createdAt"),
        tags=task.get("tags") or [],
    )


def _get_task_definition(task_definition_arn: str) -> dict[str, Any] | None:
    try:
        response = ecs_client.describe_task_definition(taskDefinition=task_definition_arn)
        return response.get("taskDefinition") or None
    except Exception:
        logger.exception("Error getting task definition %s", task_definition_arn)
        return None


def _get_fargate_task_metrics(
    cluster_name: str,
    service_name: str | None,
    task_id: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    dimensions = [{"Name": "ClusterName", "Value": cluster_name}]
    if service_name:
        dimensions.insert(0, {"Name": "ServiceName", "Value": service_name})
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/ECS",
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,  # 1 hour
            Statistics=["Average", "Maximum"],
        )
        return list(response.get("Datapoints") or [])
    except Exception as error:
        # CloudWatch metrics might not be available for short-lived tasks
        logger.warning("No metrics available for task %s: %s", task_id, error)
        return []


def _last_segment(arn: str) -> str:
    return arn.split("/")[-1]


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(p.get("Average") or 0 for p in datapoints) / len(datapoints)


def _max_average(datapoints: list[dict[str, Any]]) -> float:
    # Math.max() of an empty list is -Infinity.
    return max((p.get("Average") or 0 for p in datapoints), default=-math.inf)


def _generate_fargate_recommendation(
    task_arn: str,
    cluster_arn: str,
    task_definition: dict[str, Any],
    *,
    avg_cpu: float,
    max_cpu: float,
    avg_memory: float,
    max_memory: float,
    task_status: str,
    created_at: datetime | None,
    tags: list[dict[str, Any]],
) -> OptimizationRecommendation | None:
    current_cpu = _parse_int(task_definition.get("cpu") or "0")
    current_memory_mb = _parse_int(task_definition.get("memory") or "0")
    current_memory_gb = current_memory_mb / 1024

    if not current_cpu or math.isnan(current_cpu) or not current_memory_gb or math.isnan(
        current_memory_gb
    ):
        return None

    recommended_cpu = current_cpu
    recommended_memory_gb = current_memory_gb
    reasoning = ""
    confidence: OptimizationConfidence = "MEDIUM"
    action_type: OptimizationAction = "RESIZE"

    # Check for over-provisioned CPU
    if 0 < avg_cpu < 25 and max_cpu < 50:
        if current_cpu == 1024:
            recommended_cpu = 512  # 1 vCPU -> 0.5 vCPU
        elif current_cpu == 2048:
            recommended_cpu = 1024  # 2 vCPU -> 1 vCPU
        elif current_cpu == 4096:
            recommended_cpu = 2048  # 4 vCPU -> 2 vCPU

        if recommended_cpu != current_cpu:
            reasoning = f"CPU over-provisioned: avg {to_fixed(avg_cpu, 1)}% utilization"
            confidence = "HIGH"

    # Check for over-provisioned memory
    if 0 < avg_memory < 25 and max_memory < 50:
        # Suggest smaller memory allocation (keeping valid Fargate combinations)
        memory_reduction = math.floor(current_memory_gb * 0.5)
        if memory_reduction >= 0.5:  # Minimum 0.5GB for Fargate
            recommended_memory_gb = max(0.5, memory_reduction)
            if recommended_memory_gb != current_memory_gb:
                memory_reason = (
                    f"Memory over-provisioned: avg {to_fixed(avg_memory, 1)}% utilization"
                )
                reasoning = f"{reasoning}, {memory_reason}" if reasoning else memory_reason
                confidence = "HIGH"

    # Check for long-running tasks that might be better on EC2
    if created_at:
        hours_running = (datetime.now(timezone.utc) - created_at) / timedelta(hours=1)
        if hours_running > 24 * 30:  # Running for more than 30 days
            reasoning = (
                f"Long-running task ({math.floor(hours_running / 24)} days) - consider EC2 for "
                "cost savings"
            )
            action_type = "MODIFY"
            confidence = "MEDIUM"

    # Check for tasks with no metrics (possibly short-lived or unused)
    if avg_cpu == 0 and avg_memory == 0:
        reasoning = "No utilization metrics available - possibly unused or very short-lived task"
        action_type = "TERMINATE"
        confidence = "MEDIUM"

    if (
        recommended_cpu == current_cpu
        and recommended_memory_gb == current_memory_gb
        and action_type == "RESIZE"
    ):
        return None  # No optimization needed

    # Graviton2/ARM64 is ~20% cheaper
    task_region = scan_region()
    runtime_platform = task_definition.get("runtimePlatform") or {}
    cpu_architecture_name = runtime_platform.get("cpuArchitecture")
    if cpu_architecture_name is None:
        cpu_architecture_name = "X86_64"
    cpu_architecture: Architecture = (
        "arm64" if cpu_architecture_name.upper() == "ARM64" else "x86_64"
    )
    vcpu_quote = _get_fargate_pricing("vcpu", task_region, cpu_architecture)
    memory_quote = _get_fargate_pricing("memory", task_region, cpu_architecture)
    vcpu_price = vcpu_quote.price
    memory_price = memory_quote.price

    current_hourly = (current_cpu / 1024) * vcpu_price + current_memory_gb * memory_price
    recommended_hourly = (
        0
        if action_type == "TERMINATE"
        else (recommended_cpu / 1024) * vcpu_price + recommended_memory_gb * memory_price
    )
    monthly_savings = (current_hourly - recommended_hourly) * 730
    if monthly_savings <= 0:
        return None

    current_configuration: dict[str, Any] = {
        "taskArn": task_arn,
        "clusterArn": cluster_arn,
        "cpu": f"{js_str(current_cpu)} ({js_str(current_cpu / 1024)} vCPU)",
        "memory": f"{js_str(current_memory_mb)}MB ({js_str(current_memory_gb)}GB)",
    }
    if task_definition.get("taskDefinitionArn") is not None:
        current_configuration["taskDefinitionArn"] = task_definition["taskDefinitionArn"]
    current_configuration["status"] = task_status

    tag_out: dict[str, str] = {}
    for tag in tags:
        if tag.get("key") and tag.get("value"):
            tag_out[tag["key"]] = tag["value"]

    return OptimizationRecommendation(
        resource_id=_last_segment(task_arn) or task_arn,
        resource_type="FARGATE",
        current_configuration=current_configuration,
        recommended_configuration={}
        if action_type == "TERMINATE"
        else {
            "cpu": f"{js_str(recommended_cpu)} ({js_str(recommended_cpu / 1024)} vCPU)",
            "memory": (
                f"{js_str(js_round(recommended_memory_gb * 1024))}MB "
                f"({js_str(recommended_memory_gb)}GB)"
            ),
        },
        estimated_monthly_savings=monthly_savings,
        price_source=combined_source(vcpu_quote, memory_quote),
        confidence=confidence,
        action_type=action_type,
        reasoning=reasoning,
        auto_executable=False,  # Fargate changes require task definition updates
        tags=tag_out,
    )
