"""Fargate Analyzer.

Owns Fargate tasks that no ECS service runs (RunTask, scheduled tasks). Tasks run by an
ECS service, and their cost, belong to the ECS analyzer (`ecs_comprehensive_analyzer`),
which right-sizes them per service with `recommend_fargate_size`.

AWS/ECS has CPU and memory metrics per cluster or per service only, never per task. A
standalone task therefore has no utilization data of its own and gets no utilization-based
finding.
"""

from __future__ import annotations

import logging
import math
from typing import Any

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

ecs_client = regional_client("ecs")

# Valid Fargate memory (GB) per CPU unit count: (minimum, maximum, step).
# https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html
_FARGATE_MEMORY_GB: dict[int, tuple[float, float, float]] = {
    256: (0.5, 2, 0.5),  # 0.5, 1 or 2 GB: 1.5 is not valid (handled below)
    512: (1, 4, 1),
    1024: (2, 8, 1),
    2048: (4, 16, 1),
    4096: (8, 30, 1),
    8192: (16, 60, 4),
    16384: (32, 120, 8),
}

# One CPU step down for an over-provisioned task.
_SMALLER_CPU: dict[int, int] = {1024: 512, 2048: 1024, 4096: 2048}


def _valid_memory_gb(cpu: float, wanted_gb: float) -> float | None:
    """The smallest valid Fargate memory size >= `wanted_gb` for `cpu` units, else None."""
    limits = _FARGATE_MEMORY_GB.get(int(cpu))
    if limits is None:
        return None
    low, high, step = limits
    memory = max(low, math.ceil(wanted_gb / step) * step)
    if int(cpu) == 256 and memory == 1.5:
        memory = 2
    return memory if memory <= high else None


def recommend_fargate_size(
    cpu: float,
    memory_gb: float,
    *,
    avg_cpu: float,
    max_cpu: float,
    avg_memory: float,
    max_memory: float,
) -> tuple[float, float, str] | None:
    """A smaller valid Fargate size (cpu units, memory GB, reasoning) for tasks with this
    measured utilization, or None when no smaller valid size fits."""
    recommended_cpu = cpu
    cpu_reason = ""
    if 0 < avg_cpu < 25 and max_cpu < 50 and int(cpu) in _SMALLER_CPU:
        recommended_cpu = _SMALLER_CPU[int(cpu)]
        cpu_reason = f"CPU over-provisioned: avg {to_fixed(avg_cpu, 1)}% utilization"

    memory_low = 0 < avg_memory < 25 and max_memory < 50
    wanted_gb = memory_gb * 0.5 if memory_low else memory_gb
    recommended_gb = _valid_memory_gb(recommended_cpu, wanted_gb)
    if recommended_gb is None or recommended_gb > memory_gb:
        # No valid memory size for the smaller CPU (or it needs more memory): keep the CPU.
        recommended_cpu, cpu_reason = cpu, ""
        recommended_gb = _valid_memory_gb(cpu, wanted_gb)
    if recommended_gb is None or recommended_gb > memory_gb:
        recommended_gb = memory_gb

    reasons = [cpu_reason] if cpu_reason else []
    if recommended_gb < memory_gb:
        reasons.append(f"Memory over-provisioned: avg {to_fixed(avg_memory, 1)}% utilization")
    if not reasons:
        return None
    return recommended_cpu, recommended_gb, ", ".join(reasons)


def analyze_fargate_tasks() -> list[OptimizationRecommendation]:
    """Standalone Fargate tasks only (see the module docstring); currently finds nothing."""
    logger.info("Starting Fargate cost analysis...")
    tasks = _get_all_fargate_tasks()
    standalone = [
        t for t in tasks if t.get("taskArn") and not (t.get("group") or "").startswith("service:")
    ]
    logger.info(
        "Found %d Fargate tasks, %d not run by an ECS service; service tasks are analyzed by "
        "the ECS analyzer and standalone tasks have no per-task utilization metrics",
        len(tasks), len(standalone),
    )
    return []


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
        except Exception as error:
            skip_failed_resource("Fargate", cluster_arn, error)
    return tasks
