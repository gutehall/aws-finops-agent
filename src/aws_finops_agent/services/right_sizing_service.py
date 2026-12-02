"""Right-Sizing Service.

Right-sizes AWS resources from utilisation metrics and cost.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from typing import Literal

from aws_finops_agent.utils.js_number import js_div, js_str, js_truthy, to_fixed

logger = logging.getLogger(__name__)

Level = Literal["HIGH", "MEDIUM", "LOW"]


@dataclass
class UtilizationMetrics:
    avg_cpu: float
    max_cpu: float
    min_cpu: float
    avg_memory: float
    max_memory: float
    min_memory: float
    sample_count: float
    time_range_days: float
    avg_network_in: float | None = None
    avg_network_out: float | None = None


@dataclass
class RightSizingRecommendation:
    """A right-sizing result of this service (not the report's finding model)."""

    current_size: str | float
    recommended_size: str | float
    confidence: Level
    reasoning: str
    estimated_savings: float
    estimated_savings_percentage: float
    risk_level: Level


@dataclass
class InstanceTypeInfo:
    v_cpus: float
    memory_gb: float
    network_performance: str
    cost_per_month: float
    instance_type: str = ""


class RightSizingService:
    def right_size_compute_resource(
        self,
        current_size: str | float,
        metrics: UtilizationMetrics,
        available_sizes: list[InstanceTypeInfo],
        headroom_percent: float = 30,
    ) -> RightSizingRecommendation | None:
        """Right-size on CPU and memory utilisation percentages (0-100)."""
        if isinstance(current_size, str):
            current = next(
                (s for s in available_sizes if s.instance_type == current_size),
                None,
            )
        else:
            current = next(
                (
                    s
                    for s in available_sizes
                    if s.v_cpus == current_size
                    or s.memory_gb == current_size
                    or s.cost_per_month == current_size
                ),
                None,
            )
        if current is None:
            logger.warning("Current size %s not found in available sizes", js_str(current_size))
            return None

        headroom_factor = 1 + headroom_percent / 100
        required_cpu = current.v_cpus * (metrics.max_cpu / 100) * headroom_factor
        required_memory = current.memory_gb * (metrics.max_memory / 100) * headroom_factor

        recommended = self._find_best_instance(
            required_cpu, required_memory, available_sizes, current
        )
        if recommended is None or recommended.cost_per_month >= current.cost_per_month:
            return None  # No better option found

        savings = current.cost_per_month - recommended.cost_per_month
        savings_percentage = js_div(savings, current.cost_per_month) * 100

        confidence = self._calculate_confidence(metrics, required_cpu, required_memory, recommended)
        risk_level = self._calculate_risk_level(metrics, current, recommended)

        recommended_size: str | float
        if recommended.instance_type:
            recommended_size = recommended.instance_type
        else:
            recommended_size = recommended.v_cpus
            if not js_truthy(recommended_size):
                recommended_size = recommended.memory_gb
            if not js_truthy(recommended_size):
                recommended_size = recommended.cost_per_month

        return RightSizingRecommendation(
            current_size=current_size,
            recommended_size=recommended_size,
            confidence=confidence,
            reasoning=self._generate_reasoning(metrics, current, recommended, savings_percentage),
            estimated_savings=savings,
            estimated_savings_percentage=savings_percentage,
            risk_level=risk_level,
        )

    def right_size_cluster(
        self,
        current_node_count: int,
        metrics: UtilizationMetrics,
        cost_per_node: float,
        min_nodes: int = 1,
        max_nodes: int | None = None,
    ) -> RightSizingRecommendation | None:
        """Right-size on node count (clusters)."""
        cpu_based_nodes = math.ceil(current_node_count * (metrics.max_cpu / 100) * 1.3)
        memory_based_nodes = math.ceil(current_node_count * (metrics.max_memory / 100) * 1.3)
        node_cap: float = max_nodes if max_nodes else math.inf
        needed_nodes = max(cpu_based_nodes, memory_based_nodes)
        recommended_nodes: float = max(min_nodes, min(needed_nodes, node_cap))

        if recommended_nodes >= current_node_count:
            return None  # No downsizing opportunity

        current_cost = current_node_count * cost_per_node
        recommended_cost = recommended_nodes * cost_per_node
        savings = current_cost - recommended_cost
        savings_percentage = (savings / current_cost) * 100

        # Only recommend significant savings.
        if savings_percentage < 10 or savings < 20:
            return None

        confidence = self._calculate_cluster_confidence(
            metrics, current_node_count, recommended_nodes
        )
        risk_level = self._calculate_cluster_risk(metrics, current_node_count, recommended_nodes)

        return RightSizingRecommendation(
            current_size=current_node_count,
            recommended_size=recommended_nodes,
            confidence=confidence,
            reasoning=self._generate_cluster_reasoning(
                metrics, current_node_count, recommended_nodes, savings_percentage
            ),
            estimated_savings=savings,
            estimated_savings_percentage=savings_percentage,
            risk_level=risk_level,
        )

    @staticmethod
    def _find_best_instance(
        required_cpu: float,
        required_memory: float,
        available_sizes: list[InstanceTypeInfo],
        current: InstanceTypeInfo,
    ) -> InstanceTypeInfo | None:
        suitable = [
            s for s in available_sizes if s.v_cpus >= required_cpu and s.memory_gb >= required_memory
        ]
        if not suitable:
            return None
        # The cheapest suitable instance; the first one wins a tie.
        cheapest = suitable[0]
        for candidate in suitable[1:]:
            if candidate.cost_per_month < cheapest.cost_per_month:
                cheapest = candidate
        # Only recommend one cheaper than the current instance.
        if cheapest.cost_per_month >= current.cost_per_month:
            return None
        return cheapest

    @staticmethod
    def _calculate_confidence(
        metrics: UtilizationMetrics,
        required_cpu: float,
        required_memory: float,
        recommended: InstanceTypeInfo,
    ) -> Level:
        # HIGH: > 500 samples, low variance, and 20-40% headroom on the recommended size.
        cpu_variance = metrics.max_cpu - metrics.min_cpu
        memory_variance = metrics.max_memory - metrics.min_memory
        cpu_headroom = js_div(recommended.v_cpus - required_cpu, required_cpu) * 100
        memory_headroom = js_div(recommended.memory_gb - required_memory, required_memory) * 100

        if (
            metrics.sample_count > 500
            and cpu_variance < 30
            and memory_variance < 30
            and 20 <= cpu_headroom <= 40
            and 20 <= memory_headroom <= 40
        ):
            return "HIGH"
        if metrics.sample_count > 200 and cpu_variance < 50 and 15 <= memory_headroom <= 50:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _calculate_risk_level(
        metrics: UtilizationMetrics, current: InstanceTypeInfo, recommended: InstanceTypeInfo
    ) -> Level:
        cpu_reduction = js_div(current.v_cpus - recommended.v_cpus, current.v_cpus) * 100
        memory_reduction = (
            js_div(current.memory_gb - recommended.memory_gb, current.memory_gb) * 100
        )
        # HIGH when cutting by > 50% or when utilisation is close to the maximum.
        if cpu_reduction > 50 or memory_reduction > 50:
            return "HIGH"
        if metrics.max_cpu > 90 or metrics.max_memory > 90:
            return "HIGH"
        if cpu_reduction > 30 or memory_reduction > 30 or metrics.max_cpu > 80:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _calculate_cluster_confidence(
        metrics: UtilizationMetrics, current_nodes: float, recommended_nodes: float
    ) -> Level:
        reduction_percent = ((current_nodes - recommended_nodes) / current_nodes) * 100
        cpu_variance = metrics.max_cpu - metrics.min_cpu
        if reduction_percent <= 30 and cpu_variance < 20 and metrics.sample_count > 500:
            return "HIGH"
        if reduction_percent <= 50 and metrics.sample_count > 200:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _calculate_cluster_risk(
        metrics: UtilizationMetrics, current_nodes: float, recommended_nodes: float
    ) -> Level:
        reduction_percent = ((current_nodes - recommended_nodes) / current_nodes) * 100
        if reduction_percent > 50 or metrics.max_cpu > 85:
            return "HIGH"
        if reduction_percent > 30 or metrics.max_cpu > 75:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _generate_reasoning(
        metrics: UtilizationMetrics,
        current: InstanceTypeInfo,
        recommended: InstanceTypeInfo,
        savings_percentage: float,
    ) -> str:
        curr_label = f"{current.instance_type} " if current.instance_type else ""
        rec_label = f"{recommended.instance_type} (" if recommended.instance_type else ""
        rec_close = ")" if recommended.instance_type else ""
        return (
            f"Current instance {curr_label}({js_str(current.v_cpus)} vCPU, "
            f"{js_str(current.memory_gb)}GB) is oversized. "
            f"Average CPU: {to_fixed(metrics.avg_cpu, 1)}%, Max: {to_fixed(metrics.max_cpu, 1)}%. "
            f"Average Memory: {to_fixed(metrics.avg_memory, 1)}%, "
            f"Max: {to_fixed(metrics.max_memory, 1)}%. "
            f"Recommended: {rec_label}{js_str(recommended.v_cpus)} vCPU, "
            f"{js_str(recommended.memory_gb)}GB{rec_close} "
            "instance would save "
            f"${to_fixed(current.cost_per_month - recommended.cost_per_month, 2)}/month "
            f"({to_fixed(savings_percentage, 1)}% savings)."
        )

    @staticmethod
    def _generate_cluster_reasoning(
        metrics: UtilizationMetrics,
        current_nodes: float,
        recommended_nodes: float,
        savings_percentage: float,
    ) -> str:
        return (
            f"Cluster is oversized with {js_str(current_nodes)} nodes. "
            f"Average CPU: {to_fixed(metrics.avg_cpu, 1)}%, Max: {to_fixed(metrics.max_cpu, 1)}%. "
            f"Average Memory: {to_fixed(metrics.avg_memory, 1)}%, "
            f"Max: {to_fixed(metrics.max_memory, 1)}%. "
            f"Right-sizing to {js_str(recommended_nodes)} nodes would save "
            f"{to_fixed(savings_percentage, 1)}% while maintaining "
            "adequate capacity for peak loads."
        )

    @staticmethod
    def suggest_instance_family_migration(
        current_family: str, metrics: UtilizationMetrics, available_families: list[str]
    ) -> str | None:
        """Suggest a family (c, r or m) from whether the instance is CPU- or memory-bound."""
        cpu = metrics.avg_cpu
        memory = metrics.avg_memory
        # High CPU, low memory: compute-optimised.
        if cpu > 70 and memory < 50 and "c" in available_families:
            return "c"
        # High memory, low CPU: memory-optimised.
        if memory > 70 and cpu < 50 and "r" in available_families:
            return "r"
        # Balanced: general purpose.
        if cpu < 70 and memory < 70 and "m" in available_families:
            return "m"
        return None


def right_size_resource(
    current_size: str | float,
    metrics: UtilizationMetrics,
    available_sizes: list[InstanceTypeInfo],
) -> RightSizingRecommendation | None:
    """Right-size with the default headroom."""
    return RightSizingService().right_size_compute_resource(current_size, metrics, available_sizes)
