"""Right-Sizing Service.

Right-sizes AWS resources from utilisation metrics and cost.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Literal

from aws_finops_agent.utils.js_number import js_div, js_str, to_fixed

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

    current_size: str
    recommended_size: str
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
        current_size: str,
        metrics: UtilizationMetrics,
        available_sizes: list[InstanceTypeInfo],
        headroom_percent: float = 30,
    ) -> RightSizingRecommendation | None:
        """Right-size on CPU and memory utilisation percentages (0-100). The current size is
        found by instance type only: matching on vCPU, memory or cost could pick another row.
        """
        current = next(
            (s for s in available_sizes if s.instance_type and s.instance_type == current_size),
            None,
        )
        if current is None:
            logger.warning("Current size %s not found in available sizes", current_size)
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

        return RightSizingRecommendation(
            current_size=current_size,
            recommended_size=recommended.instance_type,
            confidence=confidence,
            reasoning=self._generate_reasoning(metrics, current, recommended, savings_percentage),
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


def right_size_resource(
    current_size: str,
    metrics: UtilizationMetrics,
    available_sizes: list[InstanceTypeInfo],
) -> RightSizingRecommendation | None:
    """Right-size with the default headroom."""
    return RightSizingService().right_size_compute_resource(current_size, metrics, available_sizes)
