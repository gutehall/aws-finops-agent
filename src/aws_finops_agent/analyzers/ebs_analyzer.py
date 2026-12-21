"""EBS Analyzer.

Analyzes EBS volumes for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.data.fallback_pricing import REGIONS as FALLBACK_REGIONS
from aws_finops_agent.identity import record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.utils.js_number import js_str, to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

ec2_client = regional_client("ec2")
cloudwatch_client = regional_client("cloudwatch")

# Legacy EBS pricing per GB/month - eu-west-1, updated 2026-03
EBS_PRICING_LEGACY: dict[str, float] = {
    "gp3": 0.088,
    "gp2": 0.11,
    "io1": 0.131,
    "io2": 0.138,
    "st1": 0.050,
    "sc1": 0.018,
    "standard": 0.05,
}

# Additional per-IOPS/month charge for provisioned IOPS volume types (eu-west-1 baseline)
EBS_IOPS_PRICING_LEGACY: dict[str, float] = {
    "io1": 0.072,
    "io2": 0.074,
}
# gp3 includes 3,000 IOPS and 125 MB/s throughput free; extra capacity is billed monthly.
_GP3_FREE_IOPS = 3000
_GP3_FREE_THROUGHPUT_MBPS = 125
_GP3_EXTRA_IOPS_PRICE = 0.005
_GP3_EXTRA_THROUGHPUT_PRICE = 0.04
_GP3_MAX_IOPS = 16000
# sc1 is for cold, sequential data. Average IOPS below this over the window counts as cold.
_SC1_MAX_AVG_IOPS = 5.0
_IO_WINDOW_DAYS = 7


def _text(value: Any) -> str:
    return "unknown" if value is None else js_str(value)


def _get_ebs_pricing() -> dict[str, float]:
    """EBS volume pricing per GB/month for the current scan region."""
    dynamic_pricing_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_pricing_enabled is not None and dynamic_pricing_enabled.lower() == "true":
        logger.info("Using regional EBS pricing (per GB/month)")
    region_table = (FALLBACK_REGIONS.get(scan_region()) or {}).get("ebs")
    if region_table:
        return {**EBS_PRICING_LEGACY, **region_table}
    return EBS_PRICING_LEGACY


def _volume_cost(volume: dict[str, Any], pricing: dict[str, float]) -> float:
    volume_type = volume.get("VolumeType") or "gp2"
    size_gb = volume.get("Size") or 0
    volume_price = pricing.get(volume_type) or pricing["gp2"]
    cost = size_gb * volume_price
    if volume_type == "gp3":
        extra_iops = max(0, (volume.get("Iops") or _GP3_FREE_IOPS) - _GP3_FREE_IOPS)
        extra_throughput = max(
            0, (volume.get("Throughput") or _GP3_FREE_THROUGHPUT_MBPS) - _GP3_FREE_THROUGHPUT_MBPS
        )
        cost += extra_iops * _GP3_EXTRA_IOPS_PRICE + extra_throughput * _GP3_EXTRA_THROUGHPUT_PRICE
    else:
        iops_price = EBS_IOPS_PRICING_LEGACY.get(volume_type)
        if iops_price:
            cost += (volume.get("Iops") or 0) * iops_price
    return cost


class EBSAnalyzer:
    def __init__(self) -> None:
        self.service_name = "EBS"
        self.version = "1.0.0"
        self.enabled = True
        self.priority = 4

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing EBS volumes...")
        start = time.monotonic()

        volumes = self._get_all_volumes()
        logger.info("Found %d EBS volumes", len(volumes))

        recommendations: list[RightSizingRecommendation] = []
        waste_detected: list[WasteDetectionResult] = []
        total_cost = 0.0
        unattached_count = 0

        pricing = _get_ebs_pricing()

        for volume in volumes:
            if not volume.get("VolumeId"):
                continue
            volume_cost = _volume_cost(volume, pricing)
            total_cost += volume_cost

            # Detect waste
            waste = self._detect_volume_waste(volume, volume_cost)
            if waste:
                waste_detected.append(waste)
                if waste.waste_type == "orphaned":
                    unattached_count += 1

            # Generate recommendation
            rec = self._get_volume_recommendation(volume, volume_cost, pricing)
            if rec:
                recommendations.append(rec)

        return ServiceAnalysisResult(
            service_name=self.service_name,
            analyzed=True,
            resource_count=len(volumes),
            total_monthly_cost=total_cost,
            recommendations=recommendations,
            waste_detected=waste_detected,
            metrics=ServiceMetrics(idle_resources=unattached_count),
            analysis_time=(time.monotonic() - start) * 1000,
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        volumes = self._get_all_volumes()
        pricing = _get_ebs_pricing()
        results: list[WasteDetectionResult] = []
        for volume in volumes:
            waste = self._detect_volume_waste(volume, _volume_cost(volume, pricing))
            if waste:
                results.append(waste)
        return results

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        volumes = self._get_all_volumes()
        pricing = _get_ebs_pricing()
        recommendations: list[RightSizingRecommendation] = []
        for volume in volumes:
            rec = self._get_volume_recommendation(volume, _volume_cost(volume, pricing), pricing)
            if rec:
                recommendations.append(rec)
        return recommendations

    def _get_all_volumes(self) -> list[dict[str, Any]]:
        volumes: list[dict[str, Any]] = []
        paginator = ec2_client.get_paginator("describe_volumes")
        for page in paginator.paginate(PaginationConfig={"PageSize": 500}):
            page_volumes = page.get("Volumes")
            if page_volumes:
                for volume in page_volumes:
                    record_identity(id=volume.get("VolumeId"), tags=volume.get("Tags") or [])
                volumes.extend(page_volumes)
        return volumes

    def _detect_volume_waste(
        self, volume: dict[str, Any], cost: float
    ) -> WasteDetectionResult | None:
        volume_id = volume.get("VolumeId")
        if not volume_id:
            return None

        # Check for unattached volumes
        if volume.get("State") == "available":
            return WasteDetectionResult(
                resource_id=volume_id,
                resource_type="EBS Volume",
                waste_type="orphaned",
                severity="high",
                estimated_monthly_cost=cost,
                description=(
                    f"Unattached {_text(volume.get('VolumeType'))} volume "
                    f"({_text(volume.get('Size'))} GB) - paying for storage but not in use"
                ),
                recommendation="Create snapshot and delete volume if no longer needed",
                auto_remediable=False,
            )
        return None

    def _get_volume_recommendation(
        self, volume: dict[str, Any], cost: float, pricing: dict[str, float]
    ) -> RightSizingRecommendation | None:
        volume_id = volume.get("VolumeId")
        volume_type = volume.get("VolumeType")
        if not volume_id or not volume_type:
            return None

        size_gb = volume.get("Size") or 0
        size = js_str(size_gb)

        # Recommend GP3 if using GP2 (GP3 is cheaper and includes 3,000 IOPS + 125 MB/s)
        if volume_type == "gp2" and size_gb > 0:
            current_cost = cost
            gp2_baseline_iops = max(100, min(16000, size_gb * 3))
            gp3_extra_iops = max(0, gp2_baseline_iops - _GP3_FREE_IOPS)
            gp3_target_throughput = 250 if size_gb > 170 else _GP3_FREE_THROUGHPUT_MBPS
            gp3_extra_throughput = max(0, gp3_target_throughput - _GP3_FREE_THROUGHPUT_MBPS)
            gp3_cost = (
                size_gb * pricing["gp3"]
                + gp3_extra_iops * _GP3_EXTRA_IOPS_PRICE
                + gp3_extra_throughput * _GP3_EXTRA_THROUGHPUT_PRICE
            )
            savings = current_cost - gp3_cost

            if savings > 1:
                # Only recommend if savings > $1/month
                return RightSizingRecommendation(
                    resource_id=volume_id,
                    resource_type="EBS Volume",
                    current_configuration=f"{volume_type} ({size} GB)",
                    recommended_configuration=f"gp3 ({size} GB)",
                    estimated_monthly_savings=savings,
                    confidence="high",
                    reasoning=(
                        f"GP3 volumes are cheaper than GP2 (${js_str(pricing['gp3'])}/GB vs "
                        f"${js_str(pricing['gp2'])}/GB) and offer better baseline performance"
                    ),
                    metrics={
                        "sizeGB": size_gb,
                        "currentCost": current_cost,
                        "recommendedCost": current_cost - savings,
                    },
                )

        # Cold HDD only when measured I/O is low: size alone is not evidence of cold data.
        if volume_type in ("gp2", "gp3") and size_gb > 500:
            usage = _volume_io(volume_id)
            if usage is not None and usage.avg_iops < _SC1_MAX_AVG_IOPS:
                current_cost = cost
                sc1_cost = size_gb * pricing["sc1"]
                savings = current_cost - sc1_cost

                if savings > 10:
                    return RightSizingRecommendation(
                        resource_id=volume_id,
                        resource_type="EBS Volume",
                        current_configuration=f"{volume_type} ({size} GB)",
                        recommended_configuration=f"sc1 ({size} GB)",
                        estimated_monthly_savings=savings,
                        confidence="medium",
                        evidence="share",
                        reasoning=(
                            f"Large volume ({size} GB) averaged {to_fixed(usage.avg_iops, 2)} "
                            "IOPS over 7 days and could use Cold HDD for infrequently accessed "
                            "data. sc1 is a poor fit for random or latency-sensitive I/O."
                        ),
                        metrics={
                            "sizeGB": size_gb,
                            "avgIops": usage.avg_iops,
                            "currentCost": current_cost,
                            "recommendedCost": sc1_cost,
                        },
                    )

        # io1/io2: gp3 is cheaper when provisioned IOPS fit gp3 and measured peaks fit too.
        if volume_type in ("io1", "io2"):
            provisioned = volume.get("Iops") or 0
            if 0 < provisioned <= _GP3_MAX_IOPS:
                usage = _volume_io(volume_id)
                if usage is not None and usage.peak_iops <= _GP3_MAX_IOPS:
                    gp3_iops = max(_GP3_FREE_IOPS, min(_GP3_MAX_IOPS, provisioned))
                    gp3_cost = (
                        size_gb * pricing["gp3"]
                        + max(0, gp3_iops - _GP3_FREE_IOPS) * _GP3_EXTRA_IOPS_PRICE
                    )
                    savings = cost - gp3_cost
                    if savings > 1:
                        return RightSizingRecommendation(
                            resource_id=volume_id,
                            resource_type="EBS Volume",
                            current_configuration=f"{volume_type} ({size} GB, {js_str(provisioned)} IOPS)",
                            recommended_configuration=f"gp3 ({size} GB, {js_str(gp3_iops)} IOPS)",
                            estimated_monthly_savings=savings,
                            confidence="medium",
                            evidence="share",
                            reasoning=(
                                f"{volume_type} volume provisioned at {js_str(provisioned)} IOPS "
                                f"peaked at {to_fixed(usage.peak_iops, 1)} IOPS over 7 days. "
                                "gp3 covers that IOPS range at a lower GB and IOPS price."
                            ),
                            metrics={
                                "sizeGB": size_gb,
                                "provisionedIops": float(provisioned),
                                "peakIops": usage.peak_iops,
                                "currentCost": cost,
                                "recommendedCost": gp3_cost,
                            },
                        )

        return None


class _VolumeIo:
    def __init__(self, avg_iops: float, peak_iops: float) -> None:
        self.avg_iops = avg_iops
        self.peak_iops = peak_iops


def _volume_io(volume_id: str) -> _VolumeIo | None:
    """Average and peak IOPS over 7 days, or None when either metric has no datapoints."""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=_IO_WINDOW_DAYS)
    reads = _volume_ops(volume_id, "VolumeReadOps", start_time, end_time)
    writes = _volume_ops(volume_id, "VolumeWriteOps", start_time, end_time)
    if not reads or not writes:
        return None
    by_hour: dict[datetime, float] = {}
    for point in reads + writes:
        stamp = point.get("Timestamp")
        if stamp is None:
            continue
        by_hour[stamp] = by_hour.get(stamp, 0.0) + float(point.get("Sum") or 0)
    if not by_hour:
        return None
    hourly_iops = [ops / 3600 for ops in by_hour.values()]
    window_seconds = _IO_WINDOW_DAYS * 86400
    total_ops = sum(by_hour.values())
    return _VolumeIo(avg_iops=total_ops / window_seconds, peak_iops=max(hourly_iops))


def _volume_ops(
    volume_id: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/EBS",
        MetricName=metric_name,
        Dimensions=[{"Name": "VolumeId", "Value": volume_id}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,
        Statistics=["Sum"],
    )
    return list(response.get("Datapoints") or [])
