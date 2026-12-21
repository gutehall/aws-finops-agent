"""EC2 Analyzer.

Analyzes EC2 instances for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, cast

from aws_finops_agent.analyzers.partial_failures import (
    collect_partial_warnings,
    skip_failed_resource,
)
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.data.fallback_pricing import REGIONS
from aws_finops_agent.identity import record_identity
from aws_finops_agent.models import (
    Confidence,
    PriceSource,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    AWSPricingService,
    PriceQuote,
    combined_source,
    ec2_price_attributes,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.services.reserved_instance_recommender import get_ri_recommendations
from aws_finops_agent.services.right_sizing_service import (
    InstanceTypeInfo,
    RightSizingService,
    UtilizationMetrics,
)
from aws_finops_agent.services.savings_plans_service import SavingsPlansService
from aws_finops_agent.utils.js_number import js_str, to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

ec2_client = regional_client("ec2")
cloudwatch_client = regional_client("cloudwatch")

# Maps x86 instance families to their Graviton equivalents (same size suffix, same memory/vCPU).
# Only families with a 1:1 size-compatible Graviton counterpart are included.
GRAVITON_FAMILY_MAP: dict[str, str] = {
    "t3": "t4g",
    "t3a": "t4g",
    "m5": "m6g",
    "m5a": "m6g",
    "m6i": "m6g",
    "c5": "c6g",
    "c5a": "c6g",
    "c6i": "c6g",
    "r5": "r6g",
    "r5a": "r6g",
    "r6i": "r6g",
}

# Known Graviton / ARM64 families: instances already on these need no migration recommendation.
GRAVITON_FAMILIES = frozenset(
    {
        "t4g",
        "m6g", "m7g",
        "c6g", "c7g",
        "r6g", "r7g",
        "x2gd",
        "im4gn", "is4gen",
        "hpc7g",
    }
)

# Legacy EC2 pricing (hourly rate * 730 hours/month) - eu-west-1 on-demand Linux, updated 2026-03
EC2_PRICING_LEGACY: dict[str, float] = {
    # T3 (burstable, x86)
    "t3.nano": 0.0058 * 730,
    "t3.micro": 0.0116 * 730,
    "t3.small": 0.0232 * 730,
    "t3.medium": 0.0464 * 730,
    "t3.large": 0.0928 * 730,
    "t3.xlarge": 0.1856 * 730,
    "t3.2xlarge": 0.3712 * 730,
    # T4g (Graviton2, burstable: ~20% cheaper than T3)
    "t4g.nano": 0.0042 * 730,
    "t4g.micro": 0.0084 * 730,
    "t4g.small": 0.0168 * 730,
    "t4g.medium": 0.0336 * 730,
    "t4g.large": 0.0672 * 730,
    "t4g.xlarge": 0.1344 * 730,
    "t4g.2xlarge": 0.2688 * 730,
    # M5 (general purpose)
    "m5.large": 0.107 * 730,
    "m5.xlarge": 0.214 * 730,
    "m5.2xlarge": 0.428 * 730,
    "m5.4xlarge": 0.856 * 730,
    # M6g (Graviton2, general purpose: ~20% cheaper than M5)
    "m6g.medium": 0.0432 * 730,
    "m6g.large": 0.0864 * 730,
    "m6g.xlarge": 0.1728 * 730,
    "m6g.2xlarge": 0.3456 * 730,
    "m6g.4xlarge": 0.6912 * 730,
    # M7g (Graviton3, general purpose)
    "m7g.medium": 0.0459 * 730,
    "m7g.large": 0.0918 * 730,
    "m7g.xlarge": 0.1836 * 730,
    "m7g.2xlarge": 0.3672 * 730,
    # C5 (compute optimised)
    "c5.large": 0.096 * 730,
    "c5.xlarge": 0.192 * 730,
    "c5.2xlarge": 0.384 * 730,
    # C6g (Graviton2, compute optimised: ~20% cheaper than C5)
    "c6g.medium": 0.0386 * 730,
    "c6g.large": 0.0772 * 730,
    "c6g.xlarge": 0.1544 * 730,
    "c6g.2xlarge": 0.3088 * 730,
    # R5 (memory optimised)
    "r5.large": 0.148 * 730,
    "r5.xlarge": 0.296 * 730,
    "r5.2xlarge": 0.592 * 730,
    # R6g (Graviton2, memory optimised: ~20% cheaper than R5)
    "r6g.medium": 0.0604 * 730,
    "r6g.large": 0.1208 * 730,
    "r6g.xlarge": 0.2416 * 730,
    "r6g.2xlarge": 0.4832 * 730,
}

# Common instance type mappings (simplified - in production, fetch from EC2 DescribeInstanceTypes)
_INSTANCE_TYPE_SPECS: dict[str, tuple[float, float]] = {
    # T3 burstable
    "t3.nano": (2, 0.5),
    "t3.micro": (2, 1),
    "t3.small": (2, 2),
    "t3.medium": (2, 4),
    "t3.large": (2, 8),
    "t3.xlarge": (4, 16),
    "t3.2xlarge": (8, 32),
    # M5 general purpose
    "m5.large": (2, 8),
    "m5.xlarge": (4, 16),
    "m5.2xlarge": (8, 32),
    "m5.4xlarge": (16, 64),
    # M6g Graviton2 general purpose
    "m6g.medium": (1, 4),
    "m6g.large": (2, 8),
    "m6g.xlarge": (4, 16),
    "m6g.2xlarge": (8, 32),
    "m6g.4xlarge": (16, 64),
    # M7g Graviton3 general purpose
    "m7g.medium": (1, 4),
    "m7g.large": (2, 8),
    "m7g.xlarge": (4, 16),
    "m7g.2xlarge": (8, 32),
    # C5 compute optimised
    "c5.large": (2, 4),
    "c5.xlarge": (4, 8),
    "c5.2xlarge": (8, 16),
    # C6g Graviton2 compute optimised
    "c6g.medium": (1, 2),
    "c6g.large": (2, 4),
    "c6g.xlarge": (4, 8),
    "c6g.2xlarge": (8, 16),
    # R5 memory optimised
    "r5.large": (2, 16),
    "r5.xlarge": (4, 32),
    "r5.2xlarge": (8, 64),
    # R6g Graviton2 memory optimised
    "r6g.medium": (1, 8),
    "r6g.large": (2, 16),
    "r6g.xlarge": (4, 32),
    "r6g.2xlarge": (8, 64),
}

# Basic right-sizing steps when the sophisticated service gives no answer.
_DOWNSIZE: dict[str, str] = {
    "t3.2xlarge": "t3.xlarge",
    "t3.xlarge": "t3.large",
    "t3.large": "t3.medium",
    "t3.medium": "t3.small",
    "m5.4xlarge": "m5.2xlarge",
    "m5.2xlarge": "m5.xlarge",
    "m5.xlarge": "m5.large",
    "c5.2xlarge": "c5.xlarge",
    "c5.xlarge": "c5.large",
    "r5.2xlarge": "r5.xlarge",
    "r5.xlarge": "r5.large",
}
_UPSIZE: dict[str, str] = {
    "t3.small": "t3.medium",
    "t3.medium": "t3.large",
    "t3.large": "t3.xlarge",
    "t3.xlarge": "t3.2xlarge",
    "m5.large": "m5.xlarge",
    "m5.xlarge": "m5.2xlarge",
    "m5.2xlarge": "m5.4xlarge",
}

# Regions without an embedded EBS table are priced at eu-west-1 rates, and say so.
_EBS_ESTIMATE_REGION = "eu-west-1"
_DEFAULT_PRICE_ATTRIBUTES: Mapping[str, str] = MappingProxyType({})


def _ebs_price_table(region: str) -> tuple[dict[str, float], bool]:
    """EBS $/GB-month by volume type for the region, and whether it is that region's own."""
    table = (REGIONS.get(region) or {}).get("ebs")
    if table:
        return table, True
    return REGIONS[_EBS_ESTIMATE_REGION]["ebs"], False


_STOP_TIMESTAMP = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} GMT)\)")
_LEADING_INT = re.compile(r"\s*([+-]?\d+)")


@dataclass
class InstanceMetrics:
    avg_cpu: float = 0
    max_cpu: float = 0
    min_cpu: float = 0
    avg_memory: float = 0
    max_memory: float = 0
    min_memory: float = 0
    avg_network_in: float = 0
    avg_network_out: float = 0
    sample_count: int = 0
    window_days: int = 30


def _instance_region(instance: dict[str, Any]) -> str:
    """The region from the instance's availability zone, else the scan region."""
    az = (instance.get("Placement") or {}).get("AvailabilityZone") or ""
    return az[:-1] or scan_region()


def _state(instance: dict[str, Any]) -> str | None:
    return (instance.get("State") or {}).get("Name")


def _parse_int(value: str) -> int | None:
    """`parseInt(value, 10)`; None for NaN."""
    match = _LEADING_INT.match(value)
    return int(match.group(1)) if match else None


class EC2Analyzer:
    def __init__(
        self,
        pricing_service: AWSPricingService | None = None,
        savings_plans_service: SavingsPlansService | None = None,
    ) -> None:
        self.service_name = "EC2"
        # Updated for dynamic pricing, RI recommendations, and sophisticated right-sizing
        self.version = "2.1.0"
        self.enabled = True
        self.priority = 1  # High priority
        self._pricing_service = pricing_service or get_pricing_service()
        self._right_sizing_service = RightSizingService()
        self._savings_plans_service = savings_plans_service or SavingsPlansService()

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing EC2 instances...")
        start = time.monotonic()

        instances = self._get_all_instances()
        logger.info("Found %d EC2 instances", len(instances))

        recommendations: list[RightSizingRecommendation] = []
        waste_detected: list[WasteDetectionResult] = []
        total_cost = 0.0
        avg_cpu = 0.0
        idle_count = 0
        oversized_count = 0

        with collect_partial_warnings() as partial:
            for instance in instances:
                instance_id = instance.get("InstanceId")
                instance_type = instance.get("InstanceType")
                if not instance_id or not instance_type:
                    continue
                try:

                    instance_cost = self._quote_instance_price(
                        instance_type, _instance_region(instance), ec2_price_attributes(instance)
                    ).price
                    if _state(instance) == "running":
                        total_cost += instance_cost

                    # Get metrics for the configured window
                    metrics = self._get_instance_metrics(instance_id)
                    avg_cpu += metrics.avg_cpu

                    # Check for waste
                    waste = self._detect_instance_waste(instance, metrics)
                    if waste:
                        waste_detected.append(waste)
                        if waste.waste_type == "idle":
                            idle_count += 1

                    # Spot instances have different pricing/lifecycle: skip on-demand recommendations
                    if self._is_spot_instance(instance):
                        continue

                    # Check for right-sizing using sophisticated algorithm
                    rec = self._get_right_sizing_recommendation(instance, metrics)
                    if rec:
                        recommendations.append(rec)
                        if rec.current_configuration != rec.recommended_configuration:
                            oversized_count += 1

                    # Check for Graviton migration opportunity
                    graviton_rec = self._get_graviton_recommendation(instance)
                    if graviton_rec:
                        recommendations.append(graviton_rec)

                    # Check for Reserved Instance recommendations: skip if already covered by a
                    # Savings Plan
                    if _state(instance) == "running":
                        try:
                            region = _instance_region(instance)
                            sp_coverage = self._savings_plans_service.get_coverage_for_instance(
                                instance_type, region
                            )
                            if sp_coverage is None:
                                # Unknown Savings Plans: an RI could double an existing commitment.
                                logger.warning(
                                    "[EC2Analyzer] Skipping RI rec for %s: Savings Plan data unavailable",
                                    instance_id,
                                )
                            elif sp_coverage.plans:
                                # How much of the instance the plan covers is unknown (no utilization
                                # data), so an RI could double the commitment.
                                logger.info(
                                    "[EC2Analyzer] Skipping RI rec for %s: a Savings Plan may cover it "
                                    "(%s)",
                                    instance_id, sp_coverage.covered_by,
                                )
                            else:
                                ri_rec = get_ri_recommendations(instance_id, instance_type, region, instance)
                                if ri_rec:
                                    recommendations.append(
                                        RightSizingRecommendation(
                                            resource_id=instance_id,
                                            resource_type="EC2 Instance",
                                            current_configuration=f"On-Demand: {instance_type}",
                                            recommended_configuration=(
                                                f"{ri_rec.recommended_ri_type} RI "
                                                f"({ri_rec.recommended_term}, "
                                                f"{ri_rec.recommended_payment_option})"
                                            ),
                                            estimated_monthly_savings=ri_rec.estimated_monthly_savings,
                                            price_source=ri_rec.price_source,
                                            commitment=True,
                                            confidence=cast(Confidence, ri_rec.confidence.lower()),
                                            reasoning=ri_rec.reasoning,
                                            metrics={"avgCpu": metrics.avg_cpu, "maxCpu": metrics.max_cpu},
                                        )
                                    )
                        except Exception as error:
                            skip_failed_resource("EC2", instance_id, error)

                except Exception as error:
                    skip_failed_resource("EC2", instance_id, error)
            return ServiceAnalysisResult(
                service_name=self.service_name,
                analyzed=True,
                resource_count=len(instances),
                total_monthly_cost=total_cost,
                recommendations=recommendations,
                waste_detected=waste_detected,
                metrics=ServiceMetrics(
                    avg_cpu_utilization=avg_cpu / len(instances) if instances else 0,
                    idle_resources=idle_count,
                    oversized_resources=oversized_count,
                ),
                analysis_time=(time.monotonic() - start) * 1000,
                warnings=list(partial),
            )

    def detect_waste(self) -> list[WasteDetectionResult]:
        results: list[WasteDetectionResult] = []
        for instance in self._get_all_instances():
            instance_id = instance.get("InstanceId")
            if not instance_id:
                continue
            metrics = self._get_instance_metrics(instance_id)
            waste = self._detect_instance_waste(instance, metrics)
            if waste:
                results.append(waste)
        return results

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        recommendations: list[RightSizingRecommendation] = []
        for instance in self._get_all_instances():
            instance_id = instance.get("InstanceId")
            if not instance_id or self._is_spot_instance(instance):
                continue
            metrics = self._get_instance_metrics(instance_id)
            rec = self._get_right_sizing_recommendation(instance, metrics)
            if rec:
                recommendations.append(rec)
        return recommendations

    @staticmethod
    def _is_spot_instance(instance: dict[str, Any]) -> bool:
        return bool(instance.get("InstanceLifecycle") == "spot")

    @staticmethod
    def _is_graviton_or_arm(instance_type: str) -> bool:
        return instance_type.split(".")[0] in GRAVITON_FAMILIES

    def _get_graviton_recommendation(
        self, instance: dict[str, Any]
    ) -> RightSizingRecommendation | None:
        """A Graviton migration recommendation for an x86 instance, or None if:
        - the instance is already on Graviton/ARM
        - no Graviton equivalent exists for this family
        - live pricing is unavailable for either type
        - the Graviton equivalent is not cheaper
        """
        instance_id = instance.get("InstanceId")
        instance_type = instance.get("InstanceType")
        if not instance_id or not instance_type or _state(instance) != "running":
            return None

        if self._is_graviton_or_arm(instance_type):
            return None

        parts = instance_type.split(".")
        family = parts[0]
        size = parts[1] if len(parts) > 1 else None
        target_family = GRAVITON_FAMILY_MAP.get(family)
        if not target_family or not size:
            return None

        target_type = f"{target_family}.{size}"
        region = _instance_region(instance)
        attributes = ec2_price_attributes(instance)
        if (
            attributes is None
            or attributes.get("operatingSystem") == "Windows"
            or "preInstalledSw" in attributes
        ):
            return None  # Graviton runs Linux only, without SQL Server

        current_quote = self._quote_instance_price(instance_type, region, attributes)
        target_quote = self._quote_instance_price(target_type, region, attributes)
        current_cost = current_quote.price
        target_cost = target_quote.price

        if current_cost == 0 or target_cost == 0:
            return None

        monthly_savings = current_cost - target_cost
        if monthly_savings <= 0:
            return None

        savings_pct = to_fixed((monthly_savings / current_cost) * 100, 1)

        return RightSizingRecommendation(
            resource_id=instance_id,
            resource_type="EC2 Instance",
            current_configuration=instance_type,
            recommended_configuration=target_type,
            estimated_monthly_savings=monthly_savings,
            price_source=combined_source(current_quote, target_quote),
            confidence="medium",
            reasoning=(
                f"Migrate from {instance_type} to Graviton-based {target_type}. "
                f"Estimated saving: ${to_fixed(monthly_savings, 2)}/month ({savings_pct}%). "
                "Graviton instances offer equivalent vCPU/memory at lower cost. "
                "Verify application compatibility with ARM64 before migrating."
            ),
            metrics={},
        )

    def _get_all_instances(self) -> list[dict[str, Any]]:
        instances: list[dict[str, Any]] = []
        paginator = ec2_client.get_paginator("describe_instances")
        for page in paginator.paginate(
            Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped"]}],
            PaginationConfig={"PageSize": 100},
        ):
            for reservation in page.get("Reservations") or []:
                reservation_instances = reservation.get("Instances")
                if reservation_instances:
                    for instance in reservation_instances:
                        # EC2 describes tags inline: no Tags means none. Region comes from the AZ.
                        az = (instance.get("Placement") or {}).get("AvailabilityZone")
                        record_identity(
                            id=instance.get("InstanceId"),
                            tags=instance.get("Tags") or [],
                            region=az[:-1] if az else None,
                        )
                    instances.extend(reservation_instances)
        return instances

    def _get_instance_price(self, instance_type: str, region: str) -> float:
        """Instance pricing; ENABLE_DYNAMIC_PRICING comes from the local scan config."""
        return self._quote_instance_price(instance_type, region).price

    def _quote_instance_price(
        self,
        instance_type: str,
        region: str,
        attributes: Mapping[str, str] | None = _DEFAULT_PRICE_ATTRIBUTES,
    ) -> PriceQuote:
        """Monthly on-demand price for the instance's OS, software and tenancy
        (`ec2_price_attributes`). With `attributes` None (a platform or tenancy without a
        Price List mapping) the Linux shared price is used and graded as an embedded rate.
        """
        dynamic_pricing_enabled = get_config("ENABLE_DYNAMIC_PRICING")
        use_dynamic_pricing = (
            dynamic_pricing_enabled is not None and dynamic_pricing_enabled.lower() == "true"
        )

        if use_dynamic_pricing:
            try:
                quote = self._pricing_service.quote_on_demand_price(
                    "AmazonEC2", instance_type, region, attributes or None
                )
                if attributes is None:
                    quote = PriceQuote(quote.price, "legacy-table")  # Linux stand-in
                logger.info(
                    "Dynamic pricing: %s in %s = $%s/month",
                    instance_type, region, to_fixed(quote.price, 2),
                )
                return quote
            except Exception:
                logger.warning(
                    "Failed to get dynamic pricing for %s, falling back to legacy pricing",
                    instance_type,
                )
                return legacy_price(EC2_PRICING_LEGACY.get(instance_type) or 0)

        # Use legacy pricing
        return legacy_price(EC2_PRICING_LEGACY.get(instance_type) or 0)

    @staticmethod
    def _get_metrics_window_days() -> int:
        value = get_config("EC2_METRICS_WINDOW_DAYS")
        parsed = _parse_int(value) if value else None
        return 30 if parsed is None or parsed <= 0 else parsed

    def _get_instance_metrics(self, instance_id: str) -> InstanceMetrics:
        window_days = self._get_metrics_window_days()
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=window_days)

        cpu_response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/EC2",
            MetricName="CPUUtilization",
            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Average", "Maximum", "Minimum"],
        )
        memory_response = cloudwatch_client.get_metric_statistics(
            Namespace="CWAgent",
            MetricName="mem_used_percent",
            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Average", "Maximum", "Minimum"],
        )
        cpu = cpu_response.get("Datapoints") or []
        memory = memory_response.get("Datapoints") or []

        def average(points: list[dict[str, Any]]) -> float:
            return sum(dp.get("Average") or 0 for dp in points) / len(points) if points else 0

        def maximum(points: list[dict[str, Any]]) -> float:
            return max(dp.get("Maximum") or 0 for dp in points) if points else 0

        def minimum(points: list[dict[str, Any]]) -> float:
            return min(dp.get("Minimum") or 0 for dp in points) if points else 0

        return InstanceMetrics(
            avg_cpu=average(cpu),
            max_cpu=maximum(cpu),
            min_cpu=minimum(cpu),
            avg_memory=average(memory),
            max_memory=maximum(memory),
            min_memory=minimum(memory),
            sample_count=len(cpu),
            window_days=window_days,
        )

    @staticmethod
    def parse_stop_timestamp(state_transition_reason: str | None) -> datetime | None:
        """The stop timestamp from EC2 StateTransitionReason.

        Format: "User initiated (2024-01-15 10:30:00 GMT)"
        """
        if not state_transition_reason:
            return None
        match = _STOP_TIMESTAMP.search(state_transition_reason)
        if not match:
            return None
        try:
            return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S GMT").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None

    def get_ebs_cost_for_instance(self, instance_id: str, region: str) -> tuple[float, bool]:
        """Total monthly EBS cost for volumes attached to a stopped instance, from volume type
        and size, and whether the region's own embedded EBS rates priced it (else eu-west-1).
        """
        prices, regional = _ebs_price_table(region)
        total = 0.0
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {
                "Filters": [{"Name": "attachment.instance-id", "Values": [instance_id]}]
            }
            if next_token:
                params["NextToken"] = next_token
            response = ec2_client.describe_volumes(**params)
            for vol in response.get("Volumes") or []:
                volume_type = vol.get("VolumeType") or "gp3"
                price_per_gb = prices.get(volume_type, prices["gp3"])
                size = vol.get("Size")
                total += (size if size is not None else 0) * price_per_gb
            next_token = response.get("NextToken")
            if not next_token:
                break
        return total, regional

    def _detect_instance_waste(
        self, instance: dict[str, Any], metrics: InstanceMetrics
    ) -> WasteDetectionResult | None:
        instance_id = instance.get("InstanceId")
        instance_type = instance.get("InstanceType")
        if not instance_id or not instance_type:
            return None

        region = _instance_region(instance)
        state = _state(instance)

        # Only load instance price for running-instance waste checks (not needed for stopped)
        instance_quote = (
            self._quote_instance_price(instance_type, region, ec2_price_attributes(instance))
            if state == "running"
            else legacy_price(0)
        )
        instance_cost = instance_quote.price

        # Check if stopped: report EBS cost and severity based on stop duration
        if state == "stopped":
            ebs_cost, ebs_regional = self.get_ebs_cost_for_instance(instance_id, region)
            ebs_note = (
                "" if ebs_regional else f" EBS cost is an {_EBS_ESTIMATE_REGION} price estimate."
            )

            stop_time = self.parse_stop_timestamp(instance.get("StateTransitionReason"))
            days_stopped = (
                math.floor((datetime.now(timezone.utc) - stop_time) / timedelta(days=1))
                if stop_time
                else None
            )

            duration_note = f" Stopped for {days_stopped} day(s)." if days_stopped is not None else ""
            severity: Literal["high", "critical"] = (
                "critical" if days_stopped is not None and days_stopped > 30 else "high"
            )

            return WasteDetectionResult(
                resource_id=instance_id,
                resource_type="EC2 Instance",
                waste_type="idle",
                severity=severity,
                estimated_monthly_cost=ebs_cost,
                price_source="legacy-table",
                description=(
                    "Instance is stopped but still incurring EBS storage costs "
                    f"(~${to_fixed(ebs_cost, 2)}/month).{duration_note}{ebs_note}"
                ),
                recommendation=(
                    "Terminate instance if no longer needed, or create an AMI and terminate"
                ),
                auto_remediable=False,
            )

        # No CPU datapoints (new instance, or the metric query failed) is not idle: skip
        if state == "running" and metrics.sample_count == 0:
            return None

        # Check for idle running instances
        if state == "running" and metrics.avg_cpu < 5 and metrics.max_cpu < 10:
            return WasteDetectionResult(
                resource_id=instance_id,
                resource_type="EC2 Instance",
                waste_type="idle",
                severity="high",
                estimated_monthly_cost=instance_cost,
                price_source=instance_quote.source,
                description=(
                    f"Instance is running but idle (avg CPU: {to_fixed(metrics.avg_cpu, 1)}%)"
                ),
                recommendation=(
                    "Stop or terminate if not needed, or schedule to run only when needed"
                ),
                auto_remediable=True,
            )

        # Check for underutilized
        if state == "running" and metrics.avg_cpu < 15 and metrics.max_cpu < 30:
            return WasteDetectionResult(
                resource_id=instance_id,
                resource_type="EC2 Instance",
                waste_type="oversized",
                severity="medium",
                estimated_monthly_cost=instance_cost * 0.5,
                evidence="share",
                price_source=instance_quote.source,
                description=(
                    f"Instance is underutilized (avg CPU: {to_fixed(metrics.avg_cpu, 1)}%)"
                ),
                recommendation="Consider downsizing to a smaller instance type",
                auto_remediable=False,
            )

        return None

    def _get_right_sizing_recommendation(
        self, instance: dict[str, Any], metrics: InstanceMetrics
    ) -> RightSizingRecommendation | None:
        instance_id = instance.get("InstanceId")
        current_type = instance.get("InstanceType")
        if not instance_id or not current_type or _state(instance) != "running":
            return None

        region = _instance_region(instance)
        attributes = ec2_price_attributes(instance)
        current_quote = self._quote_instance_price(current_type, region, attributes)
        current_cost = current_quote.price

        # Skip if we don't have pricing data or insufficient metrics
        if current_cost == 0 or metrics.sample_count < 10:
            return None

        rec_metrics = {
            "avgCpu": metrics.avg_cpu,
            "maxCpu": metrics.max_cpu,
            "avgMemory": metrics.avg_memory,
            "maxMemory": metrics.max_memory,
        }

        # Use sophisticated right-sizing service if we have memory metrics
        if metrics.avg_memory > 0:
            try:
                # Get available instance types for the same family
                instance_family = current_type.split(".")[0]  # e.g., 't3', 'm5'
                available_sizes, sizes_source = self._get_available_instance_sizes(
                    instance_family, region, attributes
                )

                if available_sizes:
                    utilization_metrics = UtilizationMetrics(
                        avg_cpu=metrics.avg_cpu,
                        max_cpu=metrics.max_cpu,
                        min_cpu=metrics.min_cpu,
                        avg_memory=metrics.avg_memory,
                        max_memory=metrics.max_memory,
                        min_memory=metrics.min_memory,
                        sample_count=metrics.sample_count,
                        time_range_days=metrics.window_days,
                    )

                    right_sizing_rec = self._right_sizing_service.right_size_compute_resource(
                        current_type,
                        utilization_metrics,
                        available_sizes,
                        30,  # 30% headroom
                    )

                    if right_sizing_rec and right_sizing_rec.estimated_savings > 0:
                        return RightSizingRecommendation(
                            resource_id=instance_id,
                            resource_type="EC2",
                            current_configuration=current_type,
                            recommended_configuration=js_str(right_sizing_rec.recommended_size),
                            estimated_monthly_savings=right_sizing_rec.estimated_savings,
                            price_source=combined_source(
                                current_quote, PriceQuote(0, sizes_source)
                            ),
                            confidence=cast(Confidence, right_sizing_rec.confidence.lower()),
                            reasoning=right_sizing_rec.reasoning,
                            metrics=rec_metrics,
                        )
            except Exception:
                raise

        # Fallback to basic right-sizing logic if sophisticated service fails
        recommended_type = current_type
        confidence: Confidence

        # Right-sizing logic based on CPU utilization
        if metrics.avg_cpu < 15 and metrics.max_cpu < 30:
            # Suggest downsizing
            recommended_type = _DOWNSIZE.get(current_type, current_type)
            reasoning = (
                f"Low CPU utilization: avg {to_fixed(metrics.avg_cpu, 1)}%, "
                f"max {to_fixed(metrics.max_cpu, 1)}%"
            )
            confidence = "high" if metrics.avg_cpu < 10 else "medium"
        elif metrics.avg_cpu > 70 or metrics.max_cpu > 85:
            # Suggest upsizing
            recommended_type = _UPSIZE.get(current_type, current_type)
            reasoning = (
                f"High CPU utilization: avg {to_fixed(metrics.avg_cpu, 1)}%, "
                f"max {to_fixed(metrics.max_cpu, 1)}%"
            )
            confidence = "high" if metrics.avg_cpu > 80 else "medium"
        else:
            # Well-sized
            return None

        # If no change recommended
        if recommended_type == current_type:
            return None

        recommended_quote = self._quote_instance_price(recommended_type, region, attributes)
        savings = current_cost - recommended_quote.price

        # Only recommend if there are savings
        if savings <= 0:
            return None

        return RightSizingRecommendation(
            resource_id=instance_id,
            resource_type="EC2 Instance",
            current_configuration=current_type,
            recommended_configuration=recommended_type,
            estimated_monthly_savings=savings,
            price_source=combined_source(current_quote, recommended_quote),
            confidence=confidence,
            reasoning=reasoning,
            metrics=rec_metrics,
        )

    def _get_available_instance_sizes(
        self,
        instance_family: str,
        region: str,
        attributes: Mapping[str, str] | None = _DEFAULT_PRICE_ATTRIBUTES,
    ) -> tuple[list[InstanceTypeInfo], PriceSource]:
        """Available instance sizes for a family, cheapest first, and their price source."""
        sizes: list[InstanceTypeInfo] = []
        quotes: list[PriceQuote] = []
        prefix = f"{instance_family}."

        # Get all instance types in the family
        for instance_type, (v_cpus, memory_gb) in _INSTANCE_TYPE_SPECS.items():
            if instance_type.startswith(prefix):
                quote = self._quote_instance_price(instance_type, region, attributes)
                if quote.price > 0:
                    quotes.append(quote)
                    sizes.append(
                        InstanceTypeInfo(
                            v_cpus=v_cpus,
                            memory_gb=memory_gb,
                            network_performance="Up to 10 Gbps",  # Simplified
                            cost_per_month=quote.price,
                            instance_type=instance_type,
                        )
                    )

        sizes.sort(key=lambda s: s.cost_per_month)
        return sizes, combined_source(*quotes)
