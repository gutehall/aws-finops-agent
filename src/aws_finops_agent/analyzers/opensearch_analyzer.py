"""OpenSearch Analyzer.

Analyzes OpenSearch domains for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
import os
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.analyzers.partial_failures import (
    collect_partial_warnings,
    skip_failed_resource,
)
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_str, to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

os_client = regional_client("opensearch")
cw_client = regional_client("cloudwatch")

# Fallback monthly pricing by instance family (eu-west-1 on-demand)
INSTANCE_FAMILY_PRICING: dict[str, float] = {
    "t3": 30,
    "m5": 100,
    "m6g": 90,
    "r5": 180,
    "r6g": 160,
    "c5": 80,
    "c6g": 72,
}

# Minimum storage GB to recommend UltraWarm tiering
ULTRAWARM_STORAGE_THRESHOLD_GB = 500
# Maximum indexing rate (docs/s) to qualify for UltraWarm recommendation
ULTRAWARM_INDEXING_RATE_THRESHOLD = 10
# Estimated savings on UltraWarm vs hot storage (per GB/month)
ULTRAWARM_HOT_STORAGE_PRICE_PER_GB = 0.024
ULTRAWARM_SAVINGS_PCT = 0.75
# Reserved instance savings estimate
RESERVED_SAVINGS_PCT = 0.30


def _get_domain_cost(instance_type: str, instance_count: int, region: str) -> PriceQuote:
    enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if enabled is not None and enabled.lower() == "true":
        try:
            quote = get_pricing_service().quote_on_demand_price("AmazonES", instance_type, region)
            return PriceQuote(quote.price * instance_count, quote.source)
        except Exception:
            pass  # fall through
    family = instance_type.split(".")[0]
    return legacy_price(INSTANCE_FAMILY_PRICING.get(family, 100) * instance_count)


def _account_id_from_arn(arn: str | None) -> str:
    if not arn:
        return ""
    parts = arn.split(":")
    return parts[4] if len(parts) >= 5 else ""


def _get_cw_metric(
    domain_name: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
    client_id: str = "",
) -> list[dict[str, Any]]:
    resolved_client_id = client_id or os.environ.get("AWS_ACCOUNT_ID", "")
    dimensions = [{"Name": "DomainName", "Value": domain_name}]
    if resolved_client_id:
        dimensions.append({"Name": "ClientId", "Value": resolved_client_id})
    res = cw_client.get_metric_statistics(
        Namespace="AWS/ES",
        MetricName=metric_name,
        Dimensions=dimensions,
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,
        Statistics=["Average", "Sum"],
    )
    return list(res.get("Datapoints") or [])


def _avg(dp: list[dict[str, Any]]) -> float:
    if not dp:
        return 0
    return sum(d.get("Average") or 0 for d in dp) / len(dp)


def _is_excluded(tags: list[dict[str, Any]] | None) -> bool:
    out: dict[str, str] = {}
    for t in tags or []:
        if t.get("Key") and t.get("Value"):
            out[t["Key"]] = t["Value"]
    return is_excluded(out)


class OpenSearchAnalyzer:
    def __init__(self) -> None:
        self.service_name = "OpenSearch"
        self.version = "2.0.0"
        self.enabled = True
        self.priority = 6

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing OpenSearch domains...")
        start = time.monotonic()
        waste: list[WasteDetectionResult] = []
        recommendations: list[RightSizingRecommendation] = []
        total_cost = 0.0

        with collect_partial_warnings() as partial:
            domains = self._get_all_domains()
            for domain in domains:
                domain_name = domain.get("DomainName")
                if not domain_name:
                    continue
                try:
                    tags_res = os_client.list_tags(ARN=domain.get("ARN"))
                    record_identity(id=domain_name, tags=tags_res.get("TagList") or [])
                    if _is_excluded(tags_res.get("TagList")):
                        continue

                    cluster_config = domain.get("ClusterConfig") or {}
                    instance_type = cluster_config.get("InstanceType") or "r6g.large.search"
                    instance_count = cluster_config.get("InstanceCount")
                    if instance_count is None:
                        instance_count = 2
                    storage_gb = (domain.get("EBSOptions") or {}).get("VolumeSize")
                    if storage_gb is None:
                        storage_gb = 0
                    region = scan_region()
                    cost_quote = _get_domain_cost(instance_type, instance_count, region)
                    cost = cost_quote.price
                    total_cost += cost

                    client_id = _account_id_from_arn(domain.get("ARN"))
                    end_time = datetime.now(timezone.utc)
                    window_start = end_time - timedelta(days=14)

                    cpu = _get_cw_metric(domain_name, "CPUUtilization", window_start, end_time, client_id)
                    jvm = _get_cw_metric(
                        domain_name, "JVMMemoryPressure", window_start, end_time, client_id
                    )
                    search_rate = _get_cw_metric(
                        domain_name, "SearchRate", window_start, end_time, client_id
                    )
                    indexing_rate = _get_cw_metric(
                        domain_name, "IndexingRate", window_start, end_time, client_id
                    )

                    avg_cpu = _avg(cpu)
                    avg_jvm = _avg(jvm)
                    avg_search = _avg(search_rate)
                    avg_indexing = _avg(indexing_rate)

                    # No datapoints (new domain, or the metric query failed) is no evidence of low
                    # use: no idle or oversized finding.
                    has_usage = bool(cpu) and bool(jvm)

                    # 1. Idle domain
                    if has_usage and bool(search_rate) and avg_cpu < 5 and avg_jvm < 10 and avg_search < 1:
                        waste.append(
                            WasteDetectionResult(
                                resource_id=domain_name,
                                resource_type="OpenSearch Domain",
                                waste_type="idle",
                                severity="high",
                                estimated_monthly_cost=cost,
                                price_source=cost_quote.source,
                                description=(
                                    f"Idle OpenSearch domain: CPU {to_fixed(avg_cpu, 1)}%, JVM "
                                    f"{to_fixed(avg_jvm, 1)}%, SearchRate {to_fixed(avg_search, 2)}/s"
                                ),
                                recommendation="Delete domain if no longer needed.",
                                auto_remediable=False,
                            )
                        )
                        continue

                    # 2. Oversized cluster (> 2 nodes, low utilization)
                    if has_usage and avg_cpu < 20 and avg_jvm < 30 and instance_count > 2:
                        reduced_count = max(2, math.floor(instance_count * 0.6))
                        reduced_quote = _get_domain_cost(instance_type, reduced_count, region)
                        reduced_cost = reduced_quote.price
                        savings = cost - reduced_cost
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=domain_name,
                                resource_type="OpenSearch Domain",
                                current_configuration=f"{instance_count}x {instance_type}",
                                recommended_configuration=f"{reduced_count}x {instance_type}",
                                estimated_monthly_savings=max(0, savings),
                                evidence="share",
                                price_source=combined_source(cost_quote, reduced_quote),
                                confidence="medium",
                                reasoning=(
                                    f"CPU {to_fixed(avg_cpu, 1)}%, JVM {to_fixed(avg_jvm, 1)}% with "
                                    f"{instance_count} nodes. Reduce instance count to {reduced_count}."
                                ),
                            )
                        )

                    # 3. Instance right-sizing (2-node cluster, low util)
                    if has_usage and avg_cpu < 20 and avg_jvm < 30 and instance_count <= 2:
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=domain_name,
                                resource_type="OpenSearch Domain",
                                current_configuration=instance_type,
                                recommended_configuration="Smaller instance in same family",
                                estimated_monthly_savings=cost * 0.4,
                                evidence="share",
                                price_source=cost_quote.source,
                                confidence="medium",
                                reasoning=(
                                    f"CPU {to_fixed(avg_cpu, 1)}%, JVM {to_fixed(avg_jvm, 1)}% on "
                                    f"{instance_type}. Downsize to smaller instance type."
                                ),
                            )
                        )

                    # 4. UltraWarm tiering
                    if (
                        storage_gb > ULTRAWARM_STORAGE_THRESHOLD_GB
                        and bool(indexing_rate)  # no datapoints: indexing rate unknown, not zero
                        and avg_indexing < ULTRAWARM_INDEXING_RATE_THRESHOLD
                    ):
                        storage = js_str(storage_gb)
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=domain_name,
                                resource_type="OpenSearch Domain",
                                current_configuration=f"{storage}GB EBS hot storage",
                                recommended_configuration="Move older indices to UltraWarm (warm tier)",
                                estimated_monthly_savings=(
                                    (storage_gb * ULTRAWARM_HOT_STORAGE_PRICE_PER_GB)
                                    * ULTRAWARM_SAVINGS_PCT
                                ),
                                evidence="share",  # assumes 75% of the hot storage can move
                                price_source="legacy-table",
                                confidence="low",
                                reasoning=(
                                    f"Large domain ({storage}GB) with low indexing rate "
                                    f"({to_fixed(avg_indexing, 1)}/s). UltraWarm reduces storage cost "
                                    "~75% for infrequently accessed indices."
                                ),
                            )
                        )

                    # 5. On-demand -> reserved (only for domains running > 30 days). DescribeDomain
                    # gives no creation time (`Created` is a bool), so the age is unknown: an unknown
                    # age is not "> 30 days", and no recommendation is made without one.
                    created_at = domain.get("CreatedAt")
                    domain_age_days = (
                        (datetime.now(timezone.utc) - created_at) / timedelta(days=1)
                        if isinstance(created_at, datetime)
                        else None
                    )
                    if domain_age_days is not None and domain_age_days > 30:
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=domain_name,
                                resource_type="OpenSearch Domain",
                                current_configuration=f"On-demand {instance_count}x {instance_type}",
                                recommended_configuration=(
                                    f"1-year Reserved {instance_count}x {instance_type}"
                                ),
                                estimated_monthly_savings=cost * RESERVED_SAVINGS_PCT,
                                evidence="share",
                                price_source=cost_quote.source,
                                commitment=True,
                                confidence="medium",
                                reasoning=(
                                    "Domain has been running on-demand for > 30 days. Reserved "
                                    "instances save ~30% for steady-state OpenSearch workloads."
                                ),
                            )
                        )

                except Exception as error:
                    skip_failed_resource("OpenSearch", domain_name, error)

            return ServiceAnalysisResult(
                service_name=self.service_name,
                analyzed=True,
                resource_count=len(domains),
                total_monthly_cost=total_cost,
                recommendations=recommendations,
                waste_detected=waste,
                metrics=ServiceMetrics(idle_resources=len(waste)),
                analysis_time=(time.monotonic() - start) * 1000,
                warnings=list(partial),
            )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return self.analyze().waste_detected

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return self.analyze().recommendations

    def _get_all_domains(self) -> list[dict[str, Any]]:
        list_res = os_client.list_domain_names()
        domain_names = [
            d["DomainName"] for d in list_res.get("DomainNames") or [] if d.get("DomainName")
        ]

        domains: list[dict[str, Any]] = []
        for name in domain_names:
            try:
                res = os_client.describe_domain(DomainName=name)
                if res.get("DomainStatus"):
                    domains.append(res["DomainStatus"])
            except Exception as error:
                skip_failed_resource("OpenSearch", name, error)
        return domains
