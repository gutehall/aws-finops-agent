"""CloudFront Analyzer.

Analyzes CloudFront distributions for unused distributions, cache, price class and
compression settings.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.aws.scan_scope import global_client
from aws_finops_agent.identity import GLOBAL, is_excluded, record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.utils.js_number import to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

# CloudFront is global: always us-east-1
cf_client = global_client("cloudfront")
cw_client = global_client("cloudwatch")

CF_PRICING = {
    "DATA_TRANSFER_PER_GB": 0.085,
    "REQUESTS_PER_10K": 0.01,
}


def _get_cw_metric(
    dist_id: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    try:
        res = cw_client.get_metric_statistics(
            Namespace="AWS/CloudFront",
            MetricName=metric_name,
            Dimensions=[
                {"Name": "DistributionId", "Value": dist_id},
                {"Name": "Region", "Value": "Global"},
            ],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Sum", "Average"],
        )
        return list(res.get("Datapoints") or [])
    except Exception as error:
        # Callers read [] as "no data", never as zero use.
        logger.warning("CloudFront %s query for %s failed: %r", metric_name, dist_id, error)
        return []


def _avg(dp: list[dict[str, Any]]) -> float:
    if not dp:
        return 0
    return sum(d.get("Average") or 0 for d in dp) / len(dp)


def _sum_bytes(dp: list[dict[str, Any]]) -> float:
    return float(sum(d.get("Sum") or 0 for d in dp))


def _is_excluded(tags: list[dict[str, Any]] | None) -> bool:
    out: dict[str, str] = {}
    for t in tags or []:
        if t.get("Key") and t.get("Value"):
            out[t["Key"]] = t["Value"]
    return is_excluded(out)


class CloudFrontAnalyzer:
    def __init__(self) -> None:
        self.service_name = "CloudFront"
        self.version = "2.0.0"
        self.enabled = True
        self.priority = 8

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing CloudFront distributions...")
        start = time.monotonic()
        distributions = self._get_all_distributions()
        waste: list[WasteDetectionResult] = []
        recommendations: list[RightSizingRecommendation] = []
        total_cost = 0.0

        for dist in distributions:
            dist_id = dist.get("Id")
            if not dist_id:
                continue

            try:
                tags_res = cf_client.list_tags_for_resource(Resource=dist.get("ARN"))
                items = (tags_res.get("Tags") or {}).get("Items")
                record_identity(id=dist_id, tags=items or [], region=GLOBAL)
                if _is_excluded(items):
                    continue
            except Exception:
                pass  # proceed without exclusion

            end_time = datetime.now(timezone.utc)
            window_start = end_time - timedelta(days=14)

            config = dist.get("DistributionConfig") or {}
            enabled = config.get("Enabled")
            if enabled is None:
                enabled = True
            price_class: str = config.get("PriceClass") or "PriceClass_All"
            compress = (config.get("DefaultCacheBehavior") or {}).get("Compress")
            if compress is None:
                compress = False

            # 1. Disabled distribution
            if not enabled:
                waste.append(
                    WasteDetectionResult(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        waste_type="unused",
                        severity="high",
                        estimated_monthly_cost=0,
                        description="Distribution is disabled",
                        recommendation="Delete if no longer needed.",
                        auto_remediable=False,
                    )
                )
                continue

            bytes_downloaded = _get_cw_metric(dist_id, "BytesDownloaded", window_start, end_time)
            requests = _get_cw_metric(dist_id, "Requests", window_start, end_time)
            cache_hit_rate = _get_cw_metric(dist_id, "CacheHitRate", window_start, end_time)
            error_rate_5xx = _get_cw_metric(dist_id, "5xxErrorRate", window_start, end_time)

            total_gb = _sum_bytes(bytes_downloaded) / (1024**3)
            total_requests = _sum_bytes(requests)
            avg_cache_hit = _avg(cache_hit_rate)
            avg_5xx = _avg(error_rate_5xx)

            # Extrapolate 14-day window to monthly
            monthly_gb = total_gb * (30 / 14)
            monthly_requests = total_requests * (30 / 14)
            estimated_monthly_cost = (monthly_gb * CF_PRICING["DATA_TRANSFER_PER_GB"]) + (
                (monthly_requests / 10000) * CF_PRICING["REQUESTS_PER_10K"]
            )
            total_cost += estimated_monthly_cost

            # 2. Zero / near-zero traffic (only when both metrics have datapoints)
            if bytes_downloaded and requests and total_gb < 1 and total_requests < 1000:
                waste.append(
                    WasteDetectionResult(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        waste_type="idle",
                        severity="medium",
                        estimated_monthly_cost=estimated_monthly_cost,
                        description=(
                            f"Very low usage: {to_fixed(total_gb, 3)} GB and "
                            f"{to_fixed(total_requests, 0)} requests in 14 days"
                        ),
                        recommendation="Remove distribution if not needed.",
                        auto_remediable=False,
                    )
                )
                continue

            # 3. Low cache hit rate
            if len(cache_hit_rate) > 0 and avg_cache_hit < 50:
                recommendations.append(
                    RightSizingRecommendation(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        current_configuration=f"Cache hit rate: {to_fixed(avg_cache_hit, 1)}%",
                        recommended_configuration=(
                            "Review TTL settings, cache key config, and origin headers"
                        ),
                        estimated_monthly_savings=(
                            estimated_monthly_cost * ((50 - avg_cache_hit) / 100) * 0.5
                        ),
                        evidence="share",
                        confidence="medium",
                        reasoning=(
                            f"Low cache hit rate ({to_fixed(avg_cache_hit, 1)}%). Each cache miss "
                            "pays full origin data transfer cost. Improving to 70%+ can "
                            "significantly reduce origin and data transfer charges."
                        ),
                    )
                )

            # 4. Price class optimization. No BytesDownloaded datapoints is unknown volume.
            if price_class == "PriceClass_All" and bytes_downloaded and monthly_gb < 100:
                recommendations.append(
                    RightSizingRecommendation(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        current_configuration="PriceClass_All (all edge locations globally)",
                        recommended_configuration=(
                            "PriceClass_100 (US/Europe only) or PriceClass_200"
                        ),
                        estimated_monthly_savings=estimated_monthly_cost * 0.20,
                        evidence="share",
                        confidence="low",
                        reasoning=(
                            "Distribution uses all edge locations but has modest volume "
                            f"({to_fixed(monthly_gb, 1)} GB/month). Reducing price class can "
                            "save ~20% on data transfer. Validate audience geography before "
                            "changing."
                        ),
                    )
                )

            # 5. High 5xx error rate
            if avg_5xx > 1:
                recommendations.append(
                    RightSizingRecommendation(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        current_configuration=f"5xx error rate: {to_fixed(avg_5xx, 2)}%",
                        recommended_configuration="Investigate and fix origin errors",
                        estimated_monthly_savings=0,
                        confidence="medium",
                        reasoning=(
                            f"Origin error rate {to_fixed(avg_5xx, 2)}% — requests are "
                            "failing at origin, wasting data transfer and compute. Fix origin "
                            "health to avoid paying for failed requests."
                        ),
                    )
                )

            # 6. Missing compression
            if not compress:
                recommendations.append(
                    RightSizingRecommendation(
                        resource_id=dist_id,
                        resource_type="CloudFront Distribution",
                        current_configuration="Compression disabled",
                        recommended_configuration="Enable automatic compression (Compress: true)",
                        estimated_monthly_savings=estimated_monthly_cost * 0.30,
                        evidence="share",
                        confidence="low",
                        reasoning=(
                            "Compression is disabled. Enabling it typically reduces transferred "
                            "bytes 60-80% for text-based content, directly reducing data "
                            "transfer costs."
                        ),
                    )
                )

        return ServiceAnalysisResult(
            service_name=self.service_name,
            analyzed=True,
            resource_count=len(distributions),
            total_monthly_cost=total_cost,
            recommendations=recommendations,
            waste_detected=waste,
            metrics=ServiceMetrics(
                idle_resources=sum(1 for w in waste if w.waste_type in ("idle", "unused"))
            ),
            analysis_time=(time.monotonic() - start) * 1000,
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return self.analyze().waste_detected

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return self.analyze().recommendations

    def _get_all_distributions(self) -> list[dict[str, Any]]:
        distributions: list[dict[str, Any]] = []
        marker: str | None = None
        while True:
            params: dict[str, Any] = {"MaxItems": "100"}
            if marker:
                params["Marker"] = marker
            list_res = cf_client.list_distributions(**params)
            dist_list = list_res.get("DistributionList") or {}
            for summary in dist_list.get("Items") or []:
                summary_id = summary.get("Id")
                if not summary_id:
                    continue
                try:
                    res = cf_client.get_distribution(Id=summary_id)
                    if res.get("Distribution"):
                        distributions.append(res["Distribution"])
                except Exception as error:
                    logger.warning("Failed to get distribution %s: %r", summary_id, error)
            marker = dist_list.get("NextMarker")
            if not marker:
                break
        return distributions
