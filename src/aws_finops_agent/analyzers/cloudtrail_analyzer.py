"""CloudTrail Analyzer.

Analyzes AWS CloudTrail for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_locale_string

logger = logging.getLogger(__name__)

cloudtrail_client = regional_client("cloudtrail")
cloudwatch_client = regional_client("cloudwatch")


@dataclass
class CloudTrailMetrics:
    events_logged: float
    data_events_logged: float


def analyze_cloudtrail() -> list[OptimizationRecommendation]:
    logger.info("Starting CloudTrail analysis...")
    try:
        trails = _get_all_cloudtrail_trails()
        logger.info("Found %d CloudTrail trails", len(trails))

        recommendations: list[OptimizationRecommendation] = []
        for trail in trails:
            trail_arn = trail.get("TrailARN")
            if not trail_arn:
                continue
            try:
                details = _get_trail_details(trail_arn)
                metrics = _get_cloudtrail_metrics(trail_arn)
                recommendations.extend(_analyze_cloudtrail_trail(details, metrics))
            except Exception:
                logger.exception("Error analyzing CloudTrail trail %s", trail_arn)

        logger.info("Generated %d CloudTrail recommendations", len(recommendations))
        return recommendations
    except Exception:
        logger.exception("CloudTrail analysis failed")
        return []


def _get_all_cloudtrail_trails() -> list[dict[str, Any]]:
    trails: list[dict[str, Any]] = []
    try:
        # As in the TypeScript: only the first page of ListTrails is read.
        response = cloudtrail_client.list_trails()
        trails.extend(response.get("Trails") or [])
    except Exception:
        logger.exception("Error listing CloudTrail trails")
    return trails


def _trail_name(trail_arn: str) -> str:
    return trail_arn.split("/")[-1] or ""


def _get_trail_details(trail_arn: str) -> dict[str, Any] | None:
    try:
        response = cloudtrail_client.get_trail(Name=_trail_name(trail_arn))
        trail: dict[str, Any] | None = response.get("Trail") or None
        return trail
    except Exception:
        logger.warning("Could not get CloudTrail trail details for %s", trail_arn)
        return None


def _get_cloudtrail_metrics(trail_arn: str) -> CloudTrailMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)  # 7 days (already optimized)

    def total(metric_name: str) -> float:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/CloudTrail",
            MetricName=metric_name,
            Dimensions=[{"Name": "TrailName", "Value": _trail_name(trail_arn)}],
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=["Sum"],
        )
        return sum(dp.get("Sum") or 0 for dp in response.get("Datapoints") or [])

    try:
        events = total("CloudTrailEventCount")
        data_events = total("CloudTrailDataEventCount")
        return CloudTrailMetrics(events_logged=events, data_events_logged=data_events)
    except Exception:
        logger.warning("Could not fetch CloudTrail metrics for %s", trail_arn)
        return CloudTrailMetrics(0, 0)


def _analyze_cloudtrail_trail(
    trail: dict[str, Any] | None, metrics: CloudTrailMetrics
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not trail or not trail.get("TrailARN") or not trail.get("Name"):
        return recommendations
    trail_arn: str = trail["TrailARN"]

    # Check for trails with data events enabled (can be expensive)
    if trail.get("HasCustomEventSelectors") and metrics.data_events_logged > 1000000:
        # Data events cost $0.10 per 100,000 events
        estimated_monthly_cost = (metrics.data_events_logged / 100000) * 0.10 * 4.3
        potential_savings = estimated_monthly_cost * 0.3  # Assume 30% reduction
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=potential_savings,
                confidence="MEDIUM",
                reasoning=(
                    "CloudTrail trail has high data event logging "
                    f"({to_locale_string(metrics.data_events_logged)} events in 7 days). "
                    "Consider refining event selectors to log only necessary S3/Lambda data events."
                ),
                auto_executable=False,
                current_configuration={
                    "dataEventsEnabled": True,
                    "dataEventsCount": metrics.data_events_logged,
                },
                recommended_configuration={"optimizeEventSelectors": True, "reduceDataEvents": True},
                tags={},
            )
        )

    # Check for trails logging to CloudWatch Logs (can be expensive)
    if trail.get("CloudWatchLogsLogGroupArn") and metrics.events_logged > 5000000:
        # CloudWatch Logs ingestion: $0.50/GB, storage: $0.03/GB/month
        estimated_log_size_gb = metrics.events_logged * 0.000001  # Rough estimate: 1KB per event
        estimated_monthly_cost = estimated_log_size_gb * 0.50 * 4.3
        potential_savings = estimated_monthly_cost * 0.2  # Assume 20% from retention policy
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=potential_savings,
                confidence="LOW",
                reasoning=(
                    "CloudTrail trail logs to CloudWatch Logs with high event volume "
                    f"({to_locale_string(metrics.events_logged)} events in 7 days). Ensure "
                    "CloudWatch Logs retention policy is configured to avoid excessive storage "
                    "costs."
                ),
                auto_executable=False,
                current_configuration={
                    "cloudWatchLogsEnabled": True,
                    "eventsCount": metrics.events_logged,
                },
                recommended_configuration={"configureLogRetention": True, "retentionDays": 90},
                tags={},
            )
        )

    # Check for duplicate trails (multi-region + single-region)
    if trail.get("IsMultiRegionTrail") and trail.get("IsOrganizationTrail") is False:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # No direct savings, but optimization
                confidence="LOW",
                reasoning=(
                    "CloudTrail trail is multi-region but not organization-wide. Consider using "
                    "organization trail to reduce duplication."
                ),
                auto_executable=False,
                current_configuration={"isMultiRegion": True, "isOrganizationTrail": False},
                recommended_configuration={"useOrganizationTrail": True},
                tags={},
            )
        )

    return recommendations
