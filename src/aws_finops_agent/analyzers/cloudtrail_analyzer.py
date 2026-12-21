"""CloudTrail Analyzer.

Analyzes AWS CloudTrail configuration for cost optimization opportunities (duplicate trails,
custom data events, CloudWatch Logs forwarding).
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.analyzers import SECURITY_TRADE_OFF as TRADE_OFF
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

cloudtrail_client = regional_client("cloudtrail")


def analyze_cloudtrail() -> list[OptimizationRecommendation]:
    logger.info("Starting CloudTrail analysis...")
    trails = _get_all_cloudtrail_trails()
    logger.info("Found %d CloudTrail trails", len(trails))

    details_list: list[dict[str, Any]] = []
    for trail in trails:
        trail_arn = trail.get("TrailARN")
        if not trail_arn:
            continue
        # list_trails returns a multi-region trail in every region: analyze it only in its
        # home region, so each trail is reported once and duplicates compare like with like.
        home = trail.get("HomeRegion")
        if home and home != scan_region():
            continue
        try:
            details = _get_trail_details(trail_arn)
            if details:
                details_list.append(details)
        except Exception:
            logger.exception("Error analyzing CloudTrail trail %s", trail_arn)

    recommendations: list[OptimizationRecommendation] = []
    multi_region_trails = [t for t in details_list if t.get("IsMultiRegionTrail")]
    has_duplicate_trails = len(details_list) > 1 and len(multi_region_trails) >= 1

    for details in details_list:
        recommendations.extend(
            _analyze_cloudtrail_trail(details, has_duplicate_trails=has_duplicate_trails)
        )

    logger.info("Generated %d CloudTrail recommendations", len(recommendations))
    return recommendations


def _get_all_cloudtrail_trails() -> list[dict[str, Any]]:
    trails: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {}
        if next_token:
            params["NextToken"] = next_token
        response = cloudtrail_client.list_trails(**params)
        trails.extend(response.get("Trails") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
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


def _analyze_cloudtrail_trail(
    trail: dict[str, Any] | None, *, has_duplicate_trails: bool = False
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not trail or not trail.get("TrailARN") or not trail.get("Name"):
        return recommendations
    trail_arn: str = trail["TrailARN"]

    # Additional trails beyond the first free management-event copy incur $2.00 per 100k events.
    if has_duplicate_trails and not trail.get("IsMultiRegionTrail"):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                reasoning=(
                    "Account has both a multi-region trail and this single-region trail. "
                    "Only the first copy of management events is free; duplicate trails incur "
                    "$2.00 per 100,000 management events."
                ),
                auto_executable=False,
                current_configuration={"isMultiRegion": False, "duplicateTrail": True},
                recommended_configuration={"consolidateTrails": True},
                tags={},
            )
        )

    # Trails with custom event selectors (data events) incur $0.10 per 100,000 events.
    if trail.get("HasCustomEventSelectors"):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f"{TRADE_OFF}CloudTrail trail has custom event selectors enabled (e.g., S3/Lambda data "
                    "events billed at $0.10 per 100,000 events). Review selectors to ensure only "
                    "required buckets/functions are logged."
                ),
                auto_executable=False,
                current_configuration={"dataEventsEnabled": True},
                recommended_configuration={"optimizeEventSelectors": True},
                tags={},
            )
        )

    # Trails forwarding to CloudWatch Logs incur ingestion ($0.50/GB) + storage ($0.03/GB-mo).
    if trail.get("CloudWatchLogsLogGroupArn"):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f"{TRADE_OFF}CloudTrail trail forwards events to CloudWatch Logs. Ensure a log retention "
                    "policy is set and verify CloudWatch forwarding is required alongside S3."
                ),
                auto_executable=False,
                current_configuration={"cloudWatchLogsEnabled": True},
                recommended_configuration={"configureLogRetention": True, "retentionDays": 90},
                tags={},
            )
        )

    # Multi-region trail that is not an organization trail
    if trail.get("IsMultiRegionTrail") and trail.get("IsOrganizationTrail") is False:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=trail_arn,
                resource_type="CLOUDTRAIL",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    "CloudTrail trail is multi-region but not organization-wide. Consider using "
                    "an organization trail to reduce duplication across accounts."
                ),
                auto_executable=False,
                current_configuration={"isMultiRegion": True, "isOrganizationTrail": False},
                recommended_configuration={"useOrganizationTrail": True},
                tags={},
            )
        )

    return recommendations
