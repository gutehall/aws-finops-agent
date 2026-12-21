"""WAF Analyzer.

Analyzes AWS WAF (Web Application Firewall) for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.analyzers import SECURITY_TRADE_OFF as TRADE_OFF
from aws_finops_agent.aws.scan_scope import (
    current_scan_context,
    global_client,
    regional_client,
    scan_region,
)
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed, to_locale_string

logger = logging.getLogger(__name__)

waf_client = regional_client("wafv2")
waf_cloudfront_client = global_client("wafv2")
cloudwatch_client = regional_client("cloudwatch")
cloudwatch_cloudfront_client = global_client("cloudwatch")


@dataclass
class WafMetrics:
    request_count: float
    blocked_requests: float
    allowed_requests: float


def analyze_waf() -> list[OptimizationRecommendation]:
    logger.info("Starting WAF analysis...")
    recommendations: list[OptimizationRecommendation] = []

    # Analyze both REGIONAL and CLOUDFRONT scopes
    regional = _get_all_web_acls("REGIONAL")
    cloudfront = _get_all_web_acls("CLOUDFRONT")
    all_web_acls = [(acl, "REGIONAL") for acl in regional] + [
        (acl, "CLOUDFRONT") for acl in cloudfront
    ]
    logger.info("Found %d WebACLs", len(all_web_acls))

    for acl_summary, scope in all_web_acls:
        acl_id, name = acl_summary.get("Id"), acl_summary.get("Name")
        if not acl_id or not name:
            continue
        try:
            web_acl = _get_web_acl_details(acl_id, name, scope)
            metrics = _get_waf_metrics(name, scope)
            recommendations.extend(_analyze_web_acl(web_acl, metrics, scope))
        except Exception:
            logger.exception("Error analyzing WebACL %s", name)

    logger.info("Generated %d WAF recommendations", len(recommendations))
    return recommendations


def _get_all_web_acls(scope: str) -> list[dict[str, Any]]:
    web_acls: list[dict[str, Any]] = []
    next_marker: str | None = None
    use_global = scope == "CLOUDFRONT" and current_scan_context().region != "us-east-1"
    try:
        while True:
            params: dict[str, Any] = {"Scope": scope, "Limit": 100}
            if next_marker:
                params["NextMarker"] = next_marker
            response = (
                waf_cloudfront_client.list_web_acls(**params)
                if use_global
                else waf_client.list_web_acls(**params)
            )
            web_acls.extend(response.get("WebACLs") or [])
            next_marker = response.get("NextMarker")
            if not next_marker:
                break
    except Exception:
        if scope == "CLOUDFRONT":
            logger.warning("Could not list CloudFront WebACLs in us-east-1, skipping...")
            return []
        raise
    return web_acls


def _get_web_acl_details(acl_id: str, name: str, scope: str) -> dict[str, Any] | None:
    use_global = scope == "CLOUDFRONT" and current_scan_context().region != "us-east-1"
    try:
        response = (
            waf_cloudfront_client.get_web_acl(Id=acl_id, Name=name, Scope=scope)
            if use_global
            else waf_client.get_web_acl(Id=acl_id, Name=name, Scope=scope)
        )
        web_acl: dict[str, Any] | None = response.get("WebACL") or None
        return web_acl
    except Exception:
        logger.warning("Could not get WebACL details for %s", name)
        return None


def _get_waf_metrics(web_acl_name: str, scope: str) -> WafMetrics | None:
    """Web ACL totals for 7 days, or None when CloudWatch has no datapoints or fails.

    The web ACL total is the `Rule=ALL` series. CloudFront web ACLs publish in us-east-1
    without a Region dimension; regional ones carry `Region=<region>`.
    """
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)  # 7 days
    use_global = scope == "CLOUDFRONT" and current_scan_context().region != "us-east-1"

    dimensions = [{"Name": "WebACL", "Value": web_acl_name}, {"Name": "Rule", "Value": "ALL"}]
    if scope != "CLOUDFRONT":
        dimensions.append({"Name": "Region", "Value": scan_region()})

    def total(metric_name: str) -> float | None:
        params: dict[str, Any] = {
            "Namespace": "AWS/WAFV2",
            "MetricName": metric_name,
            "Dimensions": dimensions,
            "StartTime": start_time,
            "EndTime": end_time,
            "Period": 86400,
            "Statistics": ["Sum"],
        }
        response = (
            cloudwatch_cloudfront_client.get_metric_statistics(**params)
            if use_global
            else cloudwatch_client.get_metric_statistics(**params)
        )
        points = response.get("Datapoints") or []
        return sum(dp.get("Sum") or 0 for dp in points) if points else None

    try:
        allowed = total("AllowedRequests")
        blocked = total("BlockedRequests")
    except Exception as error:
        logger.warning("Could not fetch WAF metrics for %s: %s", web_acl_name, error)
        return None
    if allowed is None and blocked is None:
        return None  # no data is not "no traffic"
    allowed, blocked = allowed or 0, blocked or 0
    return WafMetrics(
        request_count=allowed + blocked, blocked_requests=blocked, allowed_requests=allowed
    )


def _analyze_web_acl(
    web_acl: dict[str, Any] | None, metrics: WafMetrics | None, scope: str
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not web_acl or not web_acl.get("ARN") or not web_acl.get("Name"):
        return recommendations
    arn: str = web_acl["ARN"]
    name: str = web_acl["Name"]

    rule_count = len(web_acl.get("Rules") or [])

    # Check for unused WebACL (no traffic)
    if metrics is not None and metrics.request_count == 0:
        # WAF pricing: $5/month per WebACL + $1/month per rule
        estimated_monthly_cost = 5 + rule_count
        recommendations.append(
            OptimizationRecommendation(
                resource_id=arn,
                resource_type="WAF",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="MEDIUM",
                reasoning=(
                    f'WebACL "{name}" has no traffic in the last 7 days. Consider removing if '
                    "not needed."
                ),
                auto_executable=False,
                current_configuration={"ruleCount": rule_count, "scope": scope, "requestCount": 0},
                recommended_configuration={"action": "Delete unused WebACL"},
                tags={},
            )
        )

    # Check for WebACL with no blocked requests (rules might not be effective)
    if metrics is not None and metrics.request_count > 1000 and metrics.blocked_requests == 0:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=arn,
                resource_type="WAF",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # No direct savings, but optimization opportunity
                confidence="LOW",
                reasoning=(
                    f'WebACL "{name}" processed {to_locale_string(metrics.request_count)} '
                    "requests but blocked none. Review rules to ensure they're configured "
                    "correctly or remove if not needed."
                ),
                auto_executable=False,
                current_configuration={
                    "ruleCount": rule_count,
                    "blockedRequests": 0,
                    "allowedRequests": metrics.allowed_requests,
                },
                recommended_configuration={"action": "Review rule effectiveness"},
                tags={},
            )
        )

    # Check for WebACL with many rules (potential cost optimization)
    if rule_count > 10:
        rule_cost = rule_count * 1  # $1/month per rule
        potential_savings = (rule_count - 10) * 1 * 0.3  # Assume 30% could be consolidated
        recommendations.append(
            OptimizationRecommendation(
                resource_id=arn,
                resource_type="WAF",
                action_type="MODIFY",
                estimated_monthly_savings=potential_savings,
                evidence="share",
                confidence="LOW",
                reasoning=(
                    f'{TRADE_OFF}WebACL "{name}" has {rule_count} rules (${js_str(rule_cost)}/month for '
                    "rules). Consider consolidating or removing unused rules."
                ),
                auto_executable=False,
                current_configuration={"ruleCount": rule_count, "ruleCost": rule_cost},
                recommended_configuration={"action": "Consolidate rules"},
                tags={},
            )
        )

    # Check for low block rate (might indicate rules are too permissive or not needed)
    if metrics is not None and metrics.request_count > 10000 and metrics.blocked_requests > 0:
        block_rate = (metrics.blocked_requests / metrics.request_count) * 100
        if block_rate < 0.1:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=arn,
                    resource_type="WAF",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f'WebACL "{name}" has a very low block rate ({to_fixed(block_rate, 3)}%). '
                        "Review if all rules are necessary."
                    ),
                    auto_executable=False,
                    current_configuration={"blockRate": block_rate, "ruleCount": rule_count},
                    recommended_configuration={"action": "Review rule necessity"},
                    tags={},
                )
            )

    return recommendations
