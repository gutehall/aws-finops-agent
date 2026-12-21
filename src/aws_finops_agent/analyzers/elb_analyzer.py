"""ELB Analyzer.

Analyzes Application and Network Load Balancers for missing healthy targets and idle usage.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

elb_client = regional_client("elbv2")
cloudwatch_client = regional_client("cloudwatch")

# ELB pricing (approximate)
ELB_PRICING: dict[str, float] = {
    "APPLICATION_LOAD_BALANCER_HOUR": 0.0225,  # $0.0225 per hour
    "NETWORK_LOAD_BALANCER_HOUR": 0.0225,  # $0.0225 per hour
    "CLASSIC_LOAD_BALANCER_HOUR": 0.025,  # $0.025 per hour
    "LCU_HOUR": 0.008,  # $0.008 per LCU-hour (Application/NLB)
}


def analyze_load_balancers() -> list[OptimizationRecommendation]:
    # Listing raises. A failed call on one balancer skips that balancer and keeps the rest.
    recommendations: list[OptimizationRecommendation] = []
    for lb in _get_all_load_balancers():
        if not lb.get("LoadBalancerArn"):
            continue
        try:
            recommendations.extend(_analyze_load_balancer(lb))
        except Exception as error:
            skip_failed_resource(
                "ELB", lb.get("LoadBalancerName") or lb.get("LoadBalancerArn"), error
            )
    return recommendations


def _get_all_load_balancers() -> list[dict[str, Any]]:
    load_balancers: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"PageSize": 100}
        if marker:
            params["Marker"] = marker
        response = elb_client.describe_load_balancers(**params)
        load_balancers.extend(
            lb for lb in response.get("LoadBalancers") or [] if lb.get("LoadBalancerName")
        )
        marker = response.get("NextMarker")
        if not marker:
            break
    return load_balancers


def _analyze_load_balancer(lb: dict[str, Any]) -> list[OptimizationRecommendation]:
    arn = lb.get("LoadBalancerArn")
    name = lb.get("LoadBalancerName")
    if not arn or not name:
        return []

    recommendations: list[OptimizationRecommendation] = []

    # DescribeLoadBalancers has no tags; when absent they stay unknown for the join fallback.
    raw_tags = lb.get("Tags")
    record_identity(id=name, tags=raw_tags)
    tag_map: dict[str, str] = {}
    for tag in raw_tags or []:
        if tag.get("Key") and tag.get("Value"):
            tag_map[tag["Key"]] = tag["Value"]

    if is_excluded(tag_map):
        return []

    # Get target groups
    target_groups = _get_target_groups(arn)
    healthy_targets = _get_healthy_targets_count(target_groups)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    lb_type = lb.get("Type") or "application"
    conn_metric = "ActiveFlowCount" if lb_type in ("network", "gateway") else "ActiveConnectionCount"
    active_connections = _get_elb_metric(arn, conn_metric, start_time, end_time, lb_type)
    processed_bytes = _get_elb_metric(arn, "ProcessedBytes", start_time, end_time, lb_type)

    # No datapoints (or a failed query) is unknown use, not zero use.
    usage_measured = bool(active_connections) and bool(processed_bytes)
    avg_active_connections = _calculate_average(active_connections)
    total_processed_bytes = sum(dp.get("Sum") or 0 for dp in processed_bytes)

    # Estimate monthly cost
    hourly_cost = (
        ELB_PRICING["NETWORK_LOAD_BALANCER_HOUR"]
        if lb_type == "network"
        else ELB_PRICING["APPLICATION_LOAD_BALANCER_HOUR"]
    )
    monthly_base_cost = hourly_cost * 730

    # Estimate LCU costs from processed bytes alone (one LCU covers about 1 GB per hour):
    # the average GB per hour over the 7-day window, billed for a 730-hour month.
    avg_gb_per_hour = (total_processed_bytes / (1024 * 1024 * 1024)) / (7 * 24)
    estimated_lcu_cost = avg_gb_per_hour * ELB_PRICING["LCU_HOUR"] * 730
    estimated_monthly_cost = monthly_base_cost + estimated_lcu_cost

    # Check for load balancer with no healthy targets
    if healthy_targets == 0 and len(target_groups) > 0:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="ELB",
                current_configuration={
                    "loadBalancerType": lb_type,
                    "targetGroups": len(target_groups),
                    "healthyTargets": 0,
                    "monthlyCost": estimated_monthly_cost,
                },
                recommended_configuration={},
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning=(
                    "Load balancer has no healthy targets. Consider terminating if not needed."
                ),
                auto_executable=False,
                tags=tag_map,
            )
        )

    # Check for idle load balancer (less than 1MB processed); one TERMINATE per balancer.
    elif (
        usage_measured
        and avg_active_connections < 1
        and total_processed_bytes < 1024 * 1024
    ):
        processed_mb = to_fixed(total_processed_bytes / (1024 * 1024), 2)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="ELB",
                current_configuration={
                    "loadBalancerType": lb_type,
                    "avgActiveConnections": to_fixed(avg_active_connections, 2),
                    "processedBytes": processed_mb + " MB",
                    "monthlyCost": estimated_monthly_cost,
                },
                recommended_configuration={},
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="MEDIUM",
                action_type="TERMINATE",
                reasoning=(
                    f"Load balancer has very low usage ({to_fixed(avg_active_connections, 2)} "
                    f"avg connections, {processed_mb} MB processed in 7 days). Consider "
                    "removing if not needed."
                ),
                auto_executable=False,
                tags=tag_map,
            )
        )

    return recommendations


def _get_target_groups(load_balancer_arn: str) -> list[dict[str, Any]]:
    target_groups: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"LoadBalancerArn": load_balancer_arn, "PageSize": 100}
        if marker:
            params["Marker"] = marker
        response = elb_client.describe_target_groups(**params)
        target_groups.extend(response.get("TargetGroups") or [])
        marker = response.get("NextMarker")
        if not marker:
            break
    return target_groups


def _get_healthy_targets_count(target_groups: list[dict[str, Any]]) -> int:
    healthy_count = 0
    for tg in target_groups:
        tg_arn = tg.get("TargetGroupArn")
        if not tg_arn:
            continue
        # A failure raises: an unknown health is not "no healthy targets".
        response = elb_client.describe_target_health(TargetGroupArn=tg_arn)
        healthy_count += sum(
            1
            for desc in response.get("TargetHealthDescriptions") or []
            if (desc.get("TargetHealth") or {}).get("State") == "healthy"
        )
    return healthy_count


def _elb_dimension_value(load_balancer_arn: str) -> str:
    """Extract CloudWatch LoadBalancer dimension (e.g. app/name/id or net/name/id)."""
    marker = "loadbalancer/"
    if marker in load_balancer_arn:
        return load_balancer_arn.split(marker, 1)[1]
    return load_balancer_arn.split("/")[-1]


def _elb_namespace(lb_type: str) -> str:
    if lb_type == "network":
        return "AWS/NetworkELB"
    if lb_type == "gateway":
        return "AWS/GatewayELB"
    return "AWS/ApplicationELB"


def _get_elb_metric(
    load_balancer_arn: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
    lb_type: str = "application",
) -> list[dict[str, Any]]:
    lb_dimension = _elb_dimension_value(load_balancer_arn)
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace=_elb_namespace(lb_type),
            MetricName=metric_name,
            Dimensions=[{"Name": "LoadBalancer", "Value": lb_dimension}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,  # 1 hour
            Statistics=["Average", "Sum"],
        )
        return list(response.get("Datapoints") or [])
    except Exception:
        raise


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)
