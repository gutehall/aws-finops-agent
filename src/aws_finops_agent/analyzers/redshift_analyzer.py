"""Redshift Analyzer.

Analyzes Redshift clusters for paused, idle and oversized clusters and long-running queries.
"""

from __future__ import annotations

import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import OptimizationRecommendation, PriceSource
from aws_finops_agent.services.aws_pricing_service import get_pricing_service
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

redshift_client = regional_client("redshift")
cloudwatch_client = regional_client("cloudwatch")

# Fallback monthly price per node by node type
NODE_TYPE_PRICING: dict[str, float] = {
    "dc2.large": 180,
    "dc2.8xlarge": 1440,
    "ra3.xlplus": 1095,
    "ra3.4xlarge": 4380,
    "ra3.16xlarge": 17520,
}


def analyze_redshift_clusters() -> list[OptimizationRecommendation]:
    clusters = _get_all_redshift_clusters()
    recommendations: list[OptimizationRecommendation] = []
    for cluster in clusters:
        if not cluster.get("ClusterIdentifier"):
            continue
        try:
            recommendations.extend(_analyze_redshift_cluster(cluster))
        except Exception:
            logger.exception("Error analyzing Redshift cluster %s", cluster.get("ClusterIdentifier"))
    return recommendations


def _get_all_redshift_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if marker:
            params["Marker"] = marker
        response = redshift_client.describe_clusters(**params)
        clusters.extend(c for c in response.get("Clusters") or [] if c.get("ClusterIdentifier"))
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _analyze_redshift_cluster(cluster: dict[str, Any]) -> list[OptimizationRecommendation]:
    cluster_id = cluster.get("ClusterIdentifier")
    if not cluster_id or not cluster.get("NodeType"):
        return []

    recommendations: list[OptimizationRecommendation] = []

    # Check for exclusion tags
    tags: list[dict[str, Any]] = cluster.get("Tags") or []
    record_identity(id=cluster_id, tags=tags)
    tag_out: dict[str, str] = {}
    for tag in tags:
        if tag.get("Key") and tag.get("Value"):
            tag_out[tag["Key"]] = tag["Value"]
    if is_excluded(tag_out):
        return []

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    cpu_metrics = _get_redshift_metric(cluster_id, "CPUUtilization", start_time, end_time)
    connections = _get_redshift_metric(cluster_id, "DatabaseConnections", start_time, end_time)
    query_duration = _get_redshift_metric(cluster_id, "QueryDuration", start_time, end_time)

    avg_cpu = _calculate_average(cpu_metrics)
    avg_connections = _calculate_average(connections)
    avg_query_duration = _calculate_average(query_duration)

    node_count = cluster.get("NumberOfNodes") or 1
    node_type: str = cluster.get("NodeType") or "unknown"
    region = scan_region()

    price_source: PriceSource = "legacy-table"
    try:
        dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
        use_dynamic = dynamic_enabled is not None and dynamic_enabled.lower() == "true"
        if use_dynamic and node_type != "unknown":
            # Redshift pricing uses format like "dc2.large", "ra3.xlplus", etc.
            quote = get_pricing_service().quote_on_demand_price("AmazonRedshift", node_type, region)
            estimated_monthly_cost = quote.price * node_count
            price_source = quote.source
        else:
            price_per_node = NODE_TYPE_PRICING.get(node_type.lower()) or 500
            estimated_monthly_cost = price_per_node * node_count
    except Exception as error:
        logger.warning("Failed to get Redshift pricing for %s, using estimate: %s", node_type, error)
        estimated_monthly_cost = node_count * 500  # Fallback estimate

    # Check for paused cluster
    if cluster.get("ClusterStatus") == "paused":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="REDSHIFT",
                current_configuration={
                    "nodeType": cluster.get("NodeType"),
                    "nodeCount": node_count,
                    "status": cluster.get("ClusterStatus"),
                    "monthlyCost": estimated_monthly_cost,
                },
                recommended_configuration={},
                estimated_monthly_savings=estimated_monthly_cost,
                price_source=price_source,
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning="Redshift cluster is paused. Consider terminating if no longer needed.",
                auto_executable=False,
                tags=tag_out,
            )
        )
        return recommendations

    # Check for idle cluster
    if avg_cpu < 5 and avg_connections < 1:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="REDSHIFT",
                current_configuration={
                    "nodeType": cluster.get("NodeType"),
                    "nodeCount": node_count,
                    "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                    "avgConnections": to_fixed(avg_connections, 2),
                    "monthlyCost": estimated_monthly_cost,
                },
                recommended_configuration={},
                estimated_monthly_savings=estimated_monthly_cost,
                price_source=price_source,
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning=(
                    f"Redshift cluster has very low utilization (CPU: {to_fixed(avg_cpu, 2)}%, "
                    f"Connections: {to_fixed(avg_connections, 2)}). Consider pausing or "
                    "terminating if not needed."
                ),
                auto_executable=False,
                tags=tag_out,
            )
        )

    # Check for oversized cluster with sophisticated right-sizing
    if avg_cpu < 30 and node_count > 1:
        # Optimal node count based on CPU utilization with 30% headroom
        recommended_nodes = max(1, math.ceil(node_count * (avg_cpu / 100) * 1.3))
        price_per_node = estimated_monthly_cost / node_count
        recommended_cost = recommended_nodes * price_per_node
        savings = estimated_monthly_cost - recommended_cost

        if savings > 100 and recommended_nodes < node_count:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=cluster_id,
                    resource_type="REDSHIFT",
                    current_configuration={
                        "nodeType": cluster.get("NodeType"),
                        "nodeCount": node_count,
                        "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                        "avgConnections": to_fixed(avg_connections, 2),
                        "monthlyCost": estimated_monthly_cost,
                    },
                    recommended_configuration={
                        "nodeCount": recommended_nodes,
                        "estimatedMonthlyCost": recommended_cost,
                    },
                    estimated_monthly_savings=savings,
                    price_source=price_source,
                    confidence="HIGH" if avg_cpu < 20 else "MEDIUM",
                    action_type="SCALE",
                    reasoning=(
                        "Redshift cluster is oversized with low CPU utilization "
                        f"({to_fixed(avg_cpu, 2)}%). Right-sizing from {js_str(node_count)} to "
                        f"{js_str(recommended_nodes)} nodes would save ${to_fixed(savings, 2)}"
                        "/month."
                    ),
                    auto_executable=False,
                    tags=tag_out,
                )
            )

    # Check for long-running queries (potential optimization opportunity)
    if avg_query_duration > 300000:  # > 5 minutes
        seconds = to_fixed(avg_query_duration / 1000, 2)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="REDSHIFT",
                current_configuration={
                    "avgQueryDuration": seconds + " seconds",
                    "monthlyCost": estimated_monthly_cost,
                },
                recommended_configuration={
                    "suggestion": "Optimize queries and review table design",
                },
                estimated_monthly_savings=0,  # Indirect savings
                confidence="LOW",
                action_type="MODIFY",
                reasoning=(
                    f"Redshift cluster has long-running queries (avg {seconds}s). Consider "
                    "optimizing queries and reviewing table design for better performance."
                ),
                auto_executable=False,
                tags=tag_out,
            )
        )

    return recommendations


def _get_redshift_metric(
    cluster_id: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Redshift",
            MetricName=metric_name,
            Dimensions=[{"Name": "ClusterIdentifier", "Value": cluster_id}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,  # 1 hour
            Statistics=["Average", "Sum"],
        )
        return list(response.get("Datapoints") or [])
    except Exception as error:
        logger.warning("Error getting Redshift metrics for %s: %s", cluster_id, error)
        return []


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)
