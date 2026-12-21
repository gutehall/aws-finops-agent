"""MSK (Managed Streaming for Apache Kafka) Analyzer.

Analyzes MSK clusters for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

kafka_client = regional_client("kafka")
cloudwatch_client = regional_client("cloudwatch")


# MSK has no Price List lookup here: this per-broker figure is an assumption, so every
# saving built on it is graded share.
ASSUMED_BROKER_MONTHLY = 100


@dataclass
class MskMetrics:
    """Cluster totals: the per-broker averages summed over every broker."""

    bytes_in_per_sec: float
    bytes_out_per_sec: float
    messages_in_per_sec: float


def analyze_msk_clusters() -> list[OptimizationRecommendation]:
    logger.info("Starting MSK analysis...")
    clusters = _get_all_msk_clusters()
    logger.info("Found %d MSK clusters", len(clusters))

    recommendations: list[OptimizationRecommendation] = []
    for cluster in clusters:
        arn = cluster.get("ClusterArn")
        if not arn:
            continue
        try:
            details = _get_cluster_details(arn)
            cluster_name = (
                (details or {}).get("ClusterName")
                or cluster.get("ClusterName")
                or arn.split("/")[-1]
            )
            metrics = _get_msk_metrics(cluster_name)
            recommendations.extend(_analyze_msk_cluster(details, metrics))
        except Exception:
            logger.exception("Error analyzing MSK cluster %s", arn)

    logger.info("Generated %d MSK recommendations", len(recommendations))
    return recommendations


def _get_all_msk_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = kafka_client.list_clusters(**params)
        clusters.extend(c for c in response.get("ClusterInfoList") or [] if c.get("ClusterArn"))
        next_token = response.get("NextToken")
        if not next_token:
            break
    return clusters


def _get_cluster_details(cluster_arn: str) -> dict[str, Any] | None:
    try:
        response = kafka_client.describe_cluster(ClusterArn=cluster_arn)
        info: dict[str, Any] | None = response.get("ClusterInfo") or None
        return info
    except Exception:
        logger.warning("Could not get MSK cluster details for %s", cluster_arn)
        return None


def _broker_ids(cluster_name: str) -> list[str]:
    """Broker IDs with BytesInPerSec metrics: MSK publishes these per broker only."""
    ids: dict[str, None] = {}
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {
            "Namespace": "AWS/Kafka",
            "MetricName": "BytesInPerSec",
            "Dimensions": [{"Name": "Cluster Name", "Value": cluster_name}],
        }
        if next_token:
            params["NextToken"] = next_token
        response = cloudwatch_client.list_metrics(**params)
        for metric in response.get("Metrics") or []:
            dims = {d.get("Name"): d.get("Value") for d in metric.get("Dimensions") or []}
            broker = dims.get("Broker ID")
            if broker and set(dims) == {"Cluster Name", "Broker ID"}:
                ids[broker] = None
        next_token = response.get("NextToken")
        if not next_token:
            break
    return list(ids)


def _get_msk_metrics(cluster_name: str) -> MskMetrics | None:
    """Cluster traffic, or None when unknown (no broker datapoints or a failed query)."""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    measured = False

    def average(metric_name: str, broker_id: str) -> float:
        nonlocal measured
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Kafka",
            MetricName=metric_name,
            Dimensions=[
                {"Name": "Cluster Name", "Value": cluster_name},
                {"Name": "Broker ID", "Value": broker_id},
            ],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Average"],
        )
        points = response.get("Datapoints") or []
        measured = measured or bool(points)
        return sum(dp.get("Average") or 0 for dp in points) / len(points) if points else 0

    try:
        brokers = _broker_ids(cluster_name)
        bytes_in = sum(average("BytesInPerSec", b) for b in brokers)
        bytes_out = sum(average("BytesOutPerSec", b) for b in brokers)
        messages_in = sum(average("MessagesInPerSec", b) for b in brokers)
    except Exception as error:
        logger.warning("Could not fetch MSK metrics for %s: %r", cluster_name, error)
        return None
    if not measured:
        logger.info("No MSK broker metrics for %s: traffic unknown", cluster_name)
        return None
    return MskMetrics(bytes_in, bytes_out, messages_in)


def _analyze_msk_cluster(
    cluster: dict[str, Any] | None, metrics: MskMetrics | None
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not cluster or not cluster.get("ClusterArn") or not cluster.get("ClusterName"):
        return recommendations
    if metrics is None:
        return recommendations  # traffic unknown: no idle or right-size finding
    arn: str = cluster["ClusterArn"]
    broker_count: int = cluster.get("NumberOfBrokerNodes") or 1
    # Broker count must stay a multiple of the number of Availability Zones (client subnets).
    zones = len((cluster.get("BrokerNodeGroupInfo") or {}).get("ClientSubnets") or []) or 1

    # Check for idle MSK cluster
    if (
        metrics.bytes_in_per_sec == 0
        and metrics.bytes_out_per_sec == 0
        and metrics.messages_in_per_sec == 0
    ):
        estimated_monthly_cost = broker_count * ASSUMED_BROKER_MONTHLY
        recommendations.append(
            OptimizationRecommendation(
                resource_id=arn,
                resource_type="MSK",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                evidence="share",
                # Zero traffic for a week can be a standby or DR cluster.
                confidence="MEDIUM",
                reasoning=(
                    "MSK cluster appears idle (no message traffic). Cluster with "
                    f"{broker_count} broker(s) is incurring costs."
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        )

    # Check for right-sizing opportunity (low utilization)
    avg_throughput_mbps = (metrics.bytes_in_per_sec + metrics.bytes_out_per_sec) / (1024 * 1024)
    if broker_count > zones and avg_throughput_mbps < 10:
        recommended_brokers = max(zones, math.ceil(broker_count / 2 / zones) * zones)
        savings = (broker_count - recommended_brokers) * ASSUMED_BROKER_MONTHLY
        if savings > 50:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=arn,
                    resource_type="MSK",
                    action_type="RESIZE",
                    estimated_monthly_savings=savings,
                    evidence="share",
                    confidence="MEDIUM",
                    reasoning=(
                        f"MSK cluster has low throughput ({to_fixed(avg_throughput_mbps, 2)} "
                        f"MB/s) with {broker_count} brokers. Consider reducing to "
                        f"{recommended_brokers} broker(s)."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "brokerCount": broker_count,
                        "throughputMBps": avg_throughput_mbps,
                    },
                    recommended_configuration={"brokerCount": recommended_brokers},
                    tags={},
                )
            )

    # Check for storage optimization (simplified - would need broker node group info).
    # MSK storage is managed, so this is a lower priority check.
    if metrics.messages_in_per_sec < 100:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=arn,
                resource_type="MSK",
                action_type="MODIFY",
                # Storage optimization would require additional API calls
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    "MSK cluster has low message throughput "
                    f"({to_fixed(metrics.messages_in_per_sec, 2)} messages/sec). Consider "
                    "reviewing storage and broker configuration."
                ),
                auto_executable=False,
                current_configuration={"messagesPerSec": metrics.messages_in_per_sec},
                recommended_configuration={"reviewStorageRequirements": True},
                tags={},
            )
        )

    return recommendations
