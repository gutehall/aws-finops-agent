"""Database Services Analyzer.

Analyzes Aurora and Neptune clusters for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

rds_client = regional_client("rds")
neptune_client = regional_client("neptune")
cloudwatch_client = regional_client("cloudwatch")


# Metric fields are None when there were no datapoints or the query failed: unknown, not 0.
@dataclass
class AuroraMetrics:
    cpu_utilization: float | None
    connections: float | None
    read_latency: float | None
    write_latency: float | None


@dataclass
class NeptuneMetrics:
    cpu_utilization: float | None
    connections: float | None
    query_latency: float | None


def analyze_database_services() -> list[OptimizationRecommendation]:
    logger.info("Starting database services analysis (Aurora, Neptune)...")
    all_recommendations = [*_analyze_aurora_clusters(), *_analyze_neptune_clusters()]
    logger.info("Generated %d database service recommendations", len(all_recommendations))
    return all_recommendations


def _analyze_aurora_clusters() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    clusters = _get_all_aurora_clusters()
    logger.info("Found %d Aurora clusters", len(clusters))
    for cluster in clusters:
        cluster_id = cluster.get("DBClusterIdentifier")
        if not cluster_id:
            continue
        try:
            rec = _analyze_aurora_cluster(cluster, _get_aurora_metrics(cluster_id))
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing Aurora cluster %s", cluster_id)
    return recommendations


def _analyze_neptune_clusters() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    clusters = _get_all_neptune_clusters()
    logger.info("Found %d Neptune clusters", len(clusters))
    for cluster in clusters:
        cluster_id = cluster.get("DBClusterIdentifier")
        if not cluster_id:
            continue
        try:
            rec = _analyze_neptune_cluster(cluster, _get_neptune_metrics(cluster_id))
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing Neptune cluster %s", cluster_id)
    return recommendations


def _get_all_aurora_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if marker:
            params["Marker"] = marker
        response = rds_client.describe_db_clusters(**params)
        for cluster in response.get("DBClusters") or []:
            if "aurora" in (cluster.get("Engine") or ""):
                clusters.append(cluster)
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _average(response: dict[str, Any]) -> float | None:
    datapoints = response.get("Datapoints") or []
    if not datapoints:
        return None
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)


def _cluster_metric(
    namespace: str, metric_name: str, cluster_id: str, start_time: datetime, end_time: datetime
) -> dict[str, Any]:
    response: dict[str, Any] = cloudwatch_client.get_metric_statistics(
        Namespace=namespace,
        MetricName=metric_name,
        Dimensions=[{"Name": "DBClusterIdentifier", "Value": cluster_id}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,
        Statistics=["Average"],
    )
    return response


def _get_aurora_metrics(cluster_id: str) -> AuroraMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    try:
        cpu, connections, read_latency, write_latency = (
            _cluster_metric("AWS/RDS", name, cluster_id, start_time, end_time)
            for name in ("CPUUtilization", "DatabaseConnections", "ReadLatency", "WriteLatency")
        )
        return AuroraMetrics(
            cpu_utilization=_average(cpu),
            connections=_average(connections),
            read_latency=_average(read_latency),
            write_latency=_average(write_latency),
        )
    except Exception as error:
        logger.warning("Could not fetch Aurora metrics for %s: %s", cluster_id, error)
        return AuroraMetrics(None, None, None, None)


def _analyze_aurora_cluster(
    cluster: dict[str, Any], metrics: AuroraMetrics
) -> OptimizationRecommendation | None:
    cluster_id = cluster.get("DBClusterIdentifier")
    cpu, connections = metrics.cpu_utilization, metrics.connections
    if not cluster_id or cpu is None:
        return None  # CPU unknown: no usage-based finding

    # Check for idle Aurora cluster (fixed dollar amounts below are guesses: graded share)
    if connections is not None and cpu < 5 and connections < 1:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="TERMINATE",
            estimated_monthly_savings=100,  # Approximate minimum Aurora cost
            evidence="share",
            confidence="HIGH",
            reasoning=(
                f"Aurora cluster appears idle (CPU: {to_fixed(cpu, 1)}%, "
                f"Connections: {to_fixed(connections, 0)})"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunity
    if cpu < 20:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="RESIZE",
            estimated_monthly_savings=50,  # Approximate savings from downsizing
            evidence="share",
            confidence="MEDIUM",
            reasoning=(
                "Aurora cluster has low CPU utilization "
                f"({to_fixed(cpu, 1)}%). Consider downsizing instance class."
            ),
            auto_executable=False,
            current_configuration={"cpuUtilization": cpu},
            recommended_configuration={"downsizeInstanceClass": True},
            tags={},
        )

    # Check for serverless v2 recommendation
    if cluster.get("EngineMode") == "provisioned" and cpu < 30:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="MODIFY",
            estimated_monthly_savings=30,  # Approximate savings from serverless v2
            evidence="share",
            confidence="LOW",
            reasoning=(
                "Aurora cluster with low utilization. Consider migrating to Aurora Serverless v2 "
                "for better cost efficiency."
            ),
            auto_executable=False,
            current_configuration={"engineMode": "provisioned"},
            recommended_configuration={"engineMode": "serverless-v2"},
            tags={},
        )

    return None


def _get_all_neptune_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if marker:
            params["Marker"] = marker
        response = neptune_client.describe_db_clusters(**params)
        clusters.extend(response.get("DBClusters") or [])
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _get_neptune_metrics(cluster_id: str) -> NeptuneMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=14)
    try:
        cpu, connections, query_latency = (
            _cluster_metric("AWS/Neptune", name, cluster_id, start_time, end_time)
            for name in ("CPUUtilization", "DatabaseConnections", "SparqlQueryLatency")
        )
        return NeptuneMetrics(
            cpu_utilization=_average(cpu),
            connections=_average(connections),
            query_latency=_average(query_latency),
        )
    except Exception as error:
        logger.warning("Could not fetch Neptune metrics for %s: %s", cluster_id, error)
        return NeptuneMetrics(None, None, None)


def _analyze_neptune_cluster(
    cluster: dict[str, Any], metrics: NeptuneMetrics
) -> OptimizationRecommendation | None:
    cluster_id = cluster.get("DBClusterIdentifier")
    cpu, connections = metrics.cpu_utilization, metrics.connections
    if not cluster_id or cpu is None:
        return None  # CPU unknown: no usage-based finding

    # Check for idle Neptune cluster (fixed dollar amounts below are guesses: graded share)
    if connections is not None and cpu < 5 and connections < 1:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="NEPTUNE",
            action_type="TERMINATE",
            estimated_monthly_savings=200,  # Approximate minimum Neptune cost
            evidence="share",
            confidence="HIGH",
            reasoning=(
                f"Neptune cluster appears idle (CPU: {to_fixed(cpu, 1)}%, "
                f"Connections: {to_fixed(connections, 0)})"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunity
    if cpu < 20:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="NEPTUNE",
            action_type="RESIZE",
            estimated_monthly_savings=100,  # Approximate savings from downsizing
            evidence="share",
            confidence="MEDIUM",
            reasoning=(
                "Neptune cluster has low CPU utilization "
                f"({to_fixed(cpu, 1)}%). Consider downsizing instance class."
            ),
            auto_executable=False,
            current_configuration={"cpuUtilization": cpu},
            recommended_configuration={"downsizeInstanceClass": True},
            tags={},
        )

    return None
