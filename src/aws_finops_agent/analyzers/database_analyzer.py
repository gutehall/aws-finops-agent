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


@dataclass
class AuroraMetrics:
    cpu_utilization: float
    connections: float
    read_latency: float
    write_latency: float


@dataclass
class NeptuneMetrics:
    cpu_utilization: float
    connections: float
    query_latency: float


def analyze_database_services() -> list[OptimizationRecommendation]:
    logger.info("Starting database services analysis (Aurora, Neptune)...")
    all_recommendations = [*_analyze_aurora_clusters(), *_analyze_neptune_clusters()]
    logger.info("Generated %d database service recommendations", len(all_recommendations))
    return all_recommendations


def _analyze_aurora_clusters() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    try:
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
    except Exception:
        # The TypeScript analyzer swallows a failed listing.
        logger.exception("Aurora analysis failed")
    return recommendations


def _analyze_neptune_clusters() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    try:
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
    except Exception:
        # The TypeScript analyzer swallows a failed listing.
        logger.exception("Neptune analysis failed")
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


def _average(response: dict[str, Any]) -> float:
    datapoints = response.get("Datapoints") or []
    if not datapoints:
        return 0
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
        return AuroraMetrics(0, 0, 0, 0)


def _analyze_aurora_cluster(
    cluster: dict[str, Any], metrics: AuroraMetrics
) -> OptimizationRecommendation | None:
    cluster_id = cluster.get("DBClusterIdentifier")
    if not cluster_id:
        return None

    # Check for idle Aurora cluster
    if metrics.cpu_utilization < 5 and metrics.connections < 1:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="TERMINATE",
            estimated_monthly_savings=100,  # Approximate minimum Aurora cost
            confidence="HIGH",
            reasoning=(
                f"Aurora cluster appears idle (CPU: {to_fixed(metrics.cpu_utilization, 1)}%, "
                f"Connections: {to_fixed(metrics.connections, 0)})"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunity
    if metrics.cpu_utilization < 20:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="RESIZE",
            estimated_monthly_savings=50,  # Approximate savings from downsizing
            confidence="MEDIUM",
            reasoning=(
                "Aurora cluster has low CPU utilization "
                f"({to_fixed(metrics.cpu_utilization, 1)}%). Consider downsizing instance class."
            ),
            auto_executable=False,
            current_configuration={"cpuUtilization": metrics.cpu_utilization},
            recommended_configuration={"downsizeInstanceClass": True},
            tags={},
        )

    # Check for serverless v2 recommendation
    if cluster.get("EngineMode") == "provisioned" and metrics.cpu_utilization < 30:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="AURORA",
            action_type="MODIFY",
            estimated_monthly_savings=30,  # Approximate savings from serverless v2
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
        return NeptuneMetrics(0, 0, 0)


def _analyze_neptune_cluster(
    cluster: dict[str, Any], metrics: NeptuneMetrics
) -> OptimizationRecommendation | None:
    cluster_id = cluster.get("DBClusterIdentifier")
    if not cluster_id:
        return None

    # Check for idle Neptune cluster
    if metrics.cpu_utilization < 5 and metrics.connections < 1:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="NEPTUNE",
            action_type="TERMINATE",
            estimated_monthly_savings=200,  # Approximate minimum Neptune cost
            confidence="HIGH",
            reasoning=(
                f"Neptune cluster appears idle (CPU: {to_fixed(metrics.cpu_utilization, 1)}%, "
                f"Connections: {to_fixed(metrics.connections, 0)})"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunity
    if metrics.cpu_utilization < 20:
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="NEPTUNE",
            action_type="RESIZE",
            estimated_monthly_savings=100,  # Approximate savings from downsizing
            confidence="MEDIUM",
            reasoning=(
                "Neptune cluster has low CPU utilization "
                f"({to_fixed(metrics.cpu_utilization, 1)}%). Consider downsizing instance class."
            ),
            auto_executable=False,
            current_configuration={"cpuUtilization": metrics.cpu_utilization},
            recommended_configuration={"downsizeInstanceClass": True},
            tags={},
        )

    return None
