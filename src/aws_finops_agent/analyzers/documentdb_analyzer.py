"""DocumentDB Analyzer.

Analyzes Amazon DocumentDB clusters for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

docdb_client = regional_client("docdb")
cloudwatch_client = regional_client("cloudwatch")

# Approximate minimum monthly DocumentDB cost per instance
INSTANCE_MONTHLY_COST = 150
# Backup storage per GB-month
BACKUP_PRICE_PER_GB = 0.095


@dataclass
class DocumentDBMetrics:
    cpu_utilization: float
    connections: float
    read_latency: float
    write_latency: float


def analyze_documentdb() -> list[OptimizationRecommendation]:
    logger.info("Starting DocumentDB analysis...")
    try:
        clusters = _get_all_documentdb_clusters()
        logger.info("Found %d DocumentDB clusters", len(clusters))

        recommendations: list[OptimizationRecommendation] = []
        for cluster in clusters:
            cluster_id = cluster.get("DBClusterIdentifier")
            if not cluster_id:
                continue
            try:
                instances = _get_cluster_instances(cluster_id)
                metrics = _get_documentdb_metrics(cluster_id)
                recommendations.extend(_analyze_documentdb_cluster(cluster, instances, metrics))
            except Exception:
                logger.exception("Error analyzing DocumentDB cluster %s", cluster_id)

        logger.info("Generated %d DocumentDB recommendations", len(recommendations))
        return recommendations
    except Exception:
        # The TypeScript analyzer swallows a failed listing and reports no findings.
        logger.exception("DocumentDB analysis failed")
        return []


def _get_all_documentdb_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if marker:
            params["Marker"] = marker
        response = docdb_client.describe_db_clusters(**params)
        clusters.extend(response.get("DBClusters") or [])
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _get_cluster_instances(cluster_id: str) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {
            "Filters": [{"Name": "db-cluster-id", "Values": [cluster_id]}],
            "MaxRecords": 100,
        }
        if marker:
            params["Marker"] = marker
        response = docdb_client.describe_db_instances(**params)
        instances.extend(response.get("DBInstances") or [])
        marker = response.get("Marker")
        if not marker:
            break
    return instances


def _average(response: dict[str, Any]) -> float:
    datapoints = response.get("Datapoints") or []
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)


def _get_documentdb_metrics(cluster_id: str) -> DocumentDBMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    try:
        cpu, connections, read_latency, write_latency = (
            cloudwatch_client.get_metric_statistics(
                Namespace="AWS/DocDB",
                MetricName=name,
                Dimensions=[{"Name": "DBClusterIdentifier", "Value": cluster_id}],
                StartTime=start_time,
                EndTime=end_time,
                Period=3600,
                Statistics=["Average"],
            )
            for name in ("CPUUtilization", "DatabaseConnections", "ReadLatency", "WriteLatency")
        )
        return DocumentDBMetrics(
            cpu_utilization=_average(cpu),
            connections=_average(connections),
            read_latency=_average(read_latency),
            write_latency=_average(write_latency),
        )
    except Exception as error:
        logger.warning("Could not fetch DocumentDB metrics for %s: %s", cluster_id, error)
        return DocumentDBMetrics(0, 0, 0, 0)


def _analyze_documentdb_cluster(
    cluster: dict[str, Any], instances: list[dict[str, Any]], metrics: DocumentDBMetrics
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    cluster_id = cluster.get("DBClusterIdentifier")
    if not cluster_id:
        return recommendations

    # Check for idle DocumentDB cluster
    if metrics.cpu_utilization < 5 and metrics.connections < 1:
        estimated_monthly_cost = (len(instances) or 1) * INSTANCE_MONTHLY_COST
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="HIGH",
                reasoning=(
                    "DocumentDB cluster appears idle "
                    f"(CPU: {to_fixed(metrics.cpu_utilization, 1)}%, "
                    f"Connections: {to_fixed(metrics.connections, 0)})"
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        )

    # Check for right-sizing opportunity
    if metrics.cpu_utilization < 20 and instances:
        instance_class = instances[0].get("DBInstanceClass") or ""
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="RESIZE",
                estimated_monthly_savings=50,  # Approximate savings from downsizing
                confidence="MEDIUM",
                reasoning=(
                    "DocumentDB cluster has low CPU utilization "
                    f"({to_fixed(metrics.cpu_utilization, 1)}%). Consider downsizing instance "
                    "class."
                ),
                auto_executable=False,
                current_configuration={
                    "instanceClass": instance_class,
                    "cpuUtilization": metrics.cpu_utilization,
                },
                recommended_configuration={"downsizeInstanceClass": True},
                tags={},
            )
        )

    # Check for storage optimization (simplified: instance count and CPU utilization)
    instance_count = len(instances)
    if instance_count > 0 and metrics.cpu_utilization < 10:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # Storage optimization would need more API calls
                confidence="LOW",
                reasoning=(
                    "DocumentDB cluster has low CPU utilization "
                    f"({to_fixed(metrics.cpu_utilization, 1)}%) with {instance_count} "
                    "instance(s). Consider reviewing storage and instance configuration."
                ),
                auto_executable=False,
                current_configuration={
                    "instanceCount": instance_count,
                    "cpuUtilization": metrics.cpu_utilization,
                },
                recommended_configuration={"reviewStorageRequirements": True},
                tags={},
            )
        )

    # Check for backup optimization
    retention = cluster.get("BackupRetentionPeriod")
    if retention and retention > 7:
        # Estimate storage based on instance count (simplified): 100GB per instance
        estimated_storage_gb = instance_count * 100
        backup_cost = estimated_storage_gb * BACKUP_PRICE_PER_GB * (retention - 7)
        if backup_cost > 50:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=cluster_id,
                    resource_type="DOCUMENTDB",
                    action_type="MODIFY",
                    # Assume 30% savings from reducing retention
                    estimated_monthly_savings=backup_cost * 0.3,
                    confidence="MEDIUM",
                    reasoning=(
                        "DocumentDB cluster has long backup retention "
                        f"({js_str(retention)} days). Consider reducing to 7 days unless "
                        "compliance requires longer retention."
                    ),
                    auto_executable=False,
                    current_configuration={"backupRetentionDays": retention},
                    recommended_configuration={"backupRetentionDays": 7},
                    tags={},
                )
            )

    return recommendations
