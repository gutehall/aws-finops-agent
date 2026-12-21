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


# Metric fields are None when there were no datapoints or the query failed: unknown, not 0.
@dataclass
class DocumentDBMetrics:
    cpu_utilization: float | None
    connections: float | None
    read_latency: float | None
    write_latency: float | None


def analyze_documentdb() -> list[OptimizationRecommendation]:
    logger.info("Starting DocumentDB analysis...")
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


def _average(response: dict[str, Any]) -> float | None:
    datapoints = response.get("Datapoints") or []
    if not datapoints:
        return None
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
        return DocumentDBMetrics(None, None, None, None)


def _analyze_documentdb_cluster(
    cluster: dict[str, Any], instances: list[dict[str, Any]], metrics: DocumentDBMetrics
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    cluster_id = cluster.get("DBClusterIdentifier")
    if not cluster_id:
        return recommendations

    cpu, connections = metrics.cpu_utilization, metrics.connections
    instance_count = len(instances)
    classes = sorted({i.get("DBInstanceClass") or "" for i in instances} - {""})

    # Check for idle DocumentDB cluster (only on measured CPU and connections). The cost is
    # one guessed constant per instance, whatever its class: graded share.
    if cpu is not None and connections is not None and cpu < 5 and connections < 1:
        estimated_monthly_cost = (instance_count or 1) * INSTANCE_MONTHLY_COST
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                evidence="share",
                confidence="HIGH",
                reasoning=(
                    "DocumentDB cluster appears idle "
                    f"(CPU: {to_fixed(cpu, 1)}%, "
                    f"Connections: {to_fixed(connections, 0)})"
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        )

    # Check for right-sizing opportunity
    if cpu is not None and cpu < 20 and instances:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="RESIZE",
                estimated_monthly_savings=50,  # Approximate savings from downsizing
                evidence="share",
                confidence="MEDIUM",
                reasoning=(
                    "DocumentDB cluster has low CPU utilization "
                    f"({to_fixed(cpu, 1)}%). Consider downsizing instance "
                    "class."
                ),
                auto_executable=False,
                current_configuration={
                    "instanceClass": ", ".join(classes),
                    "cpuUtilization": cpu,
                },
                recommended_configuration={"downsizeInstanceClass": True},
                tags={},
            )
        )

    # Check for storage optimization (simplified: instance count and CPU utilization)
    if instance_count > 0 and cpu is not None and cpu < 10:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="DOCUMENTDB",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # Storage optimization would need more API calls
                confidence="LOW",
                reasoning=(
                    "DocumentDB cluster has low CPU utilization "
                    f"({to_fixed(cpu, 1)}%) with {instance_count} "
                    "instance(s). Consider reviewing storage and instance configuration."
                ),
                auto_executable=False,
                current_configuration={
                    "instanceCount": instance_count,
                    "cpuUtilization": cpu,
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
                    evidence="share",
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
