"""Analytics Services Analyzer.

Analyzes EMR, Glue, and Kinesis for cost optimization opportunities.
Athena work groups are left out because the scan does not call Athena.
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

emr_client = regional_client("emr")
glue_client = regional_client("glue")
kinesis_client = regional_client("kinesis")
cloudwatch_client = regional_client("cloudwatch")


@dataclass
class KinesisMetrics:
    incoming_records: float
    outgoing_records: float
    incoming_bytes: float


def _analyze_emr_clusters() -> list[OptimizationRecommendation]:
    """Analyze EMR clusters."""
    recommendations: list[OptimizationRecommendation] = []
    try:
        clusters = _get_all_emr_clusters()
        logger.info("Found %d EMR clusters", len(clusters))
        for cluster in clusters:
            if not cluster.get("Id"):
                continue
            try:
                rec = _analyze_emr_cluster(cluster)
                if rec:
                    recommendations.append(rec)
            except Exception:
                logger.exception("Error analyzing EMR cluster %s", cluster.get("Id"))
    except Exception:
        logger.exception("EMR analysis failed")
    return recommendations


def _analyze_glue_resources() -> list[OptimizationRecommendation]:
    """Analyze Glue databases and crawlers."""
    recommendations: list[OptimizationRecommendation] = []
    try:
        databases = _get_all_glue_databases()
        crawlers = _get_all_glue_crawlers()
        logger.info(
            "Found %d Glue databases and %d Glue crawlers", len(databases), len(crawlers)
        )
        for database in databases:
            try:
                rec = _analyze_glue_database(database)
                if rec:
                    recommendations.append(rec)
            except Exception:
                logger.exception("Error analyzing Glue database %s", database.get("Name"))
        for crawler in crawlers:
            try:
                rec = _analyze_glue_crawler(crawler)
                if rec:
                    recommendations.append(rec)
            except Exception:
                logger.exception("Error analyzing Glue crawler %s", crawler.get("Name"))
    except Exception:
        logger.exception("Glue analysis failed")
    return recommendations


def _analyze_kinesis_streams() -> list[OptimizationRecommendation]:
    """Analyze Kinesis streams."""
    recommendations: list[OptimizationRecommendation] = []
    try:
        streams = _get_all_kinesis_streams()
        logger.info("Found %d Kinesis streams", len(streams))
        for stream in streams:
            name = stream.get("StreamName")
            if not name:
                continue
            try:
                metrics = _get_kinesis_metrics(name)
                rec = _analyze_kinesis_stream(stream, metrics)
                if rec:
                    recommendations.append(rec)
            except Exception:
                logger.exception("Error analyzing Kinesis stream %s", name)
    except Exception:
        logger.exception("Kinesis analysis failed")
    return recommendations


def analyze_analytics_services() -> list[OptimizationRecommendation]:
    logger.info("Starting analytics services analysis (EMR, Glue, Kinesis)...")
    try:
        emr_recs = _analyze_emr_clusters()
        glue_recs = _analyze_glue_resources()
        kinesis_recs = _analyze_kinesis_streams()
        all_recommendations = [*emr_recs, *glue_recs, *kinesis_recs]
        logger.info(
            "Generated %d analytics service recommendations", len(all_recommendations)
        )
        return all_recommendations
    except Exception:
        logger.exception("Analytics services analysis failed")
        return []


# EMR Helper Functions


def _get_all_emr_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        response = emr_client.list_clusters(Marker=marker) if marker else emr_client.list_clusters()
        for cluster in response.get("Clusters") or []:
            if (cluster.get("Status") or {}).get("State") != "TERMINATED":
                clusters.append(cluster)
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _analyze_emr_cluster(cluster: dict[str, Any]) -> OptimizationRecommendation | None:
    cluster_id = cluster.get("Id")
    if not cluster_id:
        return None
    status = cluster.get("Status") or {}
    state = status.get("State")
    creation_time = (status.get("Timeline") or {}).get("CreationDateTime")

    # Check for long-running EMR clusters (should be terminated after job completion)
    if state == "RUNNING" and creation_time:
        now = datetime.now(timezone.utc)
        hours_running = (now.timestamp() - creation_time.timestamp()) / (60 * 60)
        if hours_running > 24:
            # Estimate cost based on instance count (simplified)
            instance_count = 3  # Default estimate
            estimated_hourly_cost = instance_count * 0.50  # Approximate EMR instance cost
            estimated_monthly_cost = estimated_hourly_cost * 730
            return OptimizationRecommendation(
                resource_id=cluster_id,
                resource_type="EMR",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="HIGH",
                reasoning=(
                    f"EMR cluster has been running for {to_fixed(hours_running, 1)} hours. EMR "
                    "clusters should be terminated after job completion to avoid unnecessary "
                    "costs."
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )

    # Check for clusters in WAITING state (idle)
    if state == "WAITING":
        return OptimizationRecommendation(
            resource_id=cluster_id,
            resource_type="EMR",
            action_type="TERMINATE",
            estimated_monthly_savings=100,  # Approximate cost for waiting cluster
            confidence="MEDIUM",
            reasoning=(
                "EMR cluster is in WAITING state. Consider terminating if no jobs are scheduled."
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    return None


# Glue Helper Functions


def _get_all_glue_databases() -> list[dict[str, Any]]:
    databases: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = glue_client.get_databases(**params)
        databases.extend(response.get("DatabaseList") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return databases


def _get_all_glue_crawlers() -> list[dict[str, Any]]:
    crawlers: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = glue_client.list_crawlers(**params)
        for crawler_name in response.get("CrawlerNames") or []:
            try:
                crawler = glue_client.get_crawler(Name=crawler_name).get("Crawler")
                if crawler:
                    crawlers.append(crawler)
            except Exception:
                logger.warning("Could not get details for Glue crawler %s", crawler_name)
        next_token = response.get("NextToken")
        if not next_token:
            break
    return crawlers


def _analyze_glue_database(database: dict[str, Any]) -> OptimizationRecommendation | None:
    # Check for empty databases (simplified check - would need additional API call to get
    # tables). For now, we'll skip this check as it requires additional permissions.
    return None


def _analyze_glue_crawler(crawler: dict[str, Any]) -> OptimizationRecommendation | None:
    # Check for crawlers that haven't run recently. LastCrawl structure is complex; in
    # production, would need proper handling of LastCrawl.LastUpdateTime.
    return None


# Kinesis Helper Functions


def _get_all_kinesis_streams() -> list[dict[str, Any]]:
    streams: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"Limit": 100}
        if next_token:
            params["NextToken"] = next_token
        list_response = kinesis_client.list_streams(**params)
        for stream_name in list_response.get("StreamNames") or []:
            try:
                description: dict[str, Any] | None = None
                all_shards: list[dict[str, Any]] = []
                start_shard_id: str | None = None
                while True:
                    desc_params: dict[str, Any] = {"StreamName": stream_name}
                    if start_shard_id:
                        desc_params["ExclusiveStartShardId"] = start_shard_id
                    page = kinesis_client.describe_stream(**desc_params).get("StreamDescription")
                    if not page:
                        break
                    if description is None:
                        description = dict(page)
                    page_shards = list(page.get("Shards") or [])
                    all_shards.extend(page_shards)
                    if not page.get("HasMoreShards") or not page_shards:
                        break
                    last_shard_id = page_shards[-1].get("ShardId")
                    if not last_shard_id or last_shard_id == start_shard_id:
                        break
                    start_shard_id = last_shard_id
                if description is not None:
                    description["Shards"] = all_shards
                    streams.append(description)
            except Exception:
                logger.warning("Could not describe Kinesis stream %s", stream_name)
        next_token = list_response.get("NextToken")
        if not next_token:
            break
    return streams


def _get_kinesis_metrics(stream_name: str) -> KinesisMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)  # 7 days

    def total(metric_name: str) -> float:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Kinesis",
            MetricName=metric_name,
            Dimensions=[{"Name": "StreamName", "Value": stream_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Sum"],
        )
        return sum(dp.get("Sum") or 0 for dp in response.get("Datapoints") or [])

    try:
        incoming_records = total("IncomingRecords")
        outgoing_records = total("OutgoingRecords")
        incoming_bytes = total("IncomingBytes")
        return KinesisMetrics(incoming_records, outgoing_records, incoming_bytes)
    except Exception:
        logger.warning("Could not fetch Kinesis metrics for %s", stream_name)
        return KinesisMetrics(0, 0, 0)


def _analyze_kinesis_stream(
    stream: dict[str, Any], metrics: KinesisMetrics
) -> OptimizationRecommendation | None:
    name = stream.get("StreamName")
    if not name:
        return None

    # Check for unused stream
    if metrics.incoming_records == 0 and metrics.outgoing_records == 0:
        shard_count = len(stream.get("Shards") or []) or 1
        estimated_monthly_cost = shard_count * 0.015 * 730  # $0.015 per shard-hour
        return OptimizationRecommendation(
            resource_id=name,
            resource_type="KINESIS",
            action_type="TERMINATE",
            estimated_monthly_savings=estimated_monthly_cost,
            confidence="HIGH",
            reasoning=(
                "Kinesis stream has no incoming or outgoing records. Stream with "
                f"{shard_count} shard(s) is incurring costs."
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunity (too many shards)
    shard_count = len(stream.get("Shards") or []) or 1
    records_per_shard_per_day = metrics.incoming_records / (shard_count * 7)

    if shard_count > 1 and records_per_shard_per_day < 1000:
        recommended_shards = max(1, math.ceil(shard_count / 2))
        savings = (shard_count - recommended_shards) * 0.015 * 730
        if savings > 5:
            return OptimizationRecommendation(
                resource_id=name,
                resource_type="KINESIS",
                action_type="RESIZE",
                estimated_monthly_savings=savings,
                confidence="MEDIUM",
                reasoning=(
                    f"Kinesis stream has {shard_count} shards but low throughput "
                    f"({to_fixed(records_per_shard_per_day, 0)} records/shard/day). Consider "
                    f"reducing to {recommended_shards} shard(s)."
                ),
                auto_executable=False,
                current_configuration={"shardCount": shard_count},
                recommended_configuration={"shardCount": recommended_shards},
                tags={},
            )

    return None
