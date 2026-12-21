"""Analytics Services Analyzer.

Analyzes EMR and Kinesis for cost optimization opportunities. Glue has no checks (the
database and crawler checks were never implemented, so their API calls were dropped), and
Athena work groups are left out because the scan does not call Athena.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.services.aws_pricing_service import combined_source, get_pricing_service
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

emr_client = regional_client("emr")
kinesis_client = regional_client("kinesis")
cloudwatch_client = regional_client("cloudwatch")


# Kinesis provisioned shard-hour list price (us-east-1); the scan has no Price List lookup
# for Kinesis, so this embedded rate applies in every region.
KINESIS_SHARD_HOUR = 0.015
_MONTH_HOURS = 730
# Per-shard write limits (1 MB/s, 1000 records/s) and read limit (2 MB/s).
_SHARD_IN_BYTES_PER_SEC = 1024 * 1024
_SHARD_IN_RECORDS_PER_SEC = 1000
_SHARD_OUT_BYTES_PER_SEC = 2 * 1024 * 1024
# Keep peak hourly load at no more than half of the remaining shards' capacity: hourly sums
# hide shorter bursts.
_SHARD_HEADROOM = 0.5
# An EMR cluster must report idle (IsIdle = 1) in every hour of at least a day to count.
_EMR_MIN_IDLE_HOURS = 24


@dataclass
class KinesisMetrics:
    """Per-hour sums over the window; peaks are the busiest hour."""

    incoming_records: float
    outgoing_records: float
    incoming_bytes: float
    peak_incoming_records: float
    peak_incoming_bytes: float
    peak_outgoing_bytes: float
    # False when IncomingRecords or GetRecords.Records had no datapoints.
    records_measured: bool = True


def _analyze_emr_clusters() -> list[OptimizationRecommendation]:
    """Analyze EMR clusters."""
    recommendations: list[OptimizationRecommendation] = []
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
    return recommendations


def _analyze_kinesis_streams() -> list[OptimizationRecommendation]:
    """Analyze Kinesis streams."""
    recommendations: list[OptimizationRecommendation] = []
    streams = _get_all_kinesis_streams()
    logger.info("Found %d Kinesis streams", len(streams))
    for stream in streams:
        name = stream.get("StreamName")
        if not name:
            continue
        try:
            metrics = _get_kinesis_metrics(name)
            if metrics is None:
                continue  # traffic unknown: no idle or right-size finding
            rec = _analyze_kinesis_stream(stream, metrics)
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing Kinesis stream %s", name)
    return recommendations


def analyze_analytics_services() -> list[OptimizationRecommendation]:
    logger.info("Starting analytics services analysis (EMR, Kinesis)...")
    emr_recs = _analyze_emr_clusters()
    kinesis_recs = _analyze_kinesis_streams()
    all_recommendations = [*emr_recs, *kinesis_recs]
    logger.info(
        "Generated %d analytics service recommendations", len(all_recommendations)
    )
    return all_recommendations


# EMR Helper Functions


_ACTIVE_EMR_STATES = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"]


def _get_all_emr_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"ClusterStates": _ACTIVE_EMR_STATES}
        if marker:
            params["Marker"] = marker
        response = emr_client.list_clusters(**params)
        clusters.extend(response.get("Clusters") or [])
        marker = response.get("Marker")
        if not marker:
            break
    return clusters


def _emr_idle_hours(cluster_id: str) -> int | None:
    """Hours in the last 7 days in which the cluster was idle throughout (IsIdle minimum 1),
    or None when any hour was busy, there are no datapoints, or the query failed.
    """
    end_time = datetime.now(timezone.utc)
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/ElasticMapReduce",
            MetricName="IsIdle",
            Dimensions=[{"Name": "JobFlowId", "Value": cluster_id}],
            StartTime=end_time - timedelta(days=7),
            EndTime=end_time,
            Period=3600,
            Statistics=["Minimum"],
        )
    except Exception as error:
        logger.warning("Could not fetch EMR IsIdle for %s: %r", cluster_id, error)
        return None
    points = response.get("Datapoints") or []
    if not points or any((dp.get("Minimum") or 0) < 1 for dp in points):
        return None
    return len(points)


def _emr_on_demand_cost(cluster_id: str) -> tuple[float, int, Any] | None:
    """Monthly EC2 on-demand cost of the cluster's running on-demand instances (the EMR fee
    is left out), the instance count, and the price source. None when it cannot be priced.
    """
    region = scan_region()
    quotes = []
    count = 0
    marker: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"ClusterId": cluster_id, "InstanceStates": ["RUNNING"]}
            if marker:
                params["Marker"] = marker
            response = emr_client.list_instances(**params)
            for instance in response.get("Instances") or []:
                count += 1
                if instance.get("Market") == "SPOT" or not instance.get("InstanceType"):
                    continue  # spot is not priced at on-demand rates
                quotes.append(
                    get_pricing_service().quote_on_demand_price(
                        "AmazonEC2", instance["InstanceType"], region
                    )
                )
            marker = response.get("Marker")
            if not marker:
                break
    except Exception as error:
        logger.warning("Could not price EMR cluster %s: %r", cluster_id, error)
        return None
    if not quotes:
        return None
    return sum(q.price for q in quotes), count, combined_source(*quotes)


def _analyze_emr_cluster(cluster: dict[str, Any]) -> OptimizationRecommendation | None:
    """A WAITING cluster that was idle in every hour of at least a day.

    RUNNING clusters are executing steps, and long-lived clusters (HBase, streaming, shared
    Spark) are normal, so cluster age alone is no finding.
    """
    cluster_id = cluster.get("Id")
    if not cluster_id or (cluster.get("Status") or {}).get("State") != "WAITING":
        return None
    idle_hours = _emr_idle_hours(cluster_id)
    if idle_hours is None or idle_hours < _EMR_MIN_IDLE_HOURS:
        return None
    priced = _emr_on_demand_cost(cluster_id)
    if priced is None:
        return None
    monthly_cost, instance_count, source = priced
    return OptimizationRecommendation(
        resource_id=cluster_id,
        resource_type="EMR",
        action_type="TERMINATE",
        estimated_monthly_savings=monthly_cost,
        price_source=source,
        confidence="MEDIUM",
        reasoning=(
            f"EMR cluster is WAITING and reported idle in each of the last {idle_hours} "
            f"hours. Its {instance_count} running instance(s) cost "
            f"~${to_fixed(monthly_cost, 2)}/month in EC2 on-demand charges (EMR fee "
            "excluded). Terminate it, or enable auto-termination, if no jobs are scheduled."
        ),
        auto_executable=False,
        current_configuration={"instanceCount": instance_count, "idleHours": idle_hours},
        recommended_configuration={"action": "Terminate or enable auto-termination"},
        tags={},
    )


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


def _get_kinesis_metrics(stream_name: str) -> KinesisMetrics | None:
    """Stream-level traffic, or None when unknown (a failed query, or no datapoints)."""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)  # 7 days
    measured = False

    def hourly(metric_name: str) -> tuple[list[float], bool]:
        nonlocal measured
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Kinesis",
            MetricName=metric_name,
            Dimensions=[{"Name": "StreamName", "Value": stream_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Sum"],
        )
        points = response.get("Datapoints") or []
        measured = measured or bool(points)
        return [float(dp.get("Sum") or 0) for dp in points], bool(points)

    try:
        incoming_records, incoming_records_measured = hourly("IncomingRecords")
        # Stream-level read metrics (OutgoingRecords is a shard-level metric).
        outgoing_records, outgoing_records_measured = hourly("GetRecords.Records")
        incoming_bytes, _ = hourly("IncomingBytes")
        outgoing_bytes, _ = hourly("GetRecords.Bytes")
    except Exception as error:
        logger.warning("Could not fetch Kinesis metrics for %s: %r", stream_name, error)
        return None
    if not measured:
        return None
    return KinesisMetrics(
        incoming_records=sum(incoming_records),
        outgoing_records=sum(outgoing_records),
        incoming_bytes=sum(incoming_bytes),
        peak_incoming_records=max(incoming_records, default=0),
        peak_incoming_bytes=max(incoming_bytes, default=0),
        peak_outgoing_bytes=max(outgoing_bytes, default=0),
        records_measured=incoming_records_measured and outgoing_records_measured,
    )


def _open_shard_count(stream: dict[str, Any]) -> int:
    """Open shards only: closed shards (after resharding) are not billed."""
    return sum(
        1 for shard in stream.get("Shards") or []
        if not (shard.get("SequenceNumberRange") or {}).get("EndingSequenceNumber")
    )


def _analyze_kinesis_stream(
    stream: dict[str, Any], metrics: KinesisMetrics
) -> OptimizationRecommendation | None:
    name = stream.get("StreamName")
    if not name:
        return None
    if (stream.get("StreamModeDetails") or {}).get("StreamMode") == "ON_DEMAND":
        return None  # no provisioned shards: shard-hour pricing does not apply
    shard_count = _open_shard_count(stream)
    if shard_count == 0:
        return None

    # Check for unused stream: measured record metrics, no records written or read
    if (
        metrics.records_measured
        and metrics.incoming_records == 0
        and metrics.outgoing_records == 0
    ):
        estimated_monthly_cost = shard_count * KINESIS_SHARD_HOUR * _MONTH_HOURS
        return OptimizationRecommendation(
            resource_id=name,
            resource_type="KINESIS",
            action_type="TERMINATE",
            estimated_monthly_savings=estimated_monthly_cost,
            confidence="MEDIUM",
            reasoning=(
                "Kinesis stream has no incoming or outgoing records. Stream with "
                f"{shard_count} shard(s) is incurring costs."
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Right-size: the shards the busiest hour needs, with headroom, at most halving.
    # Missing record metrics make the record peak unknown, not zero.
    if not metrics.records_measured:
        return None
    hour = 3600.0
    needed = max(
        metrics.peak_incoming_bytes / hour / _SHARD_IN_BYTES_PER_SEC,
        metrics.peak_incoming_records / hour / _SHARD_IN_RECORDS_PER_SEC,
        metrics.peak_outgoing_bytes / hour / _SHARD_OUT_BYTES_PER_SEC,
    ) / _SHARD_HEADROOM
    recommended_shards = max(1, math.ceil(shard_count / 2), math.ceil(needed))
    if recommended_shards < shard_count:
        savings = (shard_count - recommended_shards) * KINESIS_SHARD_HOUR * _MONTH_HOURS
        records_per_shard_per_day = metrics.incoming_records / (shard_count * 7)
        if savings > 5:
            return OptimizationRecommendation(
                resource_id=name,
                resource_type="KINESIS",
                action_type="RESIZE",
                estimated_monthly_savings=savings,
                evidence="share",  # hourly peaks and a headroom factor, not measured bursts
                confidence="MEDIUM",
                reasoning=(
                    f"Kinesis stream has {shard_count} shards but low throughput "
                    f"({to_fixed(records_per_shard_per_day, 0)} records/shard/day, busiest "
                    f"hour under half the capacity of {recommended_shards} shard(s)). "
                    f"Consider reducing to {recommended_shards} shard(s)."
                ),
                auto_executable=False,
                current_configuration={"shardCount": shard_count},
                recommended_configuration={"shardCount": recommended_shards},
                tags={},
            )

    return None
