"""CloudWatch Analyzer.

Analyzes CloudWatch metrics, alarms and Logs for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationConfidence, OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

cloudwatch_client = regional_client("cloudwatch")
logs_client = regional_client("logs")

# CloudWatch Logs Standard ingest is about $0.50/GB; Infrequent Access is about half.
_STANDARD_INGEST_PER_GB = 0.50
_IA_INGEST_SHARE = 0.50
_INGEST_WINDOW_DAYS = 7
# Flag Standard groups whose extrapolated ingest is at least this many dollars a month.
_INGEST_FINDING_FLOOR = 5.0


@dataclass
class LogGroupMetrics:
    ingested_bytes: float


def _analyze_cloudwatch_metrics() -> list[OptimizationRecommendation]:
    """Analyze CloudWatch metrics and alarms."""
    recommendations: list[OptimizationRecommendation] = []
    metrics = _get_all_cloudwatch_metrics()
    alarms = _get_all_cloudwatch_alarms()
    logger.info("Found %d CloudWatch metrics and %d alarms", len(metrics), len(alarms))

    # Custom metrics: the first 10,000 cost $0.30/metric-month, the next 240,000 $0.10. Flag
    # accounts above 10,000, where sprawl matters.
    custom_metrics = [
        m for m in metrics if m.get("Namespace") and not m["Namespace"].startswith("AWS/")
    ]
    if len(custom_metrics) > 10000:
        # Tiered pricing above 10,000 custom metrics ($0.10/metric for next 240,000)
        excess = len(custom_metrics) - 10000
        estimated_monthly_cost = excess * 0.10
        recommendations.append(
            OptimizationRecommendation(
                resource_id="CloudWatch Custom Metrics",
                resource_type="CLOUDWATCH",
                action_type="MODIFY",
                # Assumes every metric above 10,000 can go.
                estimated_monthly_savings=estimated_monthly_cost,
                evidence="share",
                confidence="MEDIUM",
                reasoning=(
                    f"High number of custom metrics ({len(custom_metrics)}). Consider "
                    "consolidating or removing unused custom metrics above 10,000."
                ),
                auto_executable=False,
                current_configuration={"customMetricsCount": len(custom_metrics)},
                recommended_configuration={"consolidateMetrics": True, "targetCount": 10000},
                tags={},
            )
        )

    # Analyze alarms: OK is a healthy alarm; INSUFFICIENT_DATA may watch a metric that is gone
    inactive_alarms = [a for a in alarms if a.get("StateValue") == "INSUFFICIENT_DATA"]
    if len(inactive_alarms) > 50:
        recommendations.append(
            OptimizationRecommendation(
                resource_id="CloudWatch Alarms",
                resource_type="CLOUDWATCH",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # Which alarms are unused is not known
                confidence="LOW",
                reasoning=(
                    f"Found {len(inactive_alarms)} inactive CloudWatch alarms. Consider "
                    "cleaning up unused alarms to reduce clutter."
                ),
                auto_executable=False,
                current_configuration={"inactiveAlarmsCount": len(inactive_alarms)},
                recommended_configuration={"cleanupInactiveAlarms": True},
                tags={},
            )
        )
    return recommendations


def _analyze_cloudwatch_logs() -> list[OptimizationRecommendation]:
    """Analyze CloudWatch Logs."""
    recommendations: list[OptimizationRecommendation] = []
    log_groups = _get_all_log_groups()
    logger.info("Found %d CloudWatch Log Groups", len(log_groups))

    for log_group in log_groups:
        name = log_group.get("logGroupName")
        if not name:
            continue
        try:
            metrics = _get_log_group_metrics(name)
            rec = _analyze_log_group(log_group, metrics)
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing log group %s", name)
    return recommendations


def analyze_cloudwatch() -> list[OptimizationRecommendation]:
    logger.info("Starting CloudWatch analysis...")
    metrics_recs = _analyze_cloudwatch_metrics()
    logs_recs = _analyze_cloudwatch_logs()
    all_recommendations = [*metrics_recs, *logs_recs]
    logger.info("Generated %d CloudWatch recommendations", len(all_recommendations))
    return all_recommendations


# Helper Functions


def _get_all_cloudwatch_metrics() -> list[dict[str, Any]]:
    metrics: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        response = (
            cloudwatch_client.list_metrics(NextToken=next_token)
            if next_token
            else cloudwatch_client.list_metrics()
        )
        metrics.extend(response.get("Metrics") or [])
        next_token = response.get("NextToken")
        # Every page: a cap at 10,000 made the "above 10,000" check unreachable.
        if not next_token:
            break
    return metrics


def _get_all_cloudwatch_alarms() -> list[dict[str, Any]]:
    alarms: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if next_token:
            params["NextToken"] = next_token
        response = cloudwatch_client.describe_alarms(**params)
        alarms.extend(response.get("MetricAlarms") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return alarms


def _get_all_log_groups() -> list[dict[str, Any]]:
    log_groups: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 50}
        if next_token:
            params["nextToken"] = next_token
        response = logs_client.describe_log_groups(**params)
        log_groups.extend(response.get("logGroups") or [])
        next_token = response.get("nextToken")
        if not next_token:
            break
    return log_groups


def _get_log_group_metrics(log_group_name: str) -> LogGroupMetrics | None:
    """Ingestion over 7 days, or None when unknown (no datapoints or a failed query).
    Stored bytes come from DescribeLogGroups: AWS/Logs has no stored-bytes metric.
    """
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)  # 7 days
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Logs",
            MetricName="IncomingBytes",
            Dimensions=[{"Name": "LogGroupName", "Value": log_group_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=["Sum"],
        )
    except Exception as error:
        logger.warning("Could not fetch CloudWatch Logs metrics for %s: %r", log_group_name, error)
        return None
    ingested = response.get("Datapoints") or []
    if not ingested:
        return None
    return LogGroupMetrics(ingested_bytes=sum(dp.get("Sum") or 0 for dp in ingested))


def _analyze_log_group(
    log_group: dict[str, Any], metrics: LogGroupMetrics | None
) -> OptimizationRecommendation | None:
    name = log_group.get("logGroupName")
    if not name:
        return None

    raw_stored = log_group.get("storedBytes") or 0
    stored_gb = raw_stored / (1024 * 1024 * 1024)
    retention = log_group.get("retentionInDays")

    # Check for log groups without retention policy (1 GB and up: the priced finding)
    if not retention and stored_gb >= 1:
        return _no_retention(name, stored_gb, "HIGH")

    # Check for log groups with very long retention
    if retention and retention > 90 and stored_gb > 10:
        estimated_monthly_cost = stored_gb * 0.03  # $0.03 per GB/month storage
        potential_savings = estimated_monthly_cost * 0.3  # Assume 30% with shorter retention
        return OptimizationRecommendation(
            resource_id=name,
            resource_type="CLOUDWATCH",
            action_type="MODIFY",
            estimated_monthly_savings=potential_savings,
            evidence="share",
            confidence="MEDIUM",
            reasoning=(
                f"CloudWatch Log Group has long retention ({js_str(retention)} days) and "
                f"{to_fixed(stored_gb, 2)} GB stored. Consider reducing retention period to "
                "30-90 days unless compliance requires longer retention."
            ),
            auto_executable=False,
            current_configuration={"retentionInDays": retention, "storedGB": stored_gb},
            recommended_configuration={"retentionInDays": 30},
            tags={},
        )

    # Check for unused log groups (measured zero ingestion)
    if metrics is not None and metrics.ingested_bytes == 0 and stored_gb < 0.1:
        return OptimizationRecommendation(
            resource_id=name,
            resource_type="CLOUDWATCH",
            action_type="TERMINATE",
            estimated_monthly_savings=0,  # No cost if no data, but cleanup recommended
            confidence="MEDIUM",
            reasoning=(
                "CloudWatch Log Group has no recent log ingestion. Consider deleting if unused."
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Small log groups with no retention still keep data forever. The estimate is small, so
    # `--min-savings` can hide it, but the finding is there when the floor is 0.
    if not retention:
        return _no_retention(name, stored_gb, "MEDIUM")

    # Ingestion is the main CloudWatch Logs cost. Infrequent Access is cheaper when logs
    # are rarely queried; query frequency is unknown, so the saving is a share.
    ingest = _ingest_ia_finding(name, log_group, metrics)
    if ingest:
        return ingest

    return None


def _ingest_ia_finding(
    name: str, log_group: dict[str, Any], metrics: LogGroupMetrics | None
) -> OptimizationRecommendation | None:
    if metrics is None or metrics.ingested_bytes <= 0:
        return None
    if (log_group.get("logGroupClass") or "STANDARD") != "STANDARD":
        return None
    ingested_gb = metrics.ingested_bytes / (1024 * 1024 * 1024)
    monthly_ingest = ingested_gb * _STANDARD_INGEST_PER_GB * (30 / _INGEST_WINDOW_DAYS)
    savings = monthly_ingest * _IA_INGEST_SHARE
    if savings < _INGEST_FINDING_FLOOR:
        return None
    return OptimizationRecommendation(
        resource_id=name,
        resource_type="CLOUDWATCH",
        action_type="MODIFY",
        estimated_monthly_savings=savings,
        evidence="share",
        confidence="LOW",
        reasoning=(
            f"CloudWatch Log Group ingested {to_fixed(ingested_gb, 2)} GB in "
            f"{_INGEST_WINDOW_DAYS} days (~${to_fixed(monthly_ingest, 2)}/month at the "
            "Standard ingest rate). Infrequent Access cuts ingest cost about in half when "
            "logs are rarely queried."
        ),
        auto_executable=False,
        current_configuration={
            "logGroupClass": "STANDARD",
            "ingestedGB7d": ingested_gb,
            "monthlyIngestCost": monthly_ingest,
        },
        recommended_configuration={"logGroupClass": "INFREQUENT_ACCESS"},
        tags={},
    )


def _no_retention(
    name: str, stored_gb: float, confidence: OptimizationConfidence
) -> OptimizationRecommendation:
    estimated_monthly_cost = stored_gb * 0.03  # $0.03 per GB/month for CloudWatch Logs storage
    return OptimizationRecommendation(
        resource_id=name,
        resource_type="CLOUDWATCH",
        action_type="MODIFY",
        estimated_monthly_savings=estimated_monthly_cost * 0.5,  # Assume 50% with retention
        evidence="share",
        confidence=confidence,
        reasoning=(
            f"CloudWatch Log Group has no retention policy and {to_fixed(stored_gb, 2)} GB "
            "stored. Set a retention policy (e.g., 30 days) to automatically delete old logs "
            "and reduce costs."
        ),
        auto_executable=False,
        current_configuration={"retentionInDays": "Never", "storedGB": stored_gb},
        recommended_configuration={"retentionInDays": 30},
        tags={},
    )
