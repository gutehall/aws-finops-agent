"""Amazon MQ Analyzer.

Analyzes Amazon MQ brokers (ActiveMQ, RabbitMQ) for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

mq_client = regional_client("mq")
cloudwatch_client = regional_client("cloudwatch")


# Connection metric per engine (Amazon MQ publishes no engine-neutral message counts).
_CONNECTION_METRIC = {"ACTIVEMQ": "CurrentConnectionsCount", "RABBITMQ": "ConnectionCount"}


@dataclass
class MqMetrics:
    max_connections: float  # highest hourly maximum across the broker's instances


def analyze_mq_brokers() -> list[OptimizationRecommendation]:
    logger.info("Starting Amazon MQ analysis...")
    brokers = _get_all_mq_brokers()
    logger.info("Found %d MQ brokers", len(brokers))

    recommendations: list[OptimizationRecommendation] = []
    for broker in brokers:
        broker_id = broker.get("BrokerId")
        if not broker_id:
            continue
        try:
            details = _get_broker_details(broker_id)
            metrics = _get_mq_metrics(details) if details else None
            recommendations.extend(_analyze_mq_broker(details, metrics))
        except Exception:
            logger.exception("Error analyzing MQ broker %s", broker_id)

    logger.info("Generated %d Amazon MQ recommendations", len(recommendations))
    return recommendations


def _get_all_mq_brokers() -> list[dict[str, Any]]:
    brokers: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = mq_client.list_brokers(**params)
        brokers.extend(response.get("BrokerSummaries") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return brokers


def _get_broker_details(broker_id: str) -> dict[str, Any] | None:
    try:
        response: dict[str, Any] = mq_client.describe_broker(BrokerId=broker_id)
        return response
    except Exception:
        logger.warning("Could not get MQ broker details for %s", broker_id)
        return None


def _metric_brokers(broker: dict[str, Any]) -> list[str]:
    """The `Broker` dimension values: ActiveMQ active/standby brokers publish per instance."""
    name: str = broker.get("BrokerName") or broker["BrokerId"]
    if broker.get("EngineType", "").upper() == "ACTIVEMQ" and (
        broker.get("DeploymentMode") == "ACTIVE_STANDBY_MULTI_AZ"
    ):
        return [f"{name}-1", f"{name}-2"]
    return [name]


def _get_mq_metrics(broker: dict[str, Any]) -> MqMetrics | None:
    """Connection counts, or None when unknown (unknown engine, no datapoints, or an error)."""
    metric = _CONNECTION_METRIC.get((broker.get("EngineType") or "").upper())
    if not metric:
        return None
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    points: list[dict[str, Any]] = []
    try:
        for dimension in _metric_brokers(broker):
            response = cloudwatch_client.get_metric_statistics(
                Namespace="AWS/AmazonMQ",
                MetricName=metric,
                Dimensions=[{"Name": "Broker", "Value": dimension}],
                StartTime=start_time,
                EndTime=end_time,
                Period=3600,
                Statistics=["Maximum"],
            )
            points.extend(response.get("Datapoints") or [])
    except Exception as error:
        logger.warning("Could not fetch MQ metrics for %s: %r", broker.get("BrokerId"), error)
        return None
    if not points:
        return None
    return MqMetrics(max_connections=max(dp.get("Maximum") or 0 for dp in points))


def _analyze_mq_broker(
    broker: dict[str, Any] | None, metrics: MqMetrics | None
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not broker or not broker.get("BrokerId") or metrics is None:
        return recommendations  # no broker details or unknown usage: no finding
    broker_id: str = broker["BrokerId"]

    # Idle: no client connected at any point in the window
    if metrics.max_connections == 0:
        idle_type = broker.get("HostInstanceType") or "mq.t3.micro"
        # No Price List lookup for MQ: an assumed broker cost, graded share.
        estimated_monthly_cost = 20 if "t3.micro" in idle_type else 50
        recommendations.append(
            OptimizationRecommendation(
                resource_id=broker_id,
                resource_type="MQ",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                evidence="share",
                confidence="MEDIUM",
                reasoning=(
                    "MQ broker appears idle (no client connections in the last 7 days). "
                    f"Broker instance {idle_type} is incurring costs."
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        )

    return recommendations
