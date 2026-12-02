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
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

mq_client = regional_client("mq")
cloudwatch_client = regional_client("cloudwatch")


@dataclass
class MqMetrics:
    messages_in: float
    messages_out: float
    connections: float


def analyze_mq_brokers() -> list[OptimizationRecommendation]:
    logger.info("Starting Amazon MQ analysis...")
    try:
        brokers = _get_all_mq_brokers()
        logger.info("Found %d MQ brokers", len(brokers))

        recommendations: list[OptimizationRecommendation] = []
        for broker in brokers:
            broker_id = broker.get("BrokerId")
            if not broker_id:
                continue
            try:
                details = _get_broker_details(broker_id)
                broker_name = (
                    (details or {}).get("BrokerName")
                    or broker.get("BrokerName")
                    or broker_id
                )
                metrics = _get_mq_metrics(broker_name)
                recommendations.extend(_analyze_mq_broker(details, metrics))
            except Exception:
                logger.exception("Error analyzing MQ broker %s", broker_id)

        logger.info("Generated %d Amazon MQ recommendations", len(recommendations))
        return recommendations
    except Exception:
        logger.exception("Amazon MQ analysis failed")
        return []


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


def _get_mq_metrics(broker_name: str) -> MqMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    def datapoints(metric_name: str, statistic: str) -> list[dict[str, Any]]:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/AmazonMQ",
            MetricName=metric_name,
            Dimensions=[{"Name": "Broker", "Value": broker_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=[statistic],
        )
        return list(response.get("Datapoints") or [])

    try:
        messages_in = datapoints("MessagesIn", "Sum")
        messages_out = datapoints("MessagesOut", "Sum")
        connections = datapoints("ActiveConnections", "Average")
        return MqMetrics(
            messages_in=sum(dp.get("Sum") or 0 for dp in messages_in),
            messages_out=sum(dp.get("Sum") or 0 for dp in messages_out),
            connections=(
                sum(dp.get("Average") or 0 for dp in connections) / len(connections)
                if connections
                else 0
            ),
        )
    except Exception:
        logger.warning("Could not fetch MQ metrics for %s", broker_name)
        return MqMetrics(0, 0, 0)


def _analyze_mq_broker(
    broker: dict[str, Any] | None, metrics: MqMetrics
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not broker or not broker.get("BrokerId"):
        return recommendations
    broker_id: str = broker["BrokerId"]

    # Check for idle MQ broker
    if metrics.messages_in == 0 and metrics.messages_out == 0 and metrics.connections == 0:
        idle_type = broker.get("HostInstanceType") or "mq.t3.micro"
        estimated_monthly_cost = 20 if "t3.micro" in idle_type else 50  # Approximate cost
        recommendations.append(
            OptimizationRecommendation(
                resource_id=broker_id,
                resource_type="MQ",
                action_type="TERMINATE",
                estimated_monthly_savings=estimated_monthly_cost,
                confidence="HIGH",
                reasoning=(
                    "MQ broker appears idle (no messages or connections). Broker instance "
                    f"{idle_type} is incurring costs."
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        )

    # Check for right-sizing opportunity (metrics span 7 days)
    instance_type = broker.get("HostInstanceType") or ""
    messages_per_day = metrics.messages_in / 7  # Average per day

    if "m5.large" in instance_type and messages_per_day < 10000:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=broker_id,
                resource_type="MQ",
                action_type="RESIZE",
                estimated_monthly_savings=30,  # Approximate savings from downsizing
                confidence="MEDIUM",
                reasoning=(
                    f"MQ broker has low message throughput ({to_fixed(messages_per_day, 0)} "
                    f"messages/day) with {instance_type}. Consider downsizing to mq.t3.micro or "
                    "mq.t3.small."
                ),
                auto_executable=False,
                current_configuration={
                    "instanceType": instance_type,
                    "messagesPerDay": messages_per_day,
                },
                recommended_configuration={"downsizeInstanceType": True},
                tags={},
            )
        )

    # Check for storage optimization. Storage information may not be in DescribeBroker;
    # this is a simplified check based on message throughput.
    if messages_per_day < 1000 and metrics.messages_in > 0:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=broker_id,
                resource_type="MQ",
                action_type="MODIFY",
                # Storage optimization would require additional API calls
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f"MQ broker has low message throughput ({to_fixed(messages_per_day, 0)} "
                    "messages/day). Consider reviewing storage and broker configuration."
                ),
                auto_executable=False,
                current_configuration={"messagesPerDay": messages_per_day},
                recommended_configuration={"reviewStorageRequirements": True},
                tags={},
            )
        )

    return recommendations
