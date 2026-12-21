"""Messaging Services Analyzer.

Analyzes SQS queues for unused queues and high empty-receive ratios. SNS topic analysis is
left out: the scan does not call SNS.
"""

from __future__ import annotations

import logging
import math
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded
from aws_finops_agent.models import OptimizationRecommendation, PriceSource
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

sqs_client = regional_client("sqs")
cloudwatch_client = regional_client("cloudwatch")

# Legacy SQS and SNS pricing data - fallback only
LEGACY_MESSAGING_PRICING: dict[str, float] = {
    "SQS_REQUESTS": 0.0000004,  # $0.40 per million requests for standard queues
    "SQS_FIFO_REQUESTS": 0.0000005,  # $0.50 per million requests for FIFO queues
    "SNS_REQUESTS": 0.0000005,  # $0.50 per million requests
    "SNS_EMAIL": 0.000002,  # $2.00 per 100,000 email notifications
    "SNS_SMS_US": 0.00645,  # $0.00645 per SMS in US
    "SNS_HTTP": 0.00000006,  # $0.06 per million HTTP/HTTPS notifications
    "DATA_TRANSFER": 0.09,  # $0.09 per GB for first 10TB
}

_INT_PREFIX = re.compile(r"[+-]?\d+")

# Days of CloudWatch metrics read per queue.
METRIC_WINDOW_DAYS = 7

_SqsPriceKey = tuple[Literal["standard", "fifo"], str]
_sqs_price_cache: dict[_SqsPriceKey, PriceQuote] = {}
_sqs_price_locks: dict[_SqsPriceKey, threading.Lock] = {}
_sqs_price_guard = threading.Lock()


@dataclass
class SqsQueueMetrics:
    queue_name: str
    queue_url: str
    queue_type: str
    messages_received: float
    messages_sent: float
    messages_deleted: float
    approximate_number_of_messages: float
    approximate_number_of_messages_not_visible: float
    approximate_age_of_oldest_message: float
    number_of_empty_receives: float
    sent_message_size: float
    received_message_size: float
    tags: dict[str, str]
    monthly_cost: float
    price_source: PriceSource
    analysis_date: str
    # False when no activity metric had a datapoint: usage unknown, not zero.
    measured: bool = True


def _parse_int(value: str) -> float:
    """`parseInt(value)`: the leading integer, else NaN."""
    match = _INT_PREFIX.match(value.lstrip())
    return float(int(match.group(0))) if match else math.nan


def _legacy_sqs_price(queue_type: Literal["standard", "fifo"]) -> float:
    if queue_type == "fifo":
        return LEGACY_MESSAGING_PRICING["SQS_FIFO_REQUESTS"]
    return LEGACY_MESSAGING_PRICING["SQS_REQUESTS"]


def clear_sqs_price_cache() -> None:
    """Forget the SQS prices looked up so far (tests)."""
    with _sqs_price_guard:
        _sqs_price_cache.clear()


def _get_sqs_pricing(queue_type: Literal["standard", "fifo"], region: str) -> PriceQuote:
    """One lookup (and at most one warning) per queue type and region, however many queues
    there are. A lookup that raises is retried next time, not cached.
    """
    key: _SqsPriceKey = (queue_type, region)
    with _sqs_price_guard:
        lock = _sqs_price_locks.setdefault(key, threading.Lock())
    with lock:
        quote = _sqs_price_cache.get(key)
        if quote is None:
            quote = _fetch_sqs_pricing(queue_type, region)
            _sqs_price_cache[key] = quote
        return quote


def _fetch_sqs_pricing(queue_type: Literal["standard", "fifo"], region: str) -> PriceQuote:
    """SQS pricing with dynamic pricing support."""
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            # The Price List `queueType` values.
            instance_type = "FIFO (first-in, first-out)" if queue_type == "fifo" else "Standard"
            quote = get_pricing_service().quote_on_demand_price("AmazonSQS", instance_type, region)
            logger.info(
                "Dynamic SQS pricing: %s in %s = $%s/request",
                queue_type, region, to_fixed(quote.price, 7),
            )
            return quote
        except Exception as error:
            # The embedded SQS rate is the published list price: use it without a warning.
            logger.info("No live SQS price, using the embedded rate: %s", error)
            return legacy_price(_legacy_sqs_price(queue_type))
    return legacy_price(_legacy_sqs_price(queue_type))


def analyze_messaging_services() -> list[OptimizationRecommendation]:
    # SNS topic analysis is left out: the scan does not call SNS.
    logger.info("Starting SQS analysis...")
    recommendations = _analyze_sqs_queues()
    logger.info(
        "Generated %d messaging service optimization recommendations", len(recommendations)
    )
    return recommendations


def _analyze_sqs_queues() -> list[OptimizationRecommendation]:
    logger.info("Analyzing SQS queues...")
    queue_urls = _get_all_sqs_queues()
    logger.info("Found %d SQS queues to analyze", len(queue_urls))
    recommendations: list[OptimizationRecommendation] = []
    for queue_url in queue_urls:
        try:
            recommendation = _analyze_sqs_queue(_get_sqs_queue_metrics(queue_url))
            if recommendation:
                recommendations.append(recommendation)
        except Exception as error:
            skip_failed_resource("SQS", queue_url, error)
    return recommendations


def _get_all_sqs_queues() -> list[str]:
    queue_urls: list[str] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 1000}
        if next_token:
            params["NextToken"] = next_token
        response = sqs_client.list_queues(**params)
        queue_urls.extend(response.get("QueueUrls") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return queue_urls


def _get_sqs_queue_metrics(queue_url: str) -> SqsQueueMetrics:
    queue_name = queue_url.split("/")[-1]
    queue_region = scan_region()

    attributes = (
        sqs_client.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"]).get(
            "Attributes"
        )
        or {}
    )
    is_fifo = queue_url.endswith(".fifo")

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=METRIC_WINDOW_DAYS)

    measured = False

    def total(metric_name: str, activity: bool = True) -> float:
        nonlocal measured
        points = _get_sqs_metric(queue_name, metric_name, start_time, end_time)
        measured = measured or (activity and bool(points))
        return sum(dp.get("Sum") or 0 for dp in points)

    total_sent = total("NumberOfMessagesSent")
    total_received = total("NumberOfMessagesReceived")
    total_deleted = total("NumberOfMessagesDeleted")
    total_empty_receives = total("NumberOfEmptyReceives")
    total_sent_size = total("SentMessageSize", activity=False)
    total_received_size = total("SizeOfMessagesReceived", activity=False)

    # Calculate estimated monthly cost with dynamic pricing
    request_quote = _get_sqs_pricing("fifo" if is_fifo else "standard", queue_region)
    # Message counts stand in for API requests: send, receive (including empty receives,
    # which are billed requests) and delete. Batches of up to 10 make this an upper bound.
    total_requests = total_sent + total_received + total_deleted + total_empty_receives
    request_cost = total_requests * request_quote.price
    monthly_cost = (request_cost * 30) / METRIC_WINDOW_DAYS  # Extrapolate the window to 30 days

    return SqsQueueMetrics(
        queue_name=queue_name,
        queue_url=queue_url,
        queue_type="FIFO" if is_fifo else "Standard",
        messages_received=total_received,
        messages_sent=total_sent,
        messages_deleted=total_deleted,
        approximate_number_of_messages=_parse_int(
            attributes.get("ApproximateNumberOfMessages") or "0"
        ),
        approximate_number_of_messages_not_visible=_parse_int(
            attributes.get("ApproximateNumberOfMessagesNotVisible") or "0"
        ),
        approximate_age_of_oldest_message=_parse_int(
            attributes.get("ApproximateAgeOfOldestMessage") or "0"
        ),
        number_of_empty_receives=total_empty_receives,
        sent_message_size=total_sent_size,
        received_message_size=total_received_size,
        tags={},  # Would need separate API call to get tags
        monthly_cost=monthly_cost,
        price_source=request_quote.source,
        analysis_date=datetime.now(timezone.utc).isoformat(),
        measured=measured,
    )


def _get_sqs_metric(
    queue_name: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/SQS",
        MetricName=metric_name,
        Dimensions=[{"Name": "QueueName", "Value": queue_name}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Sum", "Average"],
    )
    return list(response.get("Datapoints") or [])


def _analyze_sqs_queue(metrics: SqsQueueMetrics) -> OptimizationRecommendation | None:
    # Skip queues with exclusion tags
    if is_excluded(metrics.tags):
        return None

    # Dead queue detection
    if _is_dead_queue(metrics):
        return OptimizationRecommendation(
            resource_id=metrics.queue_name,
            resource_type="SQS",
            current_configuration={
                "queueType": metrics.queue_type,
                "messagesInQueue": metrics.approximate_number_of_messages,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={},
            # An idle queue makes no billed requests: removing it saves nothing measurable.
            estimated_monthly_savings=0,
            price_source=metrics.price_source,
            confidence="MEDIUM",
            action_type="TERMINATE",
            reasoning=(
                f"Queue has processed {js_str(metrics.messages_sent + metrics.messages_received)} "
                f"messages in the last {METRIC_WINDOW_DAYS} days and has "
                f"{js_str(metrics.approximate_number_of_messages)} messages waiting. Consider "
                "removing if no longer needed."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    # High empty receive ratio detection with dynamic pricing
    if _has_high_empty_receive_ratio(metrics):
        total_receives = metrics.messages_received + metrics.number_of_empty_receives
        empty_receive_ratio = (
            to_fixed(metrics.number_of_empty_receives / total_receives * 100, 1)
            if total_receives > 0
            else "0"
        )
        return OptimizationRecommendation(
            resource_id=metrics.queue_name,
            resource_type="SQS",
            current_configuration={
                "emptyReceiveRatio": empty_receive_ratio + "%",
                "emptyReceives": metrics.number_of_empty_receives,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={
                "pollingStrategy": "Long polling with appropriate wait time",
                "emptyReceiveRatio": "Target <20%",
            },
            # Estimated 30% savings from better polling
            estimated_monthly_savings=metrics.monthly_cost * 0.3,
            evidence="share",
            price_source=metrics.price_source,
            confidence="MEDIUM",
            action_type="MODIFY",
            reasoning=(
                f"Queue has {empty_receive_ratio}% empty receives. High empty receive ratios "
                "increase costs through unnecessary API calls. Consider implementing long "
                "polling or adjusting consumer polling intervals."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    return None


def _is_dead_queue(metrics: SqsQueueMetrics) -> bool:
    # Dead: measured, and no messages sent, received or polled for in the analysis period.
    # A consumer polling an empty queue (empty receives) still uses it.
    return (
        metrics.measured
        and metrics.messages_sent == 0
        and metrics.messages_received == 0
        and metrics.number_of_empty_receives == 0
    )


def _has_high_empty_receive_ratio(metrics: SqsQueueMetrics) -> bool:
    total_receives = metrics.messages_received + metrics.number_of_empty_receives
    if total_receives == 0:
        return False
    return metrics.number_of_empty_receives / total_receives > 0.5  # More than 50% empty
