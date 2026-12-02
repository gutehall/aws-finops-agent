"""RDS Analyzer.

Analyzes RDS instances for unused, under-utilized and over-utilized instance classes.
"""

from __future__ import annotations

import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity, tag_map
from aws_finops_agent.models import OptimizationAction, OptimizationConfidence, OptimizationRecommendation
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

rds_client = regional_client("rds")
cloudwatch_client = regional_client("cloudwatch")

# Legacy RDS pricing (single-AZ hourly rates) - eu-west-1 MySQL/PostgreSQL, updated 2026-03
# Multi-AZ instances cost 2x the single-AZ rate; apply the multi-AZ multiplier at call sites.
RDS_PRICING_LEGACY: dict[str, dict[str, float]] = {
    "db.t3.micro": {"compute": 0.020, "storage": 0.131},
    "db.t3.small": {"compute": 0.040, "storage": 0.131},
    "db.t3.medium": {"compute": 0.080, "storage": 0.131},
    "db.t3.large": {"compute": 0.160, "storage": 0.131},
    "db.t3.xlarge": {"compute": 0.320, "storage": 0.131},
    "db.m5.large": {"compute": 0.214, "storage": 0.131},
    "db.m5.xlarge": {"compute": 0.428, "storage": 0.131},
    "db.m5.2xlarge": {"compute": 0.856, "storage": 0.131},
    "db.r5.large": {"compute": 0.300, "storage": 0.131},
    "db.r5.xlarge": {"compute": 0.600, "storage": 0.131},
}

# RDS GP2 storage pricing per GB/month (eu-west-1)
STORAGE_PRICE_PER_GB = 0.131


def _legacy_monthly(instance_class: str, multiplier: int) -> PriceQuote:
    legacy = RDS_PRICING_LEGACY.get(instance_class)
    return legacy_price(legacy["compute"] * 730 * multiplier if legacy else 0)


def _get_rds_instance_price(instance_class: str, region: str, multi_az: bool = False) -> PriceQuote:
    """Monthly compute price; multi-AZ doubles it."""
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    multiplier = 2 if multi_az else 1

    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            quote = get_pricing_service().quote_on_demand_price("AmazonRDS", instance_class, region)
            logger.info(
                "Dynamic pricing: %s in %s (multiAZ=%s) = $%s/month",
                instance_class, region, multi_az, to_fixed(quote.price * multiplier, 2),
            )
            return PriceQuote(quote.price * multiplier, quote.source)
        except Exception:
            logger.warning(
                "Failed to get dynamic pricing for %s, falling back to legacy", instance_class
            )
            return _legacy_monthly(instance_class, multiplier)

    # Use legacy pricing (hourly * 730 hours/month), doubled for multi-AZ
    return _legacy_monthly(instance_class, multiplier)


def analyze_rds_instances() -> list[OptimizationRecommendation]:
    logger.info("Starting RDS cost analysis...")
    instances = _get_all_rds_instances()
    logger.info("Found %d RDS instances to analyze", len(instances))

    recommendations: list[OptimizationRecommendation] = []
    for instance in instances:
        if not instance.get("DBInstanceIdentifier"):
            continue
        try:
            recommendation = _analyze_rds_instance(instance)
            if recommendation:
                recommendations.append(recommendation)
        except Exception:
            logger.exception("Error analyzing RDS instance %s", instance.get("DBInstanceIdentifier"))
    return recommendations


def _get_all_rds_instances() -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxRecords": 100}
        if marker:
            params["Marker"] = marker
        response = rds_client.describe_db_instances(**params)
        marker = response.get("Marker")
        instances.extend(
            i for i in response.get("DBInstances") or [] if i.get("DBInstanceIdentifier")
        )
        if not marker:
            break
    return instances


def _analyze_rds_instance(instance: dict[str, Any]) -> OptimizationRecommendation | None:
    instance_id = instance.get("DBInstanceIdentifier")
    instance_class = instance.get("DBInstanceClass")
    if not instance_id or not instance_class:
        return None

    # Skip instances with exclusion tags
    tags: list[dict[str, Any]] = instance.get("TagList") or []
    record_identity(id=instance_id, tags=tags)
    if is_excluded(tag_map(tags)):
        logger.info("Skipping RDS instance %s - has exclusion tag", instance_id)
        return None

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    cpu_metrics = _get_rds_metrics(instance_id, "CPUUtilization", start_time, end_time)
    connection_metrics = _get_rds_metrics(instance_id, "DatabaseConnections", start_time, end_time)
    # ReadIOPS and WriteIOPS are fetched but, as in the TypeScript analyzer, not used.
    _get_rds_metrics(instance_id, "ReadIOPS", start_time, end_time)
    _get_rds_metrics(instance_id, "WriteIOPS", start_time, end_time)

    multi_az = instance.get("MultiAZ")
    return _generate_rds_recommendation(
        instance_id,
        instance_class,
        instance.get("Engine") or "unknown",
        instance.get("AllocatedStorage") or 0,
        avg_cpu=_calculate_average(cpu_metrics),
        # Math.max() of an empty list is -Infinity.
        max_cpu=max((m.get("Average") or 0 for m in cpu_metrics), default=-math.inf),
        avg_connections=_calculate_average(connection_metrics),
        status=instance.get("DBInstanceStatus") or "unknown",
        multi_az=False if multi_az is None else bool(multi_az),
        tags=tags,
    )


def _get_rds_metrics(
    db_instance_id: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/RDS",
        MetricName=metric_name,
        Dimensions=[{"Name": "DBInstanceIdentifier", "Value": db_instance_id}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Average", "Maximum"],
    )
    return list(response.get("Datapoints") or [])


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(p.get("Average") or 0 for p in datapoints) / len(datapoints)


def _generate_rds_recommendation(
    db_instance_id: str,
    current_class: str,
    engine: str,
    storage_gb: int,
    *,
    avg_cpu: float,
    max_cpu: float,
    avg_connections: float,
    status: str,
    multi_az: bool,
    tags: list[dict[str, Any]],
) -> OptimizationRecommendation | None:
    region = scan_region()

    recommended_class = current_class
    reasoning = ""
    confidence: OptimizationConfidence = "MEDIUM"
    action_type: OptimizationAction = "RESIZE"

    # Check if instance is unused (very low activity)
    if avg_connections < 1 and avg_cpu < 5:
        reasoning = (
            f"Potentially unused: avg {to_fixed(avg_connections, 1)} connections, "
            f"{to_fixed(avg_cpu, 1)}% CPU"
        )
        action_type = "TERMINATE"
        confidence = "HIGH"
    # Check for right-sizing opportunities
    elif avg_cpu < 20 and max_cpu < 40:
        downsize = {
            "db.m5.xlarge": "db.m5.large",
            "db.m5.large": "db.t3.large",
            "db.t3.large": "db.t3.medium",
            "db.t3.medium": "db.t3.small",
            "db.r5.xlarge": "db.r5.large",
        }
        recommended_class = downsize.get(current_class, current_class)
        if recommended_class != current_class:
            reasoning = (
                f"Low utilization: avg {to_fixed(avg_cpu, 1)}% CPU, max {to_fixed(max_cpu, 1)}%"
            )
            confidence = "HIGH"
    # Check for over-provisioning
    elif avg_cpu > 80 and max_cpu > 90:
        upsize = {
            "db.t3.small": "db.t3.medium",
            "db.t3.medium": "db.t3.large",
            "db.t3.large": "db.m5.large",
            "db.m5.large": "db.m5.xlarge",
        }
        recommended_class = upsize.get(current_class, current_class)
        if recommended_class != current_class:
            reasoning = (
                f"High utilization: avg {to_fixed(avg_cpu, 1)}% CPU, max {to_fixed(max_cpu, 1)}%"
            )
            confidence = "MEDIUM"
            action_type = "RESIZE"

    if recommended_class == current_class and action_type != "TERMINATE":
        return None  # No recommendation needed

    # Multi-AZ doubles compute
    current_quote = _get_rds_instance_price(current_class, region, multi_az)
    recommended_quote = (
        None
        if action_type == "TERMINATE"
        else _get_rds_instance_price(recommended_class, region, multi_az)
    )
    recommended_compute_cost = recommended_quote.price if recommended_quote else 0

    current_monthly_cost = current_quote.price + STORAGE_PRICE_PER_GB * storage_gb
    recommended_monthly_cost = recommended_compute_cost + (
        0 if action_type == "TERMINATE" else STORAGE_PRICE_PER_GB * storage_gb
    )
    monthly_savings = current_monthly_cost - recommended_monthly_cost

    if monthly_savings <= 0 and action_type != "TERMINATE":
        return None  # No savings

    tag_out: dict[str, str] = {}
    for tag in tags:
        if tag.get("Key") and tag.get("Value"):
            tag_out[tag["Key"]] = tag["Value"]

    return OptimizationRecommendation(
        resource_id=db_instance_id,
        resource_type="RDS",
        current_configuration={
            "dbInstanceClass": current_class,
            "engine": engine,
            "storage": storage_gb,
            "status": status,
        },
        recommended_configuration={}
        if action_type == "TERMINATE"
        else {"dbInstanceClass": recommended_class, "engine": engine, "storage": storage_gb},
        estimated_monthly_savings=max(monthly_savings, 0),
        confidence=confidence,
        action_type=action_type,
        reasoning=reasoning,
        auto_executable=False,  # RDS changes require careful planning
        price_source=combined_source(current_quote, recommended_quote)
        if recommended_quote
        else current_quote.source,
        tags=tag_out,
    )
