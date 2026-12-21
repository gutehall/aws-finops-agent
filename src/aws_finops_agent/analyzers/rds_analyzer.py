"""RDS Analyzer.

Analyzes RDS instances for unused, under-utilized and over-utilized instance classes.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity, tag_map
from aws_finops_agent.models import OptimizationAction, OptimizationConfidence, OptimizationRecommendation
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
    rds_price_attributes,
)
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

rds_client = regional_client("rds")
cloudwatch_client = regional_client("cloudwatch")

# Legacy RDS pricing (single-AZ hourly rates) - eu-west-1 MySQL/PostgreSQL, updated 2026-03
# Multi-AZ instances cost 2x the single-AZ rate; apply the multi-AZ multiplier at call sites.
RDS_PRICING_LEGACY: dict[str, dict[str, float]] = {
    "db.t3.micro": {"compute": 0.020, "storage": 0.115},
    "db.t3.small": {"compute": 0.040, "storage": 0.115},
    "db.t3.medium": {"compute": 0.080, "storage": 0.115},
    "db.t3.large": {"compute": 0.160, "storage": 0.115},
    "db.t3.xlarge": {"compute": 0.320, "storage": 0.115},
    "db.t4g.micro": {"compute": 0.016, "storage": 0.115},
    "db.t4g.small": {"compute": 0.032, "storage": 0.115},
    "db.t4g.medium": {"compute": 0.065, "storage": 0.115},
    "db.t4g.large": {"compute": 0.129, "storage": 0.115},
    "db.m5.large": {"compute": 0.214, "storage": 0.115},
    "db.m5.xlarge": {"compute": 0.428, "storage": 0.115},
    "db.m5.2xlarge": {"compute": 0.856, "storage": 0.115},
    "db.m6g.large": {"compute": 0.171, "storage": 0.115},
    "db.m6g.xlarge": {"compute": 0.342, "storage": 0.115},
    "db.m6i.large": {"compute": 0.192, "storage": 0.115},
    "db.m6i.xlarge": {"compute": 0.384, "storage": 0.115},
    "db.r5.large": {"compute": 0.300, "storage": 0.115},
    "db.r5.xlarge": {"compute": 0.600, "storage": 0.115},
    "db.r6g.large": {"compute": 0.240, "storage": 0.115},
    "db.r6g.xlarge": {"compute": 0.480, "storage": 0.115},
}

# RDS storage pricing per GB/month (Single-AZ; Multi-AZ doubles storage cost)
RDS_STORAGE_PRICE_PER_GB: dict[str, float] = {
    "gp2": 0.115,
    "gp3": 0.115,
    "io1": 0.125,
    "io2": 0.125,
    "standard": 0.10,
}
STORAGE_PRICE_PER_GB = 0.115

_FAMILY_BASE_HOURLY: dict[str, float] = {
    "db.t3": 0.080,
    "db.t4g": 0.065,
    "db.m5": 0.214,
    "db.m6g": 0.171,
    "db.m6i": 0.192,
    "db.m7g": 0.180,
    "db.r5": 0.300,
    "db.r6g": 0.240,
    "db.r6i": 0.265,
    "db.r7g": 0.255,
}
_SIZE_MULTIPLIER: dict[str, float] = {
    "micro": 0.125,
    "small": 0.25,
    "medium": 0.5,
    "large": 1.0,
    "xlarge": 2.0,
    "2xlarge": 4.0,
    "4xlarge": 8.0,
    "8xlarge": 16.0,
    "12xlarge": 24.0,
    "16xlarge": 32.0,
}


def _legacy_monthly(instance_class: str, multiplier: int) -> PriceQuote:
    legacy = RDS_PRICING_LEGACY.get(instance_class)
    if legacy is not None:
        return legacy_price(legacy["compute"] * 730 * multiplier)
    parts = instance_class.split(".")
    if len(parts) == 3:
        family = f"{parts[0]}.{parts[1]}"
        size = parts[2]
        base = _FAMILY_BASE_HOURLY.get(family)
        if base is not None:
            return legacy_price(base * _SIZE_MULTIPLIER.get(size, 1.0) * 730 * multiplier)
    return legacy_price(0)


_DEFAULT_PRICE_ATTRIBUTES: Mapping[str, str] = MappingProxyType({})


def _get_rds_instance_price(
    instance_class: str,
    region: str,
    multi_az: bool = False,
    attributes: Mapping[str, str] | None = _DEFAULT_PRICE_ATTRIBUTES,
) -> PriceQuote:
    """Monthly compute price for the engine and license (`rds_price_attributes`); multi-AZ
    doubles it. With `attributes` None (an engine or license the Price List mapping does
    not know) the MySQL price is used and graded as an embedded rate.
    """
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    multiplier = 2 if multi_az else 1

    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            quote = get_pricing_service().quote_on_demand_price(
                "AmazonRDS", instance_class, region, attributes or None
            )
            if attributes is None:
                quote = PriceQuote(quote.price, "legacy-table")  # MySQL stand-in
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
        except Exception as error:
            skip_failed_resource("RDS", instance.get("DBInstanceIdentifier"), error)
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

    # Aurora and DocumentDB instances share DescribeDBInstances; their clusters are analyzed
    # by database_analyzer and documentdb_analyzer so skip them here to avoid double-counting.
    engine = (instance.get("Engine") or "").lower()
    if engine.startswith("aurora") or engine == "docdb" or engine == "neptune":
        return None

    # Skip instances with exclusion tags
    raw_tags = instance.get("TagList")
    tags: list[dict[str, Any]] = raw_tags or []
    record_identity(id=instance_id, tags=raw_tags)
    if is_excluded(tag_map(tags)):
        logger.info("Skipping RDS instance %s - has exclusion tag", instance_id)
        return None

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    cpu_metrics = _get_rds_metrics(instance_id, "CPUUtilization", start_time, end_time)
    connection_metrics = _get_rds_metrics(instance_id, "DatabaseConnections", start_time, end_time)
    # No datapoints (new instance, stopped all week) is no evidence of low use: skip.
    if not cpu_metrics or not connection_metrics:
        return None

    multi_az = instance.get("MultiAZ")
    return _generate_rds_recommendation(
        instance_id,
        instance_class,
        instance.get("Engine") or "unknown",
        instance.get("AllocatedStorage") or 0,
        avg_cpu=_calculate_average(cpu_metrics),
        max_cpu=max((m.get("Maximum") or 0 for m in cpu_metrics), default=0.0),
        avg_connections=_calculate_average(connection_metrics),
        status=instance.get("DBInstanceStatus") or "unknown",
        multi_az=False if multi_az is None else bool(multi_az),
        tags=tags,
        storage_type=instance.get("StorageType") or "gp2",
        iops=instance.get("Iops") or 0,
        price_attributes=rds_price_attributes(instance),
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
    storage_type: str = "gp2",
    iops: int = 0,
    price_attributes: Mapping[str, str] | None = _DEFAULT_PRICE_ATTRIBUTES,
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

    # Multi-AZ doubles both compute and storage costs
    current_quote = _get_rds_instance_price(current_class, region, multi_az, price_attributes)
    recommended_quote = (
        None
        if action_type == "TERMINATE"
        else _get_rds_instance_price(recommended_class, region, multi_az, price_attributes)
    )
    recommended_compute_cost = recommended_quote.price if recommended_quote else 0

    storage_rate = RDS_STORAGE_PRICE_PER_GB.get(storage_type, STORAGE_PRICE_PER_GB)
    storage_multiplier = 2 if multi_az else 1
    iops_monthly = (iops * 0.10 * storage_multiplier) if storage_type in ("io1", "io2") else 0.0
    monthly_storage_cost = storage_rate * storage_gb * storage_multiplier + iops_monthly

    current_monthly_cost = current_quote.price + monthly_storage_cost
    recommended_monthly_cost = recommended_compute_cost + (
        0 if action_type == "TERMINATE" else monthly_storage_cost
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
