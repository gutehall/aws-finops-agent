"""Storage Services Analyzer.

Analyzes EFS, FSx, and Glacier for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.analyzers.s3_analyzer import bucket_region_name
from aws_finops_agent.aws.scan_scope import current_scan_context, regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.models import OptimizationRecommendation, PriceSource
from aws_finops_agent.services.aws_pricing_service import combined_source, get_pricing_service
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

efs_client = regional_client("efs")
fsx_client = regional_client("fsx")
s3_client = regional_client("s3")
cloudwatch_client = regional_client("cloudwatch")


# Metric fields are None when there were no datapoints or the query failed: unknown, not 0.
@dataclass
class EfsMetrics:
    size_bytes: float | None
    client_connections: float | None
    percent_io_limit: float | None


@dataclass
class FileSystemMetrics:
    size_bytes: float | None
    bytes_per_second: float | None  # data read + written, averaged over the window
    throughput_mbps: float | None


def _dynamic_pricing_enabled() -> bool:
    value = get_config("ENABLE_DYNAMIC_PRICING")
    return value is not None and value.lower() == "true"


def _analyze_efs_file_systems() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    file_systems = _get_all_efs_file_systems()
    logger.info("Found %d EFS file systems", len(file_systems))
    for fs in file_systems:
        fs_id = fs.get("FileSystemId")
        if not fs_id:
            continue
        try:
            rec = _analyze_efs_file_system(fs, _get_efs_metrics(fs_id))
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing EFS %s", fs_id)
    return recommendations


def _analyze_fsx_file_systems() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    file_systems = _get_all_fsx_file_systems()
    logger.info("Found %d FSx file systems", len(file_systems))
    for fs in file_systems:
        fs_id = fs.get("FileSystemId")
        if not fs_id:
            continue
        try:
            rec = _analyze_fsx_file_system(fs, _get_fsx_metrics(fs_id))
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing FSx %s", fs_id)
    return recommendations


def _analyze_glacier_storage() -> list[OptimizationRecommendation]:
    """S3 buckets with Glacier storage class."""
    recommendations: list[OptimizationRecommendation] = []
    buckets = _get_all_s3_buckets()
    logger.info("Found %d S3 buckets to check for Glacier usage", len(buckets))
    for bucket in buckets:
        name = bucket.get("Name")
        if not name:
            continue
        try:
            rec = _analyze_glacier_bucket(name)
            if rec:
                recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing Glacier bucket %s", name)
    return recommendations


def analyze_storage_services() -> list[OptimizationRecommendation]:
    logger.info("Starting storage services analysis (EFS, FSx, Glacier)...")
    recommendations = [
        *_analyze_efs_file_systems(),
        *_analyze_fsx_file_systems(),
        *_analyze_glacier_storage(),
    ]
    logger.info("Generated %d storage service recommendations", len(recommendations))
    return recommendations


def _datapoints(
    namespace: str,
    metric_name: str,
    dimensions: list[dict[str, str]],
    statistic: str,
    region: str | None = None,
) -> list[dict[str, Any]]:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    if region is not None:
        ctx = current_scan_context()
        cw = (
            ctx.regional_client("cloudwatch")
            if region == ctx.region
            else ctx.global_client("cloudwatch", region)
        )
        response = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=[statistic],
        )
    else:
        response = cloudwatch_client.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=[statistic],
        )
    return list(response.get("Datapoints") or [])


def _last_average(points: list[dict[str, Any]]) -> float:
    if not points:
        return 0
    ordered = sorted(
        points,
        key=lambda dp: dp.get("Timestamp") or datetime.min.replace(tzinfo=timezone.utc),
    )
    return float(ordered[-1].get("Average") or 0)


def _mean_average(points: list[dict[str, Any]]) -> float:
    return sum(dp.get("Average") or 0 for dp in points) / len(points) if points else 0


# EFS Helper Functions
def _get_all_efs_file_systems() -> list[dict[str, Any]]:
    file_systems: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxItems": 100}
        if marker:
            params["Marker"] = marker
        response = efs_client.describe_file_systems(**params)
        file_systems.extend(response.get("FileSystems") or [])
        marker = response.get("NextMarker")
        if not marker:
            break
    return file_systems


def _get_efs_metrics(file_system_id: str) -> EfsMetrics:
    dimensions = [{"Name": "FileSystemId", "Value": file_system_id}]
    try:
        size = _datapoints("AWS/EFS", "StorageBytes", dimensions, "Average")
        connections = _datapoints("AWS/EFS", "ClientConnections", dimensions, "Average")
        io_limit = _datapoints("AWS/EFS", "PercentIOLimit", dimensions, "Average")
        return EfsMetrics(
            size_bytes=_last_average(size) if size else None,
            client_connections=_mean_average(connections) if connections else None,
            percent_io_limit=_mean_average(io_limit) if io_limit else None,
        )
    except Exception:
        logger.warning("Could not fetch EFS metrics for %s", file_system_id)
        return EfsMetrics(None, None, None)


def _efs_has_ia_lifecycle(file_system_id: str) -> bool | None:
    """True when a TransitionToIA lifecycle policy is set; None when the lookup failed."""
    try:
        response = efs_client.describe_lifecycle_configuration(FileSystemId=file_system_id)
    except Exception:
        logger.warning("Could not read EFS lifecycle configuration for %s", file_system_id)
        return None
    return any(p.get("TransitionToIA") for p in response.get("LifecyclePolicies") or [])


def _analyze_efs_file_system(
    fs: dict[str, Any], metrics: EfsMetrics
) -> OptimizationRecommendation | None:
    fs_id = fs.get("FileSystemId")
    if not fs_id:
        return None

    if metrics.size_bytes is None:
        return None  # size unknown: no size-based finding
    size_gb = metrics.size_bytes / (1024 * 1024 * 1024)
    region = (fs.get("AvailabilityZoneName") or "")[:-1] or scan_region()

    # Check for unused EFS (measured: no client connections)
    if metrics.client_connections == 0 and size_gb < 1:
        return OptimizationRecommendation(
            resource_id=fs_id,
            resource_type="EFS",
            action_type="TERMINATE",
            estimated_monthly_savings=size_gb * 0.30,  # EFS Standard pricing ~$0.30/GB-month
            price_source="legacy-table",
            confidence="MEDIUM",  # client connections only; I/O is not checked
            reasoning=(
                f"EFS file system appears unused (no client connections, {to_fixed(size_gb, 2)} "
                "GB)"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for lifecycle policy recommendation (LifeCycleState is the file system state, not
    # its lifecycle policy: read the policy; an unknown policy gives no recommendation)
    if size_gb > 100 and _efs_has_ia_lifecycle(fs_id) is False:
        standard_price = 0.30  # Default EFS Standard price
        ia_price = 0.025  # Default EFS Infrequent Access price
        price_source: PriceSource = "legacy-table"

        if _dynamic_pricing_enabled():
            try:
                pricing = get_pricing_service()
                standard_quote = pricing.quote_on_demand_price("AmazonEFS", "Standard", region)
                ia_quote = pricing.quote_on_demand_price("AmazonEFS", "Infrequent Access", region)
                standard_price = standard_quote.price or 0.30
                ia_price = ia_quote.price or 0.025
                if standard_quote.price and ia_quote.price:
                    price_source = combined_source(standard_quote, ia_quote)
            except Exception:
                logger.warning("Failed to get dynamic EFS pricing, using defaults")

        potential_savings = size_gb * (standard_price - ia_price) * 0.5  # Assume 50% moves to IA
        if potential_savings > 10:
            return OptimizationRecommendation(
                resource_id=fs_id,
                resource_type="EFS",
                action_type="MODIFY",
                estimated_monthly_savings=potential_savings,
                evidence="share",
                price_source=price_source,
                confidence="MEDIUM",
                reasoning=(
                    f"Large EFS file system ({to_fixed(size_gb, 2)} GB). Enable lifecycle "
                    "management to automatically move infrequently accessed files to EFS-IA for "
                    "cost savings."
                ),
                auto_executable=False,
                current_configuration={"sizeGB": size_gb, "storageClass": "Standard"},
                recommended_configuration={
                    "enableLifecycleManagement": True,
                    "targetStorageClass": "InfrequentAccess",
                },
                tags={},
            )

    return None


# FSx Helper Functions
def _get_all_fsx_file_systems() -> list[dict[str, Any]]:
    file_systems: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = fsx_client.describe_file_systems(**params)
        file_systems.extend(response.get("FileSystems") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return file_systems


def _get_fsx_metrics(file_system_id: str) -> FileSystemMetrics:
    dimensions = [{"Name": "FileSystemId", "Value": file_system_id}]
    window_seconds = 7 * 24 * 60 * 60  # Matches 7-day CloudWatch window
    try:
        size = _datapoints("AWS/FSx", "StorageBytes", dimensions, "Average")
        reads = _datapoints("AWS/FSx", "DataReadBytes", dimensions, "Sum")
        writes = _datapoints("AWS/FSx", "DataWriteBytes", dimensions, "Sum")
        if not reads and not writes:
            return FileSystemMetrics(_last_average(size) if size else None, None, None)
        total_bytes = sum(dp.get("Sum") or 0 for dp in [*reads, *writes])
        return FileSystemMetrics(
            size_bytes=_last_average(size) if size else None,
            bytes_per_second=total_bytes / window_seconds,
            throughput_mbps=(total_bytes / (1024 * 1024)) / window_seconds,  # MB/s
        )
    except Exception:
        logger.warning("Could not fetch FSx metrics for %s", file_system_id)
        return FileSystemMetrics(None, None, None)


def _analyze_fsx_file_system(
    fs: dict[str, Any], metrics: FileSystemMetrics
) -> OptimizationRecommendation | None:
    fs_id = fs.get("FileSystemId")
    if not fs_id:
        return None

    if metrics.size_bytes is None or metrics.throughput_mbps is None:
        return None  # size or I/O unknown: no usage-based finding
    size_gb = metrics.size_bytes / (1024 * 1024 * 1024)

    # Check for unused FSx (measured: no bytes read or written)
    if metrics.bytes_per_second == 0 and size_gb < 1:
        return OptimizationRecommendation(
            resource_id=fs_id,
            resource_type="FSX",
            action_type="TERMINATE",
            estimated_monthly_savings=size_gb * 0.20,  # Approximate FSx pricing
            price_source="legacy-table",
            confidence="HIGH",
            reasoning=(
                f"FSx file system appears unused (no I/O activity, {to_fixed(size_gb, 2)} GB)"
            ),
            auto_executable=False,
            current_configuration={},
            recommended_configuration={},
            tags={},
        )

    # Check for right-sizing opportunities based on throughput
    if fs.get("FileSystemType") == "LUSTRE" and metrics.throughput_mbps < 100 and size_gb > 1000:
        return OptimizationRecommendation(
            resource_id=fs_id,
            resource_type="FSX",
            action_type="RESIZE",
            # Guessed $0.05/GB, not a measured price difference
            estimated_monthly_savings=size_gb * 0.05,
            evidence="share",
            price_source="legacy-table",
            confidence="MEDIUM",
            reasoning=(
                "FSx Lustre file system has low throughput "
                f"({to_fixed(metrics.throughput_mbps, 2)} MB/s) for its size. Consider "
                "right-sizing to match actual usage."
            ),
            auto_executable=False,
            current_configuration={"sizeGB": size_gb, "throughputMBps": metrics.throughput_mbps},
            recommended_configuration={"optimizeForSize": True},
            tags={},
        )

    return None


# Glacier Helper Functions
def _get_all_s3_buckets() -> list[dict[str, Any]]:
    buckets: list[dict[str, Any]] = []
    continuation_token: str | None = None
    while True:
        params = {"ContinuationToken": continuation_token} if continuation_token else {}
        response = s3_client.list_buckets(**params)
        buckets.extend(response.get("Buckets") or [])
        continuation_token = response.get("ContinuationToken")
        if not continuation_token:
            break
    return buckets


def _analyze_glacier_bucket(bucket_name: str) -> OptimizationRecommendation | None:
    try:
        location = s3_client.get_bucket_location(Bucket=bucket_name)
        region = bucket_region_name(location.get("LocationConstraint"))

        # Query AWS/S3 Glacier storage metrics in the bucket's home region
        datapoints = _datapoints(
            "AWS/S3",
            "BucketSizeBytes",
            [
                {"Name": "BucketName", "Value": bucket_name},
                {"Name": "StorageType", "Value": "GlacierStorage"},
            ],
            "Average",
            region=region,
        )
        if not datapoints:
            return None

        size_gb = _last_average(datapoints) / (1024 * 1024 * 1024)
        if size_gb <= 100:
            return None

        glacier_price = 0.0036  # Default Glacier Flexible Retrieval
        deep_archive_price = 0.00099  # Default Glacier Deep Archive
        price_source: PriceSource = "legacy-table"

        if _dynamic_pricing_enabled():
            try:
                pricing = get_pricing_service()
                glacier_quote = pricing.quote_on_demand_price(
                    "AmazonS3", "Amazon Glacier", region  # Glacier Flexible Retrieval
                )
                deep_quote = pricing.quote_on_demand_price(
                    "AmazonS3", "Glacier Deep Archive", region
                )
                glacier_price = glacier_quote.price or 0.0036
                deep_archive_price = deep_quote.price or 0.00099
                if glacier_quote.price and deep_quote.price:
                    price_source = combined_source(glacier_quote, deep_quote)
            except Exception:
                logger.warning("Failed to get dynamic Glacier pricing, using defaults")

        potential_savings = size_gb * (glacier_price - deep_archive_price)
        if potential_savings > 5:
            return OptimizationRecommendation(
                resource_id=bucket_name,
                resource_type="GLACIER",
                action_type="MODIFY",
                # Assumes all of it is rarely accessed; Deep Archive also has a 180-day minimum.
                estimated_monthly_savings=potential_savings,
                evidence="share",
                price_source=price_source,
                confidence="MEDIUM",
                reasoning=(
                    f"Large Glacier storage ({to_fixed(size_gb, 2)} GB). Consider moving rarely "
                    "accessed data to Glacier Deep Archive for additional cost savings."
                ),
                auto_executable=False,
                current_configuration={"storageClass": "Glacier", "sizeGB": size_gb},
                recommended_configuration={"storageClass": "Glacier Deep Archive"},
                tags={},
            )
    except Exception:
        # Bucket may not have Glacier storage or metrics may not be available
        return None
    return None
