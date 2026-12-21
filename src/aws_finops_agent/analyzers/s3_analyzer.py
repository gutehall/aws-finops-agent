"""S3 Analyzer.

Analyzes S3 buckets for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.aws.scan_scope import (
    current_scan_context,
    global_client,
    scan_region,
)
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import GLOBAL, record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

s3_client = global_client("s3")
cloudfront_client = global_client("cloudfront")  # CloudFront is global

# Legacy S3 pricing per GB/month (Standard storage) - fallback only
LEGACY_S3_PRICING: dict[str, float] = {
    "standard": 0.023,  # First 50 TB
    "standardIA": 0.0125,  # Infrequent Access
    "glacierInstantRetrieval": 0.004,
    "glacier": 0.0036,
    "glacierDeepArchive": 0.00099,
}

# S3 Data Transfer Pricing
S3_DATA_TRANSFER_PRICING = {
    "internetEgress": 0.09,  # Per GB to internet (first 10TB)
    "crossRegionTransfer": 0.02,  # Per GB for cross-region transfer
    "cloudFrontEgress": 0.085,  # CloudFront to internet (first 10TB)
    "transferAcceleration": 0.04,  # Additional cost per GB (varies by region)
}

# Thresholds for data transfer recommendations
DATA_TRANSFER_THRESHOLDS = {
    "highEgressGB": 100,  # GB/month - recommend CloudFront
    "highUploadGB": 50,  # GB/month - consider Transfer Acceleration
    "highReplicationGB": 100,  # GB/month - review replication costs
}

_GB = 1024 * 1024 * 1024
# AllRequests is published only for a request-metrics configuration and needs its FilterId.
# "EntireBucket" is the id the S3 console gives a whole-bucket configuration.
_REQUEST_METRICS_FILTER_ID = "EntireBucket"
_DEST_BUCKET_ARN = re.compile(r"arn:aws:s3:::([^:]+)")


@dataclass
class _BucketMetrics:
    # None: no datapoints (or a failed query), so the value is unknown, not zero.
    bucket_size_bytes: float | None = None
    number_of_objects: float | None = None
    # None: no request metrics for the bucket, so its access rate is unknown.
    requests_per_day: float | None = None


@dataclass
class _TransferMetrics:
    bytes_downloaded_total: float = 0
    bytes_uploaded_total: float = 0
    bytes_downloaded_per_day: float = 0
    bytes_uploaded_per_day: float = 0


@dataclass
class _CloudFrontUsage:
    is_cloudfront_origin: bool = False
    distribution_ids: list[str] = field(default_factory=list)


@dataclass
class _ReplicationConfig:
    has_replication: bool = False
    is_cross_region: bool = False
    destination_regions: list[str] = field(default_factory=list)


@dataclass
class _BucketInfo:
    estimated_cost: float
    waste: WasteDetectionResult | None
    recommendation: RightSizingRecommendation | None
    data_transfer_recommendations: list[RightSizingRecommendation]


def bucket_region_name(location_constraint: str | None) -> str:
    """The region of a GetBucketLocation `LocationConstraint`: empty is us-east-1 and the
    legacy "EU" is eu-west-1."""
    if not location_constraint:
        return "us-east-1"
    return "eu-west-1" if location_constraint == "EU" else location_constraint


def _error_code(error: Exception) -> str | None:
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        return str(code) if code is not None else None
    return None


def _legacy(storage_class: str) -> PriceQuote:
    return legacy_price(LEGACY_S3_PRICING.get(storage_class) or LEGACY_S3_PRICING["standard"])


def _reason(error: Exception) -> str:
    return f"{type(error).__name__}: {error}"


class S3Analyzer:
    def __init__(self) -> None:
        self.service_name = "S3"
        self.version = "1.0.0"
        self.enabled = True
        self.priority = 3
        # (distribution id, origin domain names), listed once per run; see _distributions.
        self._distribution_origins: list[tuple[str, list[str]]] | None = None

    def _get_s3_storage_pricing(self, storage_class: str, region: str) -> PriceQuote:
        """S3 storage pricing with dynamic pricing support."""
        dynamic_pricing_enabled = get_config("ENABLE_DYNAMIC_PRICING")
        use_dynamic_pricing = (
            dynamic_pricing_enabled is not None and dynamic_pricing_enabled.lower() == "true"
        )

        if use_dynamic_pricing:
            try:
                # Map storage class to pricing filter
                storage_type_map = {
                    "standard": "Standard",
                    "standardIA": "Standard - Infrequent Access",
                    "glacierInstantRetrieval": "Glacier Instant Retrieval",
                    "glacier": "Amazon Glacier",  # Glacier Flexible Retrieval
                    "glacierDeepArchive": "Glacier Deep Archive",
                }
                storage_type = storage_type_map.get(storage_class) or "Standard"
                quote = get_pricing_service().quote_on_demand_price(
                    "AmazonS3", storage_type, region
                )
                logger.info(
                    "Dynamic S3 pricing: %s in %s = $%s/GB-month",
                    storage_class, region, to_fixed(quote.price, 4),
                )
                return quote
            except Exception as error:
                logger.warning("Failed to fetch dynamic S3 pricing, using legacy: %s", error)
                return _legacy(storage_class)

        return _legacy(storage_class)

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing S3 buckets...")
        start = time.monotonic()
        self._distribution_origins = None

        buckets = self._get_all_buckets()
        logger.info("Found %d S3 buckets", len(buckets))

        recommendations: list[RightSizingRecommendation] = []
        waste_detected: list[WasteDetectionResult] = []
        total_cost = 0.0

        for bucket in buckets:
            name = bucket.get("Name")
            if not name:
                continue
            try:
                info = self._analyze_bucket(name)
                total_cost += info.estimated_cost
                if info.waste:
                    waste_detected.append(info.waste)
                if info.recommendation:
                    recommendations.append(info.recommendation)
                # Add data transfer recommendations
                recommendations.extend(info.data_transfer_recommendations)
            except Exception as error:
                logger.warning("Skipping bucket %s (%s)", name, _reason(error))

        return ServiceAnalysisResult(
            service_name=self.service_name,
            analyzed=True,
            resource_count=len(buckets),
            total_monthly_cost=total_cost,
            recommendations=recommendations,
            waste_detected=waste_detected,
            metrics=ServiceMetrics(
                idle_resources=sum(1 for w in waste_detected if w.waste_type == "unused")
            ),
            analysis_time=(time.monotonic() - start) * 1000,
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        self._distribution_origins = None
        results: list[WasteDetectionResult] = []
        for bucket in self._get_all_buckets():
            name = bucket.get("Name")
            if not name:
                continue
            try:
                info = self._analyze_bucket(name)
                if info.waste:
                    results.append(info.waste)
            except Exception as error:
                logger.warning(
                    "Skipping bucket %s during waste detection (%s)", name, _reason(error)
                )
        return results

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        self._distribution_origins = None
        recommendations: list[RightSizingRecommendation] = []
        for bucket in self._get_all_buckets():
            name = bucket.get("Name")
            if not name:
                continue
            try:
                info = self._analyze_bucket(name)
                if info.recommendation:
                    recommendations.append(info.recommendation)
                recommendations.extend(info.data_transfer_recommendations)
            except Exception as error:
                logger.warning(
                    "Skipping bucket %s during recommendations (%s)", name, _reason(error)
                )
        return recommendations

    def _get_all_buckets(self) -> list[dict[str, Any]]:
        buckets: list[dict[str, Any]] = []
        continuation_token: str | None = None
        while True:
            params = {"ContinuationToken": continuation_token} if continuation_token else {}
            response = s3_client.list_buckets(**params)
            if response.get("Buckets"):
                buckets.extend(response["Buckets"])
            continuation_token = response.get("ContinuationToken")
            if not continuation_token:
                break
        return buckets

    def _analyze_bucket(self, bucket_name: str) -> _BucketInfo:
        # Get bucket location/region
        bucket_region = scan_region()
        try:
            location_response = s3_client.get_bucket_location(Bucket=bucket_name)
            bucket_region = bucket_region_name(location_response.get("LocationConstraint"))
            # ListBuckets carries no tags: record the bucket's region; tags come from the join
            # fallback.
            record_identity(id=bucket_name, region=bucket_region)
        except Exception:
            # Use default region if unable to determine
            record_identity(id=bucket_name, region=GLOBAL)

        # Get bucket metrics in the bucket's home region
        metrics = self._get_bucket_metrics(bucket_name, bucket_region)
        size_gb = (metrics.bucket_size_bytes or 0) / _GB

        # Get dynamic pricing for S3 Standard storage
        standard_quote = self._get_s3_storage_pricing("standard", bucket_region)
        standard_price = standard_quote.price
        estimated_cost = size_gb * standard_price

        # Check for lifecycle policies; None when the lookup failed (e.g. AccessDenied)
        has_lifecycle_policy: bool | None = None
        try:
            s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            has_lifecycle_policy = True
        except Exception as error:
            if _error_code(error) == "NoSuchLifecycleConfiguration":
                has_lifecycle_policy = False
            else:
                logger.warning("Could not read lifecycle of bucket %s: %r", bucket_name, error)

        # Check for versioning
        has_versioning = False
        try:
            versioning_response = s3_client.get_bucket_versioning(Bucket=bucket_name)
            has_versioning = versioning_response.get("Status") == "Enabled"
        except Exception:
            pass  # Error getting versioning status

        # Data transfer analysis
        data_transfer_recommendations: list[RightSizingRecommendation] = []
        try:
            transfer_metrics = self._get_data_transfer_metrics(bucket_name, bucket_region)
            cloudfront_usage = self._check_cloudfront_usage(bucket_name)
            replication_config = self._check_replication_config(bucket_name, bucket_region)
            has_transfer_acceleration = self._check_transfer_acceleration(bucket_name)
            data_transfer_recommendations = self._generate_data_transfer_recommendations(
                bucket_name,
                bucket_region,
                transfer_metrics,
                cloudfront_usage,
                replication_config,
                has_transfer_acceleration,
            )
        except Exception as error:
            logger.warning("Error analyzing data transfer for bucket %s: %r", bucket_name, error)

        # Detect waste
        waste: WasteDetectionResult | None = None

        # Empty buckets: only on a measured object count of 0
        if metrics.number_of_objects == 0:
            waste = WasteDetectionResult(
                resource_id=bucket_name,
                resource_type="S3 Bucket",
                waste_type="unused",
                severity="low",
                estimated_monthly_cost=0,
                description="Empty S3 bucket with no objects",
                recommendation="Delete bucket if no longer needed",
                auto_remediable=False,
            )
        # Buckets with versioning but no lifecycle policy
        elif has_versioning and has_lifecycle_policy is False and size_gb > 10:
            waste = WasteDetectionResult(
                resource_id=bucket_name,
                resource_type="S3 Bucket",
                waste_type="unused",
                severity="medium",
                estimated_monthly_cost=estimated_cost * 0.3,  # Estimate 30% is old versions
                evidence="share",
                price_source=standard_quote.source,
                description="Versioning enabled without lifecycle policy to clean up old versions",
                recommendation="Add lifecycle policy to expire old versions after 30-90 days",
                auto_remediable=False,
            )

        # Generate recommendation
        recommendation: RightSizingRecommendation | None = None

        # Recommend lifecycle policy / Intelligent-Tiering for large buckets
        if has_lifecycle_policy is False and size_gb > 50:
            # S3 Intelligent-Tiering Frequent Access matches Standard; Infrequent Access matches
            # Standard-IA. Assume 50% of data transitions to the Infrequent Access tier.
            tier_quote = self._get_s3_storage_pricing("standardIA", bucket_region)
            ia_tier_price = tier_quote.price
            potential_savings = size_gb * (standard_price - ia_tier_price) * 0.5

            recommendation = RightSizingRecommendation(
                resource_id=bucket_name,
                resource_type="S3 Bucket",
                current_configuration="S3 Standard",
                recommended_configuration="S3 Intelligent-Tiering",
                estimated_monthly_savings=potential_savings,
                evidence="share",
                price_source=combined_source(standard_quote, tier_quote),
                confidence="medium",
                reasoning=(
                    f"Large bucket ({to_fixed(size_gb, 1)} GB) without lifecycle policy. Enable "
                    "Intelligent-Tiering to automatically move infrequently accessed data to "
                    "the Infrequent Access tier (estimated assuming 50% transitions)."
                ),
                metrics={"sizeGB": size_gb, "numberOfObjects": metrics.number_of_objects or 0},
            )
        # Recommend Standard-IA for infrequently accessed data: only on a measured low rate.
        elif (
            metrics.requests_per_day is not None and metrics.requests_per_day < 10
            and size_gb > 5
        ):
            tier_quote = self._get_s3_storage_pricing("standardIA", bucket_region)
            standard_ia_price = tier_quote.price
            savings_per_gb = standard_price - standard_ia_price
            potential_savings = size_gb * savings_per_gb

            recommendation = RightSizingRecommendation(
                resource_id=bucket_name,
                resource_type="S3 Bucket",
                current_configuration="S3 Standard",
                recommended_configuration="S3 Standard-IA",
                estimated_monthly_savings=potential_savings,
                price_source=combined_source(standard_quote, tier_quote),
                # Storage only: retrieval fees and the 30-day minimum are not priced.
                confidence="medium",
                reasoning=(
                    f"Low access frequency ({to_fixed(metrics.requests_per_day, 1)} requests/day). "
                    "Consider Standard-IA for "
                    f"{to_fixed(savings_per_gb / standard_price * 100, 0)}% storage cost "
                    "savings, before retrieval fees and the 30-day minimum storage charge."
                ),
                metrics={"requestsPerDay": metrics.requests_per_day, "sizeGB": size_gb},
            )

        return _BucketInfo(estimated_cost, waste, recommendation, data_transfer_recommendations)

    def _get_bucket_metrics(self, bucket_name: str, bucket_region: str) -> _BucketMetrics:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=7)
        ctx = current_scan_context()
        cw = (
            ctx.regional_client("cloudwatch")
            if bucket_region == ctx.region
            else ctx.global_client("cloudwatch", bucket_region)
        )

        try:
            # Get bucket size
            size_response = cw.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="BucketSizeBytes",
                Dimensions=[
                    {"Name": "BucketName", "Value": bucket_name},
                    {"Name": "StorageType", "Value": "StandardStorage"},
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,  # 1 day
                Statistics=["Average"],
            )
            size_datapoints = sorted(
                size_response.get("Datapoints") or [],
                key=lambda dp: dp.get("Timestamp") or datetime.min.replace(tzinfo=timezone.utc),
            )
            bucket_size_bytes = (
                (size_datapoints[-1].get("Average") or 0) if size_datapoints else None
            )

            # Get number of objects
            objects_response = cw.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="NumberOfObjects",
                Dimensions=[
                    {"Name": "BucketName", "Value": bucket_name},
                    {"Name": "StorageType", "Value": "AllStorageTypes"},
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Average"],
            )
            objects_datapoints = sorted(
                objects_response.get("Datapoints") or [],
                key=lambda dp: dp.get("Timestamp") or datetime.min.replace(tzinfo=timezone.utc),
            )
            number_of_objects = (
                (objects_datapoints[-1].get("Average") or 0) if objects_datapoints else None
            )

            # Get request metrics
            requests_response = cw.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="AllRequests",
                Dimensions=[
                    {"Name": "BucketName", "Value": bucket_name},
                    {"Name": "FilterId", "Value": _REQUEST_METRICS_FILTER_ID},
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Sum"],
            )
            requests_datapoints = requests_response.get("Datapoints") or []
            total_requests = sum(dp.get("Sum") or 0 for dp in requests_datapoints)
            # Per day over the whole window: a day without a datapoint had no requests.
            requests_per_day = total_requests / 7 if requests_datapoints else None

            return _BucketMetrics(bucket_size_bytes, number_of_objects, requests_per_day)
        except Exception as error:
            logger.warning("Could not fetch metrics for bucket %s: %r", bucket_name, error)
            return _BucketMetrics()

    def _get_data_transfer_metrics(self, bucket_name: str, bucket_region: str) -> _TransferMetrics:
        """Data transfer metrics for a bucket (BytesDownloaded and BytesUploaded)."""
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=30)  # Last 30 days
        ctx = current_scan_context()
        cw = (
            ctx.regional_client("cloudwatch")
            if bucket_region == ctx.region
            else ctx.global_client("cloudwatch", bucket_region)
        )

        try:
            # Get BytesDownloaded (egress)
            download_response = cw.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="BytesDownloaded",
                Dimensions=[{"Name": "BucketName", "Value": bucket_name}],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,  # 1 day
                Statistics=["Sum"],
            )
            download_datapoints = download_response.get("Datapoints") or []
            bytes_downloaded_total = sum(dp.get("Sum") or 0 for dp in download_datapoints)
            bytes_downloaded_per_day = bytes_downloaded_total / 30

            # Get BytesUploaded (ingress)
            upload_response = cw.get_metric_statistics(
                Namespace="AWS/S3",
                MetricName="BytesUploaded",
                Dimensions=[{"Name": "BucketName", "Value": bucket_name}],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Sum"],
            )
            upload_datapoints = upload_response.get("Datapoints") or []
            bytes_uploaded_total = sum(dp.get("Sum") or 0 for dp in upload_datapoints)
            bytes_uploaded_per_day = bytes_uploaded_total / 30

            return _TransferMetrics(
                bytes_downloaded_total,
                bytes_uploaded_total,
                bytes_downloaded_per_day,
                bytes_uploaded_per_day,
            )
        except Exception as error:
            logger.warning(
                "Could not fetch data transfer metrics for bucket %s: %r", bucket_name, error
            )
            return _TransferMetrics()

    def _distributions(self) -> list[tuple[str, list[str]]]:
        """Every distribution's id and origin domain names, listed once per run.

        A failed listing is logged once and read as no distributions.
        """
        if self._distribution_origins is not None:
            return self._distribution_origins
        origins: list[tuple[str, list[str]]] = []
        try:
            marker: str | None = None
            while True:
                params: dict[str, Any] = {"MaxItems": "100"}
                if marker:
                    params["Marker"] = marker
                response = cloudfront_client.list_distributions(**params)
                dist_list = response.get("DistributionList") or {}
                for dist in dist_list.get("Items") or []:
                    domains = [
                        origin.get("DomainName") or ""
                        for origin in (dist.get("Origins") or {}).get("Items") or []
                    ]
                    origins.append((dist.get("Id") or "", domains))
                marker = dist_list.get("NextMarker")
                if not marker:
                    break
        except Exception as error:
            logger.warning("Could not list CloudFront distributions: %r", error)
            origins = []
        self._distribution_origins = origins
        return origins

    def _check_cloudfront_usage(self, bucket_name: str) -> _CloudFrontUsage:
        """Check if bucket is used as a CloudFront origin."""
        # Match bucket name in S3 origin domain
        distributions = [
            dist_id
            for dist_id, domains in self._distributions()
            if any(bucket_name in domain for domain in domains)
        ]
        return _CloudFrontUsage(len(distributions) > 0, distributions)

    def _check_replication_config(
        self, bucket_name: str, source_region: str | None = None
    ) -> _ReplicationConfig:
        """Check bucket replication configuration."""
        try:
            response = s3_client.get_bucket_replication(Bucket=bucket_name)
            rules = (response.get("ReplicationConfiguration") or {}).get("Rules") or []
            if not rules:
                return _ReplicationConfig()

            destination_regions: list[str] = []
            is_cross_region = False

            if not source_region:
                try:
                    loc = s3_client.get_bucket_location(Bucket=bucket_name)
                    source_region = bucket_region_name(loc.get("LocationConstraint"))
                except Exception:
                    source_region = scan_region()

            for rule in rules:
                dest_bucket_arn = (rule.get("Destination") or {}).get("Bucket")
                if rule.get("Status") == "Enabled" and dest_bucket_arn:
                    match = _DEST_BUCKET_ARN.search(dest_bucket_arn)
                    if match:
                        dest_bucket_name = match.group(1)
                        try:
                            dest_loc = s3_client.get_bucket_location(Bucket=dest_bucket_name)
                            dest_region = bucket_region_name(dest_loc.get("LocationConstraint"))
                            if dest_region != source_region:
                                destination_regions.append(dest_region)
                                is_cross_region = True
                        except Exception:
                            destination_regions.append("unknown")
                            is_cross_region = True

            return _ReplicationConfig(True, is_cross_region, destination_regions)
        except Exception:
            # No replication configured or error
            return _ReplicationConfig()

    def _check_transfer_acceleration(self, bucket_name: str) -> bool:
        """Check if Transfer Acceleration is enabled."""
        try:
            response = s3_client.get_bucket_accelerate_configuration(Bucket=bucket_name)
            return bool(response.get("Status") == "Enabled")
        except Exception:
            # Not enabled or error
            return False

    def _generate_data_transfer_recommendations(
        self,
        bucket_name: str,
        bucket_region: str,
        transfer_metrics: _TransferMetrics,
        cloudfront_usage: _CloudFrontUsage,
        replication_config: _ReplicationConfig,
        has_transfer_acceleration: bool,
    ) -> list[RightSizingRecommendation]:
        """Data transfer recommendations based on the analysis."""
        recommendations: list[RightSizingRecommendation] = []

        # Convert bytes to GB
        monthly_downloaded_gb = (transfer_metrics.bytes_downloaded_per_day * 30) / _GB
        monthly_uploaded_gb = (transfer_metrics.bytes_uploaded_per_day * 30) / _GB

        # 1. CloudFront Integration Recommendation
        if (
            monthly_downloaded_gb >= DATA_TRANSFER_THRESHOLDS["highEgressGB"]
            and not cloudfront_usage.is_cloudfront_origin
        ):
            current_egress_cost = monthly_downloaded_gb * S3_DATA_TRANSFER_PRICING["internetEgress"]
            cloudfront_cost = monthly_downloaded_gb * S3_DATA_TRANSFER_PRICING["cloudFrontEgress"]
            savings = current_egress_cost - cloudfront_cost

            recommendations.append(
                RightSizingRecommendation(
                    resource_id=bucket_name,
                    resource_type="S3 Bucket - Data Transfer",
                    current_configuration=(
                        f"Direct S3 egress: {to_fixed(monthly_downloaded_gb, 1)} GB/month"
                    ),
                    recommended_configuration="Use CloudFront distribution",
                    estimated_monthly_savings=savings,
                    price_source="legacy-table",
                    confidence="high",
                    reasoning=(
                        f"High egress traffic detected ({to_fixed(monthly_downloaded_gb, 1)} "
                        f"GB/month, ~${to_fixed(current_egress_cost, 2)}). Use CloudFront to "
                        "reduce costs—S3 to CloudFront transfer is free, and CloudFront "
                        f"egress is cheaper. Estimated savings: ${to_fixed(savings, 2)}/month."
                    ),
                    metrics={
                        "downloadedGB": monthly_downloaded_gb,
                        "currentEgressCost": current_egress_cost,
                        "cloudFrontCost": cloudfront_cost,
                    },
                )
            )

        # 2. Transfer Acceleration Recommendation
        if (
            monthly_uploaded_gb >= DATA_TRANSFER_THRESHOLDS["highUploadGB"]
            and not has_transfer_acceleration
        ):
            recommendations.append(
                RightSizingRecommendation(
                    resource_id=bucket_name,
                    resource_type="S3 Bucket - Data Transfer",
                    current_configuration=(
                        f"Standard uploads: {to_fixed(monthly_uploaded_gb, 1)} GB/month"
                    ),
                    recommended_configuration="Enable S3 Transfer Acceleration",
                    estimated_monthly_savings=0,  # Performance benefit, not direct cost savings
                    confidence="medium",
                    reasoning=(
                        f"High upload volume detected ({to_fixed(monthly_uploaded_gb, 1)} "
                        "GB/month). Enable Transfer Acceleration for faster uploads from distant "
                        "locations. Note: Adds $0.04-0.08/GB but improves performance and "
                        "reliability."
                    ),
                    metrics={"uploadedGB": monthly_uploaded_gb},
                )
            )

        # 3. Cross-Region Replication Cost Awareness (replicated volume scales with uploads, not downloads)
        if replication_config.has_replication and replication_config.is_cross_region:
            estimated_replication_cost = (
                monthly_uploaded_gb * S3_DATA_TRANSFER_PRICING["crossRegionTransfer"]
            )

            if estimated_replication_cost > 10:  # Only flag if significant cost
                recommendations.append(
                    RightSizingRecommendation(
                        resource_id=bucket_name,
                        resource_type="S3 Bucket - Data Transfer",
                        current_configuration="Cross-region replication enabled",
                        recommended_configuration="Review replication necessity",
                        # Assume 50% could be optimized
                        estimated_monthly_savings=estimated_replication_cost * 0.5,
                        evidence="share",
                        price_source="legacy-table",
                        confidence="medium",
                        reasoning=(
                            "Cross-region replication is expensive (~$0.02/GB). Estimated "
                            f"replication cost: ${to_fixed(estimated_replication_cost, 2)}/month. "
                            "Consider same-region replication, evaluate if all replicas are "
                            "necessary, or use S3 Batch Replication for one-time copies."
                        ),
                        metrics={
                            "estimatedReplicationCost": estimated_replication_cost,
                            "isCrossRegion": 1 if replication_config.is_cross_region else 0,
                        },
                    )
                )

        # 4. Egress Pattern Optimization (general recommendation for high egress)
        if (
            monthly_downloaded_gb >= DATA_TRANSFER_THRESHOLDS["highEgressGB"]
            and cloudfront_usage.is_cloudfront_origin
        ):
            # Already using CloudFront, but still high egress - suggest reviewing access patterns
            egress_cost = monthly_downloaded_gb * S3_DATA_TRANSFER_PRICING["cloudFrontEgress"]

            recommendations.append(
                RightSizingRecommendation(
                    resource_id=bucket_name,
                    resource_type="S3 Bucket - Data Transfer",
                    current_configuration=(
                        f"CloudFront-fronted, {to_fixed(monthly_downloaded_gb, 1)} GB/month egress"
                    ),
                    recommended_configuration="Optimize caching and access patterns",
                    estimated_monthly_savings=egress_cost * 0.2,  # Assume 20% reduction possible
                    evidence="share",
                    price_source="legacy-table",
                    confidence="low",
                    reasoning=(
                        f"High data egress detected ({to_fixed(monthly_downloaded_gb, 1)} "
                        f"GB/month, ~${to_fixed(egress_cost, 2)}). Already using CloudFront. "
                        "Consider: increasing CloudFront cache TTL, optimizing object sizes, "
                        "implementing compression, or reviewing access patterns."
                    ),
                    metrics={
                        "downloadedGB": monthly_downloaded_gb,
                        "egressCost": egress_cost,
                        "hasCloudFront": 1,
                    },
                )
            )

        return recommendations
