"""Macie Analyzer.

Analyzes Amazon Macie for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import parse_float, to_fixed

logger = logging.getLogger(__name__)

macie_client = regional_client("macie2")


def _error_name(error: Exception) -> str | None:
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        return str(code) if code is not None else None
    return None


@dataclass
class MacieSessionStatus:
    enabled: bool
    status: str
    finding_publishing_frequency: str


@dataclass
class JobDetails:
    name: str
    job_type: str
    job_status: str | None
    s3_bucket_count: int
    sampling_percentage: float
    schedule_frequency: str
    last_run_time: datetime | None
    created_at: datetime | None


def analyze_macie() -> list[OptimizationRecommendation]:
    logger.info("Starting Macie analysis...")
    try:
        recommendations: list[OptimizationRecommendation] = []

        # Check if Macie is enabled
        session_status = _get_macie_session_status()
        if not session_status.enabled:
            logger.info("Macie is not enabled in this account/region")
            return recommendations

        # Get usage totals and classification jobs
        usage_totals = _get_usage_totals()
        classification_jobs = _get_classification_jobs()
        logger.info("Found %d classification jobs", len(classification_jobs))

        # Analyze overall Macie usage
        recommendations.extend(_analyze_usage(usage_totals))

        # Analyze classification jobs
        for job in classification_jobs:
            try:
                job_details = _get_job_details(job.get("jobId"))
                recommendations.extend(_analyze_classification_job(job, job_details))
            except Exception:
                logger.exception("Error analyzing Macie job %s", job.get("jobId"))

        # Analyze S3 bucket coverage
        recommendations.extend(_analyze_s3_coverage())

        logger.info("Generated %d Macie recommendations", len(recommendations))
        return recommendations
    except Exception as error:
        # Macie might not be available in all regions or accounts
        if _error_name(error) in ("AccessDeniedException", "Macie2Exception"):
            logger.info("Macie is not enabled or accessible in this account/region")
            return []
        logger.exception("Macie analysis failed")
        return []


def _get_macie_session_status() -> MacieSessionStatus:
    try:
        response = macie_client.get_macie_session()
        return MacieSessionStatus(
            enabled=response.get("status") == "ENABLED",
            status=response.get("status") or "UNKNOWN",
            finding_publishing_frequency=(
                response.get("findingPublishingFrequency") or "FIFTEEN_MINUTES"
            ),
        )
    except Exception as error:
        if _error_name(error) == "AccessDeniedException":
            return MacieSessionStatus(False, "NOT_ENABLED", "")
        raise


def _get_usage_totals() -> list[dict[str, Any]]:
    try:
        return list(macie_client.get_usage_totals().get("usageTotals") or [])
    except Exception:
        logger.warning("Could not get Macie usage totals")
        return []


def _get_classification_jobs() -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"maxResults": 50}
            if next_token:
                params["nextToken"] = next_token
            response = macie_client.list_classification_jobs(**params)
            jobs.extend(response.get("items") or [])
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Error listing Macie classification jobs")
    return jobs


def _get_job_details(job_id: str | None) -> JobDetails | None:
    try:
        response = macie_client.describe_classification_job(jobId=job_id)
        bucket_definitions = (response.get("s3JobDefinition") or {}).get("bucketDefinitions") or []
        bucket_count = sum(len(d.get("buckets") or []) for d in bucket_definitions)
        # A schedule member is an empty structure when set, which is truthy in JavaScript.
        schedule = response.get("scheduleFrequency") or {}
        if schedule.get("dailySchedule") is not None:
            frequency = "DAILY"
        elif schedule.get("weeklySchedule") is not None:
            frequency = "WEEKLY"
        elif schedule.get("monthlySchedule") is not None:
            frequency = "MONTHLY"
        else:
            frequency = "ONE_TIME"
        return JobDetails(
            name=response.get("name") or job_id or "",
            job_type=response.get("jobType") or "UNKNOWN",
            job_status=response.get("jobStatus"),
            s3_bucket_count=bucket_count,
            sampling_percentage=response.get("samplingPercentage") or 100,
            schedule_frequency=frequency,
            last_run_time=response.get("lastRunTime"),
            created_at=response.get("createdAt"),
        )
    except Exception:
        logger.warning("Could not get Macie job details for %s", job_id)
        return None


def _analyze_usage(usage_totals: list[dict[str, Any]]) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []

    # Calculate total costs from usage
    total_cost: float = 0
    sensitive_data_discovery_cost: float = 0

    for usage in usage_totals:
        estimated = usage.get("estimatedCost")
        amount = parse_float(estimated) if estimated else 0
        total_cost += amount
        if usage.get("type") == "SENSITIVE_DATA_DISCOVERY":
            sensitive_data_discovery_cost = amount
        elif usage.get("type") == "AUTOMATED_SENSITIVE_DATA_DISCOVERY":
            sensitive_data_discovery_cost += amount

    # High overall Macie costs
    if total_cost > 100:
        recommendations.append(
            OptimizationRecommendation(
                resource_id="Amazon Macie",
                resource_type="MACIE",
                action_type="MODIFY",
                estimated_monthly_savings=total_cost * 0.2,  # Assume 20% optimization potential
                confidence="MEDIUM",
                reasoning=(
                    f"Macie estimated cost is ${to_fixed(total_cost, 2)}/month. Review scanning "
                    "scope and frequency to optimize costs."
                ),
                auto_executable=False,
                current_configuration={
                    "estimatedMonthlyCost": total_cost,
                    "sensitiveDataDiscoveryCost": sensitive_data_discovery_cost,
                },
                recommended_configuration={"action": "Review scanning scope and frequency"},
                tags={},
            )
        )

    # High sensitive data discovery costs
    if sensitive_data_discovery_cost > 200:
        recommendations.append(
            OptimizationRecommendation(
                resource_id="Amazon Macie - Sensitive Data Discovery",
                resource_type="MACIE",
                action_type="MODIFY",
                estimated_monthly_savings=sensitive_data_discovery_cost * 0.3,
                confidence="MEDIUM",
                reasoning=(
                    "Macie Sensitive Data Discovery is costing "
                    f"${to_fixed(sensitive_data_discovery_cost, 2)}/month. Consider using "
                    "sampling instead of full scans, or reducing scan frequency."
                ),
                auto_executable=False,
                current_configuration={
                    "sensitiveDataDiscoveryCost": sensitive_data_discovery_cost
                },
                recommended_configuration={"action": "Enable sampling or reduce frequency"},
                tags={},
            )
        )

    return recommendations


def _analyze_classification_job(
    job: dict[str, Any], details: JobDetails | None
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    job_id = job.get("jobId")
    if not job_id:
        return recommendations

    job_name = (details.name if details else None) or job_id

    # Check for paused or cancelled jobs that might still have costs
    if job.get("jobStatus") == "PAUSED":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=job_id,
                resource_type="MACIE",
                action_type="TERMINATE",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f'Macie classification job "{job_name}" is paused. Consider deleting if no '
                    "longer needed."
                ),
                auto_executable=False,
                current_configuration={
                    "status": "PAUSED",
                    "jobType": details.job_type if details else None,
                },
                recommended_configuration={"action": "Delete if not needed"},
                tags={},
            )
        )

    if not details:
        return recommendations

    # Check for jobs scanning many buckets
    if details.s3_bucket_count > 20:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=job_id,
                resource_type="MACIE",
                action_type="MODIFY",
                estimated_monthly_savings=details.s3_bucket_count * 0.5,  # Rough estimate
                confidence="LOW",
                reasoning=(
                    f'Macie job "{job_name}" scans {details.s3_bucket_count} S3 buckets. '
                    "Consider limiting scope to critical buckets only."
                ),
                auto_executable=False,
                current_configuration={
                    "bucketCount": details.s3_bucket_count,
                    "jobType": details.job_type,
                },
                recommended_configuration={"action": "Limit scope to critical buckets"},
                tags={},
            )
        )

    # Check for full scans (no sampling)
    if details.sampling_percentage == 100 and details.schedule_frequency != "ONE_TIME":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=job_id,
                resource_type="MACIE",
                action_type="MODIFY",
                estimated_monthly_savings=50,  # Approximate savings from sampling
                confidence="MEDIUM",
                reasoning=(
                    f'Macie job "{job_name}" scans 100% of objects on a '
                    f"{details.schedule_frequency.lower()} schedule. Consider using sampling "
                    "(e.g., 10-20%) to reduce costs."
                ),
                auto_executable=False,
                current_configuration={
                    "samplingPercentage": 100,
                    "scheduleFrequency": details.schedule_frequency,
                },
                recommended_configuration={"samplingPercentage": 20},
                tags={},
            )
        )

    # Check for daily scheduled jobs
    if details.schedule_frequency == "DAILY":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=job_id,
                resource_type="MACIE",
                action_type="MODIFY",
                estimated_monthly_savings=30,  # Approximate savings from reducing frequency
                confidence="LOW",
                reasoning=(
                    f'Macie job "{job_name}" runs daily. Consider weekly or monthly scans unless '
                    "daily detection is required."
                ),
                auto_executable=False,
                current_configuration={"scheduleFrequency": "DAILY"},
                recommended_configuration={"scheduleFrequency": "WEEKLY"},
                tags={},
            )
        )

    # Check for old jobs that haven't run recently
    if details.last_run_time and details.job_status == "RUNNING":
        days_since_last_run = math.floor(
            (time.time() - details.last_run_time.timestamp()) / (60 * 60 * 24)
        )
        if days_since_last_run > 30:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=job_id,
                    resource_type="MACIE",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f'Macie job "{job_name}" hasn\'t run in {days_since_last_run} days. '
                        "Review if the job is still needed or misconfigured."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "lastRunDaysAgo": days_since_last_run,
                        "status": details.job_status,
                    },
                    recommended_configuration={"action": "Review job configuration"},
                    tags={},
                )
            )

    return recommendations


def _analyze_s3_coverage() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    try:
        # Get list of S3 buckets being monitored by Macie
        buckets: list[dict[str, Any]] = []
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {"maxResults": 100}
            if next_token:
                params["nextToken"] = next_token
            response = macie_client.describe_buckets(**params)
            buckets.extend(response.get("buckets") or [])
            next_token = response.get("nextToken")
            if not next_token:
                break
        bucket_count = len(buckets)

        # High number of buckets being monitored
        if bucket_count > 50:
            # Macie charges per GB scanned, more buckets = more cost
            recommendations.append(
                OptimizationRecommendation(
                    resource_id="Amazon Macie - S3 Coverage",
                    resource_type="MACIE",
                    action_type="MODIFY",
                    estimated_monthly_savings=bucket_count * 0.5,  # Rough estimate
                    confidence="LOW",
                    reasoning=(
                        f"Macie is monitoring {bucket_count} S3 buckets. Consider reducing scope "
                        "to buckets with sensitive data only."
                    ),
                    auto_executable=False,
                    current_configuration={"monitoredBucketCount": bucket_count},
                    recommended_configuration={"action": "Limit to sensitive data buckets"},
                    tags={},
                )
            )
    except Exception:
        logger.warning("Could not analyze Macie S3 coverage")
    return recommendations
