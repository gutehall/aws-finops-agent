"""ECR Analyzer.

Analyzes Amazon ECR repositories for cost optimization opportunities:
- Unused repositories (no images or very old images)
- Repositories with stale images that should be cleaned up
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.config import get_config
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

ecr_client = regional_client("ecr")
cloudwatch_client = regional_client("cloudwatch")

_INT_PREFIX = re.compile(r"[+-]?\d+")
_DAY_SECONDS = 60 * 60 * 24


def _stale_days() -> int:
    """`parseInt(ECR_STALE_IMAGE_DAYS, 10) || 90`."""
    value = get_config("ECR_STALE_IMAGE_DAYS")
    if not value:
        return 90
    match = _INT_PREFIX.match(value.lstrip())
    return (int(match.group(0)) if match else 0) or 90


def analyze_ecr_repositories() -> list[OptimizationRecommendation]:
    logger.info("Starting ECR repositories analysis...")
    recommendations: list[OptimizationRecommendation] = []
    try:
        repositories = _get_all_ecr_repositories()
        logger.info("Found %d ECR repositories", len(repositories))
        stale_days = _stale_days()
        for repo in repositories:
            name = repo.get("repositoryName")
            if not name:
                continue
            try:
                images = _get_repository_images(name)
                recommendations.extend(_analyze_repository(repo, images, stale_days))
            except Exception:
                logger.exception("Error analyzing ECR repository %s", name)
    except Exception:
        logger.exception("ECR analysis failed")

    logger.info("Generated %d ECR recommendations", len(recommendations))
    return recommendations


def _get_all_ecr_repositories() -> list[dict[str, Any]]:
    repositories: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"maxResults": 100}
        if next_token:
            params["nextToken"] = next_token
        response = ecr_client.describe_repositories(**params)
        repositories.extend(response.get("repositories") or [])
        next_token = response.get("nextToken")
        if not next_token:
            break
    return repositories


def _get_repository_images(repository_name: str) -> list[dict[str, Any]]:
    images: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"repositoryName": repository_name, "maxResults": 100}
        if next_token:
            params["nextToken"] = next_token
        response = ecr_client.describe_images(**params)
        images.extend(response.get("imageDetails") or [])
        next_token = response.get("nextToken")
        if not next_token:
            break
    return images


def _days_ago(now: datetime, then: datetime) -> int:
    return math.floor((now - then).total_seconds() / _DAY_SECONDS)


def _analyze_repository(
    repo: dict[str, Any], images: list[dict[str, Any]], stale_days: int
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    repository_name: str = repo["repositoryName"]
    resource_id: str = repo.get("repositoryArn") or repository_name

    # No images at all: consider deleting repository
    if not images:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="ECR",
                current_configuration={"repositoryName": repository_name, "imageCount": 0},
                recommended_configuration={"action": "Delete unused repository"},
                estimated_monthly_savings=1,  # small but non-zero to surface
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning=(
                    f'ECR repository "{repository_name}" has no images. Consider deleting to '
                    "simplify your registry."
                ),
                auto_executable=False,
                tags={},
            )
        )
        return recommendations

    # Find newest and oldest image push times
    push_dates: list[datetime] = [img["imagePushedAt"] for img in images if img.get("imagePushedAt")]
    if not push_dates:
        return recommendations

    now = datetime.now(timezone.utc)
    diff_days_newest = _days_ago(now, max(push_dates))
    diff_days_oldest = _days_ago(now, min(push_dates))

    # Estimate storage size from CloudWatch metrics (optional, best-effort)
    size_gb = _get_estimated_repository_size(repository_name) / (1024 * 1024 * 1024)
    size_config = float(to_fixed(size_gb, 2)) if math.isfinite(size_gb) else None

    # Unused / very stale repository
    if diff_days_newest >= stale_days:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="ECR",
                current_configuration={
                    "repositoryName": repository_name,
                    "imageCount": len(images),
                    "lastImagePushedDaysAgo": diff_days_newest,
                    "oldestImagePushedDaysAgo": diff_days_oldest,
                    "sizeGB": size_config,
                },
                recommended_configuration={
                    "action": "Delete repository or prune all images",
                    "targetRetentionDays": stale_days,
                },
                estimated_monthly_savings=max(size_gb * 0.10, 1),  # ~$0.10/GB-month ballpark
                confidence="MEDIUM",
                action_type="TERMINATE",
                reasoning=(
                    f'ECR repository "{repository_name}" has no new images in {diff_days_newest} '
                    f"days and {len(images)} total images. Consider deleting or cleaning up to "
                    "reduce storage and scanning costs."
                ),
                auto_executable=False,
                tags={},
            )
        )
    elif diff_days_oldest >= stale_days:
        # Repository is active, but contains very old images: suggest lifecycle policy
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="ECR",
                current_configuration={
                    "repositoryName": repository_name,
                    "imageCount": len(images),
                    "lastImagePushedDaysAgo": diff_days_newest,
                    "oldestImagePushedDaysAgo": diff_days_oldest,
                    "sizeGB": size_config,
                },
                recommended_configuration={
                    "action": "Enable ECR lifecycle policy",
                    "policyExample": (
                        f"Expire images older than {stale_days} days or keep last N images per tag"
                    ),
                },
                estimated_monthly_savings=max(size_gb * 0.05, 1),
                confidence="MEDIUM",
                action_type="MODIFY",
                reasoning=(
                    f'ECR repository "{repository_name}" has images older than {stale_days} '
                    "days. Configure an ECR lifecycle policy to automatically clean up stale "
                    "images and reduce storage costs."
                ),
                auto_executable=False,
                tags={},
            )
        )

    return recommendations


def _get_estimated_repository_size(repository_name: str) -> float:
    try:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=7)
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/ECR",
            MetricName="StorageSizeBytes",
            Dimensions=[{"Name": "RepositoryName", "Value": repository_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,
            Statistics=["Average"],
        )
        datapoints = sorted(
            response.get("Datapoints") or [],
            key=lambda dp: dp.get("Timestamp") or datetime.min.replace(tzinfo=timezone.utc),
        )
        if not datapoints:
            return 0
        # Use the newest datapoint as the current size
        return float(datapoints[-1].get("Average") or 0)
    except Exception:
        logger.warning("Could not fetch ECR StorageSizeBytes metrics for %s", repository_name)
        return 0
