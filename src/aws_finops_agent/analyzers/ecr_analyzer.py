"""ECR Analyzer.

Analyzes Amazon ECR repositories for cost optimization opportunities:
- Unused repositories (no images, or no push and no pull within the stale window)
- Repositories without a lifecycle policy that hold stale images

Sizes come from `imageSizeInBytes` in DescribeImages, and pulls from `lastRecordedPullTime`.
Images that share layers are stored once, so a summed size is an upper bound: those savings
are graded share.
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.config import get_config
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

ecr_client = regional_client("ecr")

_INT_PREFIX = re.compile(r"[+-]?\d+")
_DAY_SECONDS = 60 * 60 * 24
_GB = 1024 * 1024 * 1024
STORAGE_PER_GB_MONTH = 0.10  # ECR list price per GB-month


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


def _has_lifecycle_policy(repository_name: str) -> bool | None:
    """Whether the repository has a lifecycle policy; None when the lookup failed."""
    try:
        ecr_client.get_lifecycle_policy(repositoryName=repository_name)
        return True
    except Exception as error:
        code = (getattr(error, "response", None) or {}).get("Error", {}).get("Code")
        if code == "LifecyclePolicyNotFoundException":
            return False
        logger.warning("Could not read the ECR lifecycle policy of %s: %r", repository_name, error)
        return None


def _last_used(image: dict[str, Any]) -> datetime | None:
    """The image's latest push or recorded pull."""
    times = [t for t in (image.get("imagePushedAt"), image.get("lastRecordedPullTime")) if t]
    return max(times) if times else None


def _size_gb(images: list[dict[str, Any]]) -> float:
    return sum(img.get("imageSizeInBytes") or 0 for img in images) / _GB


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
    used = [t for t in (_last_used(img) for img in images) if t]
    last_used_days = _days_ago(now, max(used))
    pulls = [img["lastRecordedPullTime"] for img in images if img.get("lastRecordedPullTime")]
    last_pull_days = _days_ago(now, max(pulls)) if pulls else None

    size_gb = _size_gb(images)

    def configuration(size: float) -> dict[str, Any]:
        return {
            "repositoryName": repository_name,
            "imageCount": len(images),
            "lastImagePushedDaysAgo": diff_days_newest,
            "oldestImagePushedDaysAgo": diff_days_oldest,
            "lastImagePulledDaysAgo": last_pull_days,
            "sizeGB": float(to_fixed(size, 2)),
        }

    # Unused repository: no push and no recorded pull within the stale window
    if last_used_days >= stale_days:
        pull_text = (
            f"last pulled {last_pull_days} days ago" if last_pull_days is not None
            else "no recorded pulls"
        )
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="ECR",
                current_configuration=configuration(size_gb),
                recommended_configuration={
                    "action": "Delete repository or prune all images",
                    "targetRetentionDays": stale_days,
                },
                estimated_monthly_savings=size_gb * STORAGE_PER_GB_MONTH,
                evidence="share",  # summed image sizes: shared layers are counted twice
                confidence="MEDIUM",
                action_type="TERMINATE",
                reasoning=(
                    f'ECR repository "{repository_name}" has no new images in {diff_days_newest} '
                    f"days ({pull_text}) and {len(images)} total images. Consider deleting or "
                    "cleaning up to reduce storage and scanning costs."
                ),
                auto_executable=False,
                tags={},
            )
        )
        return recommendations

    # Active repository with images neither pushed nor pulled in the window
    stale = [
        img for img in images
        if (t := _last_used(img)) is not None and _days_ago(now, t) >= stale_days
    ]
    if not stale or _has_lifecycle_policy(repository_name) is not False:
        return recommendations  # nothing stale, a policy exists, or the policy is unknown
    stale_gb = _size_gb(stale)
    recommendations.append(
        OptimizationRecommendation(
            resource_id=resource_id,
            resource_type="ECR",
            current_configuration={**configuration(size_gb), "staleImageCount": len(stale)},
            recommended_configuration={
                "action": "Enable ECR lifecycle policy",
                "policyExample": (
                    f"Expire images older than {stale_days} days or keep last N images per tag"
                ),
                "staleSizeGB": float(to_fixed(stale_gb, 2)),
            },
            estimated_monthly_savings=stale_gb * STORAGE_PER_GB_MONTH,
            evidence="share",  # summed image sizes: shared layers are counted twice
            confidence="MEDIUM",
            action_type="MODIFY",
            reasoning=(
                f'ECR repository "{repository_name}" has no lifecycle policy and {len(stale)} '
                f"image(s) neither pushed nor pulled in {stale_days} days. Configure an ECR "
                "lifecycle policy to automatically clean up stale images and reduce storage "
                "costs."
            ),
            auto_executable=False,
            tags={},
        )
    )
    return recommendations
