"""AWS CodeBuild Analyzer.

Analyzes CodeBuild projects for cache, compute size and staleness.
"""

from __future__ import annotations

import logging
import math
import time
from datetime import datetime, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("codebuild")

# The TypeScript threshold config has no override source, so its defaults always apply.
CACHE_RETENTION_DAYS_THRESHOLD = 7
LARGE_CACHE_THRESHOLD_GB = 10


def _iso(when: datetime) -> str:
    """Date.prototype.toISOString: UTC with milliseconds. A naive datetime is local time."""
    utc = when.astimezone(timezone.utc)
    return f"{utc:%Y-%m-%dT%H:%M:%S}.{utc.microsecond // 1000:03d}Z"


def _get_all_projects() -> list[dict[str, Any]]:
    projects: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.list_projects(nextToken=next_token) if next_token else client.list_projects()
            )
            names = response.get("projects") or []
            if len(names) == 0:
                break
            batch = client.batch_get_projects(names=names)
            for p in batch.get("projects") or []:
                if p.get("arn"):
                    projects.append(p)
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("CodeBuild ListProjects failed")
        raise
    return projects


def analyze_codebuild() -> list[OptimizationRecommendation]:
    logger.info("Starting CodeBuild analysis")
    try:
        projects = _get_all_projects()
        recommendations: list[OptimizationRecommendation] = []

        for project in projects:
            name, arn = project.get("name"), project.get("arn")
            if not name or not arn:
                continue
            project_recs: list[OptimizationRecommendation] = []

            cache = project.get("cache") or {}
            if cache.get("type") == "LOCAL":
                modes = cache.get("modes") or []
                if "LOCAL_CUSTOM_CACHE" in modes or "LOCAL_SOURCE_CACHE" in modes:
                    cache_location = cache.get("location")
                    if cache_location and "cache" in cache_location:
                        project_recs.append(
                            OptimizationRecommendation(
                                resource_id=arn,
                                resource_type="CODEBUILD",
                                action_type="MODIFY",
                                estimated_monthly_savings=5,
                                confidence="LOW",
                                reasoning=(
                                    f'CodeBuild project "{name}" uses local cache. Consider cache '
                                    "retention policies to avoid unnecessary storage costs."
                                ),
                                auto_executable=False,
                                current_configuration={"cacheType": "LOCAL", "modes": modes},
                                recommended_configuration={
                                    "setCacheRetention": CACHE_RETENTION_DAYS_THRESHOLD
                                },
                                tags={},
                            )
                        )

            compute_type = (project.get("environment") or {}).get("computeType")
            if compute_type and compute_type.startswith("BUILD_GENERAL1_LARGE"):
                project_recs.append(
                    OptimizationRecommendation(
                        resource_id=arn,
                        resource_type="CODEBUILD",
                        action_type="RESIZE",
                        estimated_monthly_savings=15,
                        confidence="MEDIUM",
                        reasoning=(
                            f'CodeBuild project "{name}" uses large compute ({compute_type}). '
                            "Consider BUILD_GENERAL1_MEDIUM for non-critical builds."
                        ),
                        auto_executable=False,
                        current_configuration={"computeType": compute_type},
                        recommended_configuration={"computeType": "BUILD_GENERAL1_MEDIUM"},
                        tags={},
                    )
                )

            last_modified = project.get("lastModified")
            if isinstance(last_modified, datetime):
                days_since_mod = (time.time() - last_modified.timestamp()) / (24 * 60 * 60)
                if days_since_mod > 90:
                    project_recs.append(
                        OptimizationRecommendation(
                            resource_id=arn,
                            resource_type="CODEBUILD",
                            action_type="MODIFY",
                            estimated_monthly_savings=0,
                            confidence="LOW",
                            reasoning=(
                                f'CodeBuild project "{name}" has not been modified in '
                                f"{math.floor(days_since_mod)} days. Review if still needed."
                            ),
                            auto_executable=False,
                            current_configuration={"lastModified": _iso(last_modified)},
                            recommended_configuration={"action": "Review or archive"},
                            tags={},
                        )
                    )

            recommendations.extend(project_recs)

        logger.info("CodeBuild analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("CodeBuild analysis failed")
        return []
