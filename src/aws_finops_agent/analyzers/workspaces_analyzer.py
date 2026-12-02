"""Amazon WorkSpaces Analyzer.

Analyzes WorkSpaces for idle, stopped, and over-provisioned desktops.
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

client = regional_client("workspaces")

# The TypeScript threshold config has no override source, so its defaults always apply.
IDLE_DAYS_THRESHOLD = 30


def _iso(when: datetime) -> str:
    """Date.prototype.toISOString: UTC with milliseconds. A naive datetime is local time."""
    utc = when.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def _get_all_workspaces() -> list[dict[str, Any]]:
    workspaces: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.describe_workspaces(NextToken=next_token)
                if next_token
                else client.describe_workspaces()
            )
            for ws in response.get("Workspaces") or []:
                if ws.get("WorkspaceId") and ws.get("DirectoryId"):
                    workspaces.append(ws)
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("WorkSpaces DescribeWorkspaces failed")
        raise
    return workspaces


def analyze_workspaces() -> list[OptimizationRecommendation]:
    logger.info("Starting WorkSpaces analysis")
    try:
        workspaces = _get_all_workspaces()
        recommendations: list[OptimizationRecommendation] = []

        for ws in workspaces:
            workspace_id = ws.get("WorkspaceId")
            if not workspace_id:
                continue
            state = ws.get("State")
            recs: list[OptimizationRecommendation] = []

            if state in ("STOPPED", "STOPPING"):
                recs.append(
                    OptimizationRecommendation(
                        resource_id=workspace_id,
                        resource_type="WORKSPACES",
                        action_type="MODIFY",
                        estimated_monthly_savings=0,
                        confidence="LOW",
                        reasoning=(
                            f"WorkSpace {workspace_id} is {state}. Consider terminating if "
                            "permanently unused."
                        ),
                        auto_executable=False,
                        current_configuration={"state": state},
                        recommended_configuration={"action": "Review and terminate if unused"},
                        tags={},
                    )
                )

            ws_props = ws.get("WorkspaceProperties")
            # As in the TypeScript: RunningMode lives under WorkspaceProperties and
            # DescribeWorkspaces has no LastUserActivityTimestamp, so both read nothing.
            running_mode = ws.get("RunningMode")
            last_user_activity = ws.get("LastUserActivityTimestamp")
            compute_type = (ws_props or {}).get("ComputeTypeName")

            if running_mode == "ALWAYS_ON" and compute_type and "PERFORMANCE" in compute_type:
                recs.append(
                    OptimizationRecommendation(
                        resource_id=workspace_id,
                        resource_type="WORKSPACES",
                        action_type="RESIZE",
                        estimated_monthly_savings=20,
                        confidence="MEDIUM",
                        reasoning=(
                            f"WorkSpace {workspace_id} uses performance bundle (ALWAYS_ON). "
                            "Consider VALUE or STANDARD for non-power users."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "runningMode": running_mode,
                            "computeType": compute_type,
                        },
                        recommended_configuration={"computeType": "VALUE"},
                        tags={},
                    )
                )

            if last_user_activity:
                last_activity = (
                    last_user_activity
                    if isinstance(last_user_activity, datetime)
                    else datetime.fromisoformat(str(last_user_activity))
                )
                days_idle = (time.time() - last_activity.timestamp()) / (24 * 60 * 60)
                if days_idle > IDLE_DAYS_THRESHOLD and state == "AVAILABLE":
                    recs.append(
                        OptimizationRecommendation(
                            resource_id=workspace_id,
                            resource_type="WORKSPACES",
                            action_type="MODIFY",
                            estimated_monthly_savings=30,
                            confidence="MEDIUM",
                            reasoning=(
                                f"WorkSpace {workspace_id} has no user activity for "
                                f"{math.floor(days_idle)} days. Consider terminating or "
                                "switching to AUTO_STOP."
                            ),
                            auto_executable=False,
                            current_configuration={
                                "lastUserActivity": _iso(last_activity),
                                "state": state,
                            },
                            recommended_configuration={
                                "action": "Switch to AUTO_STOP or terminate"
                            },
                            tags={},
                        )
                    )

            recommendations.extend(recs)

        logger.info("WorkSpaces analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("WorkSpaces analysis failed")
        return []
