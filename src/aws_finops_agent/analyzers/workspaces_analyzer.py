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


def _get_last_connections(workspace_ids: list[str]) -> dict[str, datetime]:
    """LastKnownUserConnectionTimestamp per WorkSpace (DescribeWorkspaces has no activity
    field). A failed lookup or a WorkSpace never connected to is left out: unknown, not idle."""
    out: dict[str, datetime] = {}
    try:
        for start in range(0, len(workspace_ids), 25):  # at most 25 ids per request
            batch = workspace_ids[start : start + 25]
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {"WorkspaceIds": batch}
                if next_token:
                    params["NextToken"] = next_token
                response = client.describe_workspaces_connection_status(**params)
                for status in response.get("WorkspacesConnectionStatus") or []:
                    when = status.get("LastKnownUserConnectionTimestamp")
                    if status.get("WorkspaceId") and isinstance(when, datetime):
                        out[status["WorkspaceId"]] = when
                next_token = response.get("NextToken")
                if not next_token:
                    break
    except Exception as error:
        logger.warning("WorkSpaces connection status unavailable: %r", error)
        return {}
    return out


def analyze_workspaces() -> list[OptimizationRecommendation]:
    logger.info("Starting WorkSpaces analysis")
    workspaces = _get_all_workspaces()
    recommendations: list[OptimizationRecommendation] = []
    last_connections = _get_last_connections(
        [ws["WorkspaceId"] for ws in workspaces if ws.get("State") == "AVAILABLE"]
    )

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

        ws_props = ws.get("WorkspaceProperties") or {}
        running_mode = ws_props.get("RunningMode") or ws.get("RunningMode")
        last_user_activity = last_connections.get(workspace_id)
        compute_type = ws_props.get("ComputeTypeName")

        if running_mode == "ALWAYS_ON" and compute_type and "PERFORMANCE" in compute_type:
            recs.append(
                OptimizationRecommendation(
                    resource_id=workspace_id,
                    resource_type="WORKSPACES",
                    action_type="RESIZE",
                    estimated_monthly_savings=20,  # fixed guess, not the bundle price
                    evidence="share",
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
                        estimated_monthly_savings=30,  # fixed guess, not the bundle price
                        evidence="share",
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
