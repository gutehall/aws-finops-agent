"""AWS Transfer Family Analyzer.

Analyzes Transfer Family servers for idle and unused endpoints.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("transfer")


def _get_all_servers() -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"MaxResults": 100}
            if next_token:
                params["NextToken"] = next_token
            response = client.list_servers(**params)
            for s in response.get("Servers") or []:
                if s.get("ServerId") and s.get("Arn"):
                    servers.append(s)
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Transfer ListServers failed")
        raise
    return servers


def _get_user_count(server_id: str) -> int:
    count = 0
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"ServerId": server_id, "MaxResults": 100}
            if next_token:
                params["NextToken"] = next_token
            response = client.list_users(**params)
            count += len(response.get("Users") or [])
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        pass  # Best effort: ignore this failure.
    return count


def analyze_transfer() -> list[OptimizationRecommendation]:
    logger.info("Starting Transfer analysis")
    try:
        servers = _get_all_servers()
        recommendations: list[OptimizationRecommendation] = []

        for server in servers:
            server_id = server.get("ServerId")
            if not server_id:
                continue
            try:
                srv = client.describe_server(ServerId=server_id).get("Server")
                if not srv or not srv.get("ServerId"):
                    continue

                recs: list[OptimizationRecommendation] = []
                state = srv.get("State")
                resource_id = srv.get("Arn") or server_id

                if state in ("OFFLINE", "STOP_FAILED"):
                    recs.append(
                        OptimizationRecommendation(
                            resource_id=resource_id,
                            resource_type="TRANSFER",
                            action_type="TERMINATE",
                            estimated_monthly_savings=25,
                            confidence="MEDIUM",
                            reasoning=(
                                f"Transfer server {server_id} is {state}. Terminate if no longer "
                                "needed."
                            ),
                            auto_executable=False,
                            current_configuration={"state": state},
                            recommended_configuration={"action": "Terminate if unused"},
                            tags={},
                        )
                    )

                user_count = _get_user_count(server_id)
                if user_count == 0 and state == "ONLINE":
                    recs.append(
                        OptimizationRecommendation(
                            resource_id=resource_id,
                            resource_type="TRANSFER",
                            action_type="MODIFY",
                            estimated_monthly_savings=25,
                            confidence="MEDIUM",
                            reasoning=(
                                f"Transfer server {server_id} has no users. Consider stopping or "
                                "terminating."
                            ),
                            auto_executable=False,
                            current_configuration={"userCount": 0, "state": state},
                            recommended_configuration={"action": "Stop or terminate"},
                            tags={},
                        )
                    )

                recommendations.extend(recs)
            except Exception:
                logger.warning("Transfer DescribeServer failed %s", {"serverId": server_id})

        logger.info("Transfer analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("Transfer analysis failed")
        return []
