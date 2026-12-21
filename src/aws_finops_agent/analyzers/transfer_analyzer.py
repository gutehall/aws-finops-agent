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

# Endpoint price per enabled protocol per hour (us-east-1 on-demand; embedded fallback table).
PROTOCOL_HOUR = 0.30
_MONTH_HOURS = 730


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


def _get_user_count(server_id: str) -> int | None:
    """Service-managed users of the server; None when the listing fails."""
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
    except Exception as error:
        logger.warning("Transfer ListUsers failed for %s: %r", server_id, error)
        return None
    return count


def _endpoint_monthly_cost(server: dict[str, Any]) -> float:
    """Endpoint hours for every enabled protocol (SFTP if none is listed)."""
    return PROTOCOL_HOUR * _MONTH_HOURS * max(1, len(server.get("Protocols") or []))


def analyze_transfer() -> list[OptimizationRecommendation]:
    logger.info("Starting Transfer analysis")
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
                # A stopped (OFFLINE) server bills no endpoint hours; one that failed to stop
                # may still be running them.
                recs.append(
                    OptimizationRecommendation(
                        resource_id=resource_id,
                        resource_type="TRANSFER",
                        action_type="TERMINATE",
                        estimated_monthly_savings=(
                            0 if state == "OFFLINE" else _endpoint_monthly_cost(srv)
                        ),
                        price_source=None if state == "OFFLINE" else "legacy-table",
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

            # Only service-managed servers list their users; a custom (Lambda, API Gateway)
            # or directory identity provider keeps users elsewhere.
            service_managed = srv.get("IdentityProviderType") == "SERVICE_MANAGED"
            user_count = _get_user_count(server_id) if service_managed and state == "ONLINE" else None
            if user_count == 0:
                recs.append(
                    OptimizationRecommendation(
                        resource_id=resource_id,
                        resource_type="TRANSFER",
                        action_type="MODIFY",
                        estimated_monthly_savings=_endpoint_monthly_cost(srv),
                        price_source="legacy-table",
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
