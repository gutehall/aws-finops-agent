"""AWS Direct Connect Analyzer.

Analyzes Direct Connect connections and virtual interfaces for cost optimization opportunities:
- Port utilization analysis
- Virtual interface optimization
- Data transfer cost analysis
- Redundancy recommendations
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.analyzers.function_adapter import error_message
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.identity import is_excluded
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

direct_connect_client = regional_client("directconnect")
cloudwatch_client = regional_client("cloudwatch")

# Direct Connect Pricing (US East region baseline)
DIRECT_CONNECT_PRICING: dict[str, Any] = {
    "PORT_HOURS": {
        "1Gbps": 0.30,  # $0.30/hour
        "10Gbps": 2.25,  # $2.25/hour
        "100Gbps": 22.50,  # $22.50/hour (hosted connections may vary)
    },
    "PORT_MONTHLY": {
        "1Gbps": 219,  # ~$219/month (0.30 * 24 * 30.4)
        "10Gbps": 1642.50,  # ~$1,642.50/month (2.25 * 24 * 30.4)
        "100Gbps": 16425,  # ~$16,425/month (22.50 * 24 * 30.4)
    },
    "DATA_TRANSFER_OUT": 0.02,  # $0.02/GB (to internet, varies by region)
    "VPN_HOURLY": 0.05,  # VPN Gateway pricing for comparison
    "VPN_MONTHLY": 36.50,  # ~$36.50/month
}

_PORT_MONTHLY: dict[str, float] = DIRECT_CONNECT_PRICING["PORT_MONTHLY"]

# Optimization thresholds. The TypeScript threshold config has no override source, so its
# defaults always apply.
LOW_UTILIZATION = 30 / 100
VERY_LOW_UTILIZATION = 5 / 100
HIGH_UTILIZATION = 80 / 100
LOW_DATA_VOLUME_TB = 1  # 1TB/month - VPN might be more cost-effective
ZERO_TRAFFIC_DAYS = 30
LOW_TRAFFIC_DAYS = 30  # Days to analyze for low utilization
HIGH_TRAFFIC_DAYS = 7  # Days to analyze for high utilization

# Port capacity in bits per second
PORT_CAPACITY_BPS: dict[str, int] = {
    "1Gbps": 1_000_000_000,
    "10Gbps": 10_000_000_000,
    "100Gbps": 100_000_000_000,
}


@dataclass
class ConnectionMetrics:
    avg_bps_egress: float
    avg_bps_ingress: float
    max_bps_egress: float
    max_bps_ingress: float
    total_data_transfer_gb: float
    error_count: float
    data_points_count: int


def analyze_direct_connect() -> list[OptimizationRecommendation]:
    logger.info("Starting Direct Connect analysis...")
    try:
        connections = _get_all_direct_connect_connections()
        logger.info("Found %d Direct Connect connections", len(connections))
        if not connections:
            logger.info("No Direct Connect connections found or no permissions")
            return []

        recommendations: list[OptimizationRecommendation] = []
        for connection in connections:
            if not connection.get("connectionId"):
                continue
            try:
                recommendations.extend(_analyze_connection(connection))
            except Exception:
                logger.exception("Error analyzing connection %s", connection.get("connectionId"))

        # Perform redundancy analysis across all connections
        recommendations.extend(_analyze_redundancy_setup(connections))

        logger.info("Generated %d Direct Connect recommendations", len(recommendations))
        return recommendations
    except Exception as error:
        message = error_message(error)
        logger.error("Direct Connect analysis failed: %s", message)
        raise RuntimeError(f"DirectConnect analysis failed: {message}") from error


def _get_all_direct_connect_connections() -> list[dict[str, Any]]:
    connections: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {}
        if next_token:
            params["nextToken"] = next_token
        response = direct_connect_client.describe_connections(**params)
        connections.extend(response.get("connections") or [])
        next_token = response.get("nextToken")
        if not next_token:
            break
    return connections


def _get_virtual_interfaces(connection_id: str) -> list[dict[str, Any]]:
    try:
        interfaces: list[dict[str, Any]] = []
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {"connectionId": connection_id}
            if next_token:
                params["nextToken"] = next_token
            response = direct_connect_client.describe_virtual_interfaces(**params)
            interfaces.extend(response.get("virtualInterfaces") or [])
            next_token = response.get("nextToken")
            if not next_token:
                break
        return interfaces
    except Exception:
        logger.warning("Error fetching virtual interfaces for %s", connection_id)
        return []


def _get_direct_connect_metrics(connection_id: str, days: int = 30) -> ConnectionMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=days)

    def datapoints(metric_name: str, statistics: list[str]) -> list[dict[str, Any]]:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/DX",
            MetricName=metric_name,
            Dimensions=[{"Name": "ConnectionId", "Value": connection_id}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,  # 1 hour
            Statistics=statistics,
        )
        return list(response.get("Datapoints") or [])

    try:
        egress = datapoints("ConnectionBpsEgress", ["Average", "Maximum"])
        ingress = datapoints("ConnectionBpsIngress", ["Average", "Maximum"])
        errors = datapoints("ConnectionErrorCount", ["Sum"])

        # Calculate total data transfer (convert bps to GB over the period; 1-hour periods)
        def total_gb(points: list[dict[str, Any]]) -> float:
            total = 0.0
            for dp in points:
                total += ((dp.get("Average") or 0) * 1 * 3600) / (8 * 1024 * 1024 * 1024)
            return total

        return ConnectionMetrics(
            avg_bps_egress=_calculate_average(egress),
            avg_bps_ingress=_calculate_average(ingress),
            max_bps_egress=_calculate_maximum(egress),
            max_bps_ingress=_calculate_maximum(ingress),
            # Only egress (AWS to on-premises) is billed as data transfer out.
            total_data_transfer_gb=total_gb(egress),
            error_count=sum(dp.get("Sum") or 0 for dp in errors),
            data_points_count=len(egress),
        )
    except Exception:
        logger.warning("Could not fetch metrics for connection %s", connection_id)
        return ConnectionMetrics(0, 0, 0, 0, 0, 0, 0)


def _calculate_port_utilization(bits_per_second: float, port_speed: str) -> float:
    capacity = PORT_CAPACITY_BPS.get(port_speed)
    if not capacity:
        return 0
    return (bits_per_second / capacity) * 100


def _calculate_direct_connect_cost(port_speed: str, data_transfer_gb: float) -> float:
    port_cost = _PORT_MONTHLY.get(port_speed) or 0
    data_transfer_out: float = DIRECT_CONNECT_PRICING["DATA_TRANSFER_OUT"]
    return port_cost + data_transfer_gb * data_transfer_out


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)


def _calculate_maximum(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return max(dp.get("Maximum") or 0 for dp in datapoints)


def _connection_tags(connection: dict[str, Any]) -> dict[str, str]:
    tags: dict[str, str] = {}
    for tag in connection.get("tags") or []:
        if tag.get("key") and tag.get("value"):
            tags[tag["key"]] = tag["value"]
    return tags


def _analyze_connection(connection: dict[str, Any]) -> list[OptimizationRecommendation]:
    connection_id = connection.get("connectionId")
    connection_name = connection.get("connectionName")
    if not connection_id or not connection_name:
        return []

    recommendations: list[OptimizationRecommendation] = []
    bandwidth = connection.get("bandwidth") or "unknown"
    connection_state = connection.get("connectionState")

    # Skip connections that are not available
    if connection_state != "available":
        logger.info("Skipping connection %s in state: %s", connection_id, connection_state)
        return []

    tags = _connection_tags(connection)
    if is_excluded(tags):
        return []

    metrics = _get_direct_connect_metrics(connection_id, LOW_TRAFFIC_DAYS)
    if metrics.data_points_count == 0:
        logger.warning("No CloudWatch metrics available for connection %s", connection_id)

    recommendations.extend(_analyze_port_utilization(connection, metrics, tags))

    vifs = _get_virtual_interfaces(connection_id)
    recommendations.extend(_analyze_virtual_interfaces(connection, vifs, tags))

    recommendations.extend(_analyze_data_transfer_costs(connection, metrics, tags))

    # Check for connection errors
    if metrics.error_count > 1000:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=connection_name,
                resource_type="DIRECT_CONNECT",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                reasoning=(
                    f"Connection has {js_str(metrics.error_count)} errors over the last "
                    f"{LOW_TRAFFIC_DAYS} days. Review connection health and consider "
                    "investigating physical layer issues."
                ),
                auto_executable=False,
                current_configuration={
                    "connectionId": connection_id,
                    "bandwidth": bandwidth,
                    "errorCount": metrics.error_count,
                    "analysisWindow": f"{LOW_TRAFFIC_DAYS} days",
                },
                recommended_configuration={
                    "action": "Investigate connection errors",
                    "suggestion": "Check physical layer, cross-connect, or hardware issues",
                },
                tags=tags,
            )
        )

    return recommendations


def _analyze_port_utilization(
    connection: dict[str, Any], metrics: ConnectionMetrics, tags: dict[str, str]
) -> list[OptimizationRecommendation]:
    connection_id = connection.get("connectionId")
    connection_name = connection.get("connectionName")
    if not connection_id or not connection_name:
        return []

    recommendations: list[OptimizationRecommendation] = []
    bandwidth: str = connection.get("bandwidth") or "unknown"

    avg_utilization = max(
        _calculate_port_utilization(metrics.avg_bps_egress, bandwidth),
        _calculate_port_utilization(metrics.avg_bps_ingress, bandwidth),
    )
    max_utilization = max(
        _calculate_port_utilization(metrics.max_bps_egress, bandwidth),
        _calculate_port_utilization(metrics.max_bps_ingress, bandwidth),
    )
    avg_text = f"{to_fixed(avg_utilization, 2)}%"
    max_text = f"{to_fixed(max_utilization, 2)}%"
    current_monthly_cost = _PORT_MONTHLY.get(bandwidth) or 0
    has_data = metrics.data_points_count > 0

    # Check for very low utilization - consider terminating
    if avg_utilization < VERY_LOW_UTILIZATION * 100 and has_data:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=connection_name,
                resource_type="DIRECT_CONNECT",
                action_type="TERMINATE",
                estimated_monthly_savings=current_monthly_cost,
                # A backup or failover connection is idle by design.
                confidence="MEDIUM",
                reasoning=(
                    f"Connection has very low utilization ({to_fixed(avg_utilization, 2)}% "
                    f"average) over the last {LOW_TRAFFIC_DAYS} days. Consider terminating if "
                    "not needed, unless it is a backup or failover connection."
                ),
                auto_executable=False,
                current_configuration={
                    "connectionId": connection_id,
                    "bandwidth": bandwidth,
                    "avgUtilization": avg_text,
                    "maxUtilization": max_text,
                    "monthlyCost": current_monthly_cost,
                    "dataTransferGB": to_fixed(metrics.total_data_transfer_gb, 2),
                },
                recommended_configuration={
                    "action": "Delete connection",
                    "alternativeSolution": "Consider VPN Gateway or AWS Site-to-Site VPN",
                },
                tags=tags,
            )
        )
    # Check for low utilization - consider downsizing
    elif avg_utilization < LOW_UTILIZATION * 100 and max_utilization < 50 and has_data:
        lower_bandwidth = _get_smaller_port_size(bandwidth)
        if lower_bandwidth:
            lower_monthly_cost = _PORT_MONTHLY.get(lower_bandwidth) or 0
            potential_savings = current_monthly_cost - lower_monthly_cost

            # Check if max utilization would fit in lower bandwidth
            lower_capacity = PORT_CAPACITY_BPS[lower_bandwidth]
            would_fit_in_lower = (
                metrics.max_bps_egress < lower_capacity * 0.8
                and metrics.max_bps_ingress < lower_capacity * 0.8
            )
            if would_fit_in_lower and potential_savings > 0:
                projected = max_utilization * (PORT_CAPACITY_BPS[bandwidth] / lower_capacity)
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=connection_name,
                        resource_type="DIRECT_CONNECT",
                        action_type="RESIZE",
                        estimated_monthly_savings=potential_savings,
                        confidence="MEDIUM",
                        reasoning=(
                            f"Connection is underutilized ({to_fixed(avg_utilization, 2)}% "
                            f"average, {to_fixed(max_utilization, 2)}% peak). Downgrading from "
                            f"{bandwidth} to {lower_bandwidth} would save "
                            f"${to_fixed(potential_savings, 2)}/month."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "connectionId": connection_id,
                            "bandwidth": bandwidth,
                            "avgUtilization": avg_text,
                            "maxUtilization": max_text,
                            "monthlyCost": current_monthly_cost,
                        },
                        recommended_configuration={
                            "bandwidth": lower_bandwidth,
                            "monthlyCost": lower_monthly_cost,
                            "projectedUtilization": f"{to_fixed(projected, 2)}%",
                        },
                        tags=tags,
                    )
                )
    # Check for high utilization - consider upsizing
    elif max_utilization > HIGH_UTILIZATION * 100 and has_data:
        higher_bandwidth = _get_larger_port_size(bandwidth)
        if higher_bandwidth:
            higher_monthly_cost = _PORT_MONTHLY.get(higher_bandwidth) or 0
            additional_cost = higher_monthly_cost - current_monthly_cost
            projected = max_utilization * (
                PORT_CAPACITY_BPS[bandwidth] / PORT_CAPACITY_BPS[higher_bandwidth]
            )
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=connection_name,
                    resource_type="DIRECT_CONNECT",
                    action_type="SCALE",
                    estimated_monthly_savings=0,  # Capacity upgrade (cost increase)
                    confidence="HIGH",
                    reasoning=(
                        f"Connection is highly utilized ({to_fixed(max_utilization, 2)}% peak) "
                        f"over the last {HIGH_TRAFFIC_DAYS} days. Consider upgrading from "
                        f"{bandwidth} to {higher_bandwidth} to prevent performance issues. "
                        f"Additional cost: ${to_fixed(additional_cost, 2)}/month."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "connectionId": connection_id,
                        "bandwidth": bandwidth,
                        "avgUtilization": avg_text,
                        "maxUtilization": max_text,
                        "monthlyCost": current_monthly_cost,
                    },
                    recommended_configuration={
                        "bandwidth": higher_bandwidth,
                        "monthlyCost": higher_monthly_cost,
                        "projectedUtilization": f"{to_fixed(projected, 2)}%",
                    },
                    tags=tags,
                )
            )

    return recommendations


def _analyze_virtual_interfaces(
    connection: dict[str, Any], vifs: list[dict[str, Any]], tags: dict[str, str]
) -> list[OptimizationRecommendation]:
    connection_name = connection.get("connectionName")
    if not connection.get("connectionId") or not connection_name:
        return []

    recommendations: list[OptimizationRecommendation] = []

    # Check for unused VIFs
    unused_vifs = [v for v in vifs if v.get("virtualInterfaceState") in ("down", "pending")]
    if unused_vifs:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=connection_name,
                resource_type="DIRECT_CONNECT",
                action_type="MODIFY",
                # VIFs don't have direct cost but simplify management
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                reasoning=(
                    f"Connection has {len(unused_vifs)} virtual interface(s) in down or pending "
                    "state. Consider removing unused VIFs to simplify management."
                ),
                auto_executable=False,
                current_configuration={
                    "totalVifs": len(vifs),
                    "unusedVifs": len(unused_vifs),
                    "unusedVifIds": [
                        v["virtualInterfaceId"]
                        for v in unused_vifs
                        if v.get("virtualInterfaceId")
                    ],
                },
                recommended_configuration={
                    "action": "Remove unused virtual interfaces",
                    "vifIds": [
                        {
                            "id": v.get("virtualInterfaceId"),
                            "name": v.get("virtualInterfaceName"),
                            "state": v.get("virtualInterfaceState"),
                        }
                        for v in unused_vifs
                    ],
                },
                tags=tags,
            )
        )

    # Check for duplicate VIFs to same destination
    vifs_by_destination: dict[str, list[dict[str, Any]]] = {}
    for vif in vifs:
        if vif.get("virtualInterfaceState") == "available":
            key = f"{vif.get('virtualGatewayId') or ''}-{vif.get('directConnectGatewayId') or ''}"
            vifs_by_destination.setdefault(key, []).append(vif)

    for destination, dest_vifs in vifs_by_destination.items():
        if len(dest_vifs) > 1 and destination != "-":
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=connection_name,
                    resource_type="DIRECT_CONNECT",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f"Connection has {len(dest_vifs)} virtual interfaces to the same "
                        "destination. Review if consolidation is possible."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "duplicateVifCount": len(dest_vifs),
                        "vifIds": [
                            v["virtualInterfaceId"]
                            for v in dest_vifs
                            if v.get("virtualInterfaceId")
                        ],
                    },
                    recommended_configuration={
                        "action": "Review and consolidate virtual interfaces",
                        "suggestion": (
                            "Multiple VIFs to same destination may be intentional for redundancy"
                        ),
                    },
                    tags=tags,
                )
            )

    return recommendations


def _analyze_data_transfer_costs(
    connection: dict[str, Any], metrics: ConnectionMetrics, tags: dict[str, str]
) -> list[OptimizationRecommendation]:
    connection_name = connection.get("connectionName")
    if not connection.get("connectionId") or not connection_name:
        return []

    recommendations: list[OptimizationRecommendation] = []
    bandwidth = connection.get("bandwidth") or "unknown"
    if metrics.data_points_count == 0:
        return recommendations  # no traffic data: the volume is unknown, not zero

    # Calculate monthly data transfer (extrapolate from analysis period)
    monthly_data_transfer_gb = (metrics.total_data_transfer_gb / LOW_TRAFFIC_DAYS) * 30.4

    dx_monthly_cost = _calculate_direct_connect_cost(bandwidth, monthly_data_transfer_gb)
    vpn_monthly_cost = DIRECT_CONNECT_PRICING["VPN_MONTHLY"] + (
        monthly_data_transfer_gb * 0.05  # VPN data processing costs
    )

    # Compare with VPN for low volume connections
    if monthly_data_transfer_gb < LOW_DATA_VOLUME_TB * 1024:
        potential_savings = dx_monthly_cost - vpn_monthly_cost
        if potential_savings > 0:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=connection_name,
                    resource_type="DIRECT_CONNECT",
                    action_type="MODIFY",
                    estimated_monthly_savings=potential_savings,
                    confidence="MEDIUM",
                    reasoning=(
                        f"Low data volume ({to_fixed(monthly_data_transfer_gb, 2)} GB/month). "
                        f"VPN Gateway (${to_fixed(vpn_monthly_cost, 2)}/month) would be more "
                        "cost-effective than Direct Connect "
                        f"(${to_fixed(dx_monthly_cost, 2)}/month), saving "
                        f"${to_fixed(potential_savings, 2)}/month."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "solution": "Direct Connect",
                        "bandwidth": bandwidth,
                        "monthlyDataTransferGB": to_fixed(monthly_data_transfer_gb, 2),
                        "monthlyCost": to_fixed(dx_monthly_cost, 2),
                    },
                    recommended_configuration={
                        "solution": "AWS Site-to-Site VPN",
                        "monthlyCost": to_fixed(vpn_monthly_cost, 2),
                        "note": (
                            "VPN provides up to 1.25 Gbps per tunnel, consider if latency "
                            "requirements allow"
                        ),
                    },
                    tags=tags,
                )
            )

    return recommendations


def _analyze_redundancy_setup(
    connections: list[dict[str, Any]],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []

    # Group connections by location
    location_groups: dict[str, list[dict[str, Any]]] = {}
    for conn in connections:
        if conn.get("connectionState") == "available" and conn.get("location"):
            location_groups.setdefault(conn["location"], []).append(conn)

    for location, conns in location_groups.items():
        tags = _connection_tags(conns[0])

        # Single connection without redundancy
        if len(conns) == 1:
            conn = conns[0]
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=conn.get("connectionName") or conn.get("connectionId") or "",
                    resource_type="DIRECT_CONNECT",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f"Single Direct Connect connection at location {location} without "
                        "redundancy. Consider adding a redundant connection for high "
                        "availability."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "location": location,
                        "connectionCount": 1,
                        "bandwidth": conn.get("bandwidth"),
                        "connectionId": conn.get("connectionId"),
                    },
                    recommended_configuration={
                        "action": "Add redundant connection",
                        "suggestion": (
                            "Deploy second connection for HA, consider different service provider"
                        ),
                        "additionalMonthlyCost": _PORT_MONTHLY.get(conn.get("bandwidth") or "")
                        or 0,
                    },
                    tags=tags,
                )
            )
        # Excessive redundancy (more than 3 connections)
        elif len(conns) > 3:
            total_monthly_cost = 0.0
            for c in conns:
                total_monthly_cost += _PORT_MONTHLY.get(c.get("bandwidth") or "") or 0
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"{location}-excessive-redundancy",
                    resource_type="DIRECT_CONNECT",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f"Location {location} has {len(conns)} connections. Consider if this "
                        "level of redundancy is necessary. Typical HA setup uses 2 connections."
                    ),
                    auto_executable=False,
                    current_configuration={
                        "location": location,
                        "connectionCount": len(conns),
                        "connections": [
                            {
                                "id": c.get("connectionId"),
                                "name": c.get("connectionName"),
                                "bandwidth": c.get("bandwidth"),
                            }
                            for c in conns
                        ],
                        "totalMonthlyCost": total_monthly_cost,
                    },
                    recommended_configuration={
                        "action": "Review redundancy requirements",
                        "suggestion": "Consider consolidating to 2 connections if appropriate",
                    },
                    tags=tags,
                )
            )

    return recommendations


def _get_smaller_port_size(current_size: str) -> str | None:
    """The next smaller Direct Connect port size, or None for 1Gbps."""
    sizes = ["100Gbps", "10Gbps", "1Gbps"]
    index = sizes.index(current_size) if current_size in sizes else -1
    if 0 <= index < len(sizes) - 1:
        return sizes[index + 1]
    return None


def _get_larger_port_size(current_size: str) -> str | None:
    sizes = ["1Gbps", "10Gbps", "100Gbps"]
    index = sizes.index(current_size) if current_size in sizes else -1
    if 0 <= index < len(sizes) - 1:
        return sizes[index + 1]
    return None
