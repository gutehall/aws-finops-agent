"""Networking Services Analyzer.

Analyzes Route 53, Direct Connect, and Transit Gateway for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import global_client, regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_round, to_fixed

logger = logging.getLogger(__name__)

route53_client = global_client("route53")  # Route 53 is global
ec2_client = regional_client("ec2")
cloudwatch_client = regional_client("cloudwatch")

# Transit Gateway Pricing (US East - Ohio region baseline)
TRANSIT_GATEWAY_PRICING: dict[str, float] = {
    "ATTACHMENT_HOURLY": 0.05,  # $0.05 per hour per attachment
    "ATTACHMENT_MONTHLY": 36.50,  # ~$36.50 per month per attachment (0.05 * 24 * 30.4)
    "DATA_PROCESSING_GB": 0.02,  # $0.02 per GB processed
    "INTER_REGION_GB": 0.02,  # Additional $0.02 per GB for cross-region peering
}

# VPC Peering Pricing
VPC_PEERING_PRICING: dict[str, float] = {
    "CONNECTION_COST": 0,  # Free to establish
    "SAME_AZ": 0,  # Free within same AZ
    "CROSS_AZ": 0.01,  # $0.01 per GB in/out for cross-AZ
    "CROSS_REGION": 0.02,  # $0.02 per GB for cross-region
}

# Thresholds for optimization recommendations
OPTIMIZATION_THRESHOLDS: dict[str, int] = {
    "LOW_DATA_VOLUME_GB": 10,  # Below this, VPC peering is usually more cost-effective
    "MIN_VPCS_FOR_TGW": 4,  # Minimum VPCs where Transit Gateway becomes efficient
    "ZERO_TRAFFIC_DAYS": 30,  # Days of zero traffic to consider attachment unused
    "HIGH_ATTACHMENT_COUNT": 10,  # Consider consolidation opportunities above this
}

_ATTACHMENT_MONTHLY = TRANSIT_GATEWAY_PRICING["ATTACHMENT_MONTHLY"]
_DATA_PROCESSING_GB = TRANSIT_GATEWAY_PRICING["DATA_PROCESSING_GB"]
_LOW_DATA_VOLUME_GB = OPTIMIZATION_THRESHOLDS["LOW_DATA_VOLUME_GB"]


def _round2(value: float) -> float:
    """`Math.round(value * 100) / 100`."""
    return js_round(value * 100) / 100


def _analyze_route53_zones() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    try:
        zones = _get_all_route53_zones()
        logger.info("Found %d Route 53 hosted zones", len(zones))
        for zone in zones:
            if not zone.get("Id"):
                continue
            try:
                rec = _analyze_route53_zone(zone)
                if rec:
                    recommendations.append(rec)
            except Exception:
                logger.exception("Error analyzing Route 53 zone %s", zone.get("Id"))
    except Exception:
        logger.exception("Route 53 analysis failed")
    return recommendations


def _analyze_direct_connect() -> list[OptimizationRecommendation]:
    """Direct Connect via the dedicated analyzer (needs special permissions)."""
    try:
        from aws_finops_agent.analyzers.directconnect_analyzer import analyze_direct_connect

        return analyze_direct_connect()
    except Exception:
        logger.exception("Direct Connect analysis failed")
        return []


def _analyze_transit_gateways() -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    try:
        gateways = _get_all_transit_gateways()
        logger.info("Found %d Transit Gateways", len(gateways))
        for gateway in gateways:
            gateway_id = gateway.get("TransitGatewayId")
            if not gateway_id:
                continue
            try:
                attachments = _get_transit_gateway_attachments(gateway_id)
                recommendations.extend(_analyze_transit_gateway(gateway, attachments))
            except Exception:
                logger.exception("Error analyzing Transit Gateway %s", gateway_id)
    except Exception:
        logger.exception("Transit Gateway analysis failed")
    return recommendations


def analyze_networking_services() -> list[OptimizationRecommendation]:
    logger.info(
        "Starting networking services analysis (Route 53, Direct Connect, Transit Gateway)..."
    )
    try:
        recommendations = [
            *_analyze_route53_zones(),
            *_analyze_direct_connect(),
            *_analyze_transit_gateways(),
        ]
        logger.info("Generated %d networking service recommendations", len(recommendations))
        return recommendations
    except Exception:
        logger.exception("Networking services analysis failed")
        return []


# Route 53 Helper Functions
def _get_all_route53_zones() -> list[dict[str, Any]]:
    zones: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxItems": "100"}
        if marker:
            params["Marker"] = marker
        response = route53_client.list_hosted_zones(**params)
        zones.extend(response.get("HostedZones") or [])
        marker = response.get("NextMarker")
        if not marker:
            break
    return zones


def _analyze_route53_zone(zone: dict[str, Any]) -> OptimizationRecommendation | None:
    zone_id = zone.get("Id")
    if not zone_id:
        return None
    try:
        # Get record sets to check for unused zones
        response = route53_client.list_resource_record_sets(HostedZoneId=zone_id, MaxItems="100")
        record_count = len(response.get("ResourceRecordSets") or [])

        # Check for empty or minimal zones: only NS and SOA records (default records)
        if record_count <= 2:
            monthly_cost = 0.50  # Route 53 hosted zone cost per month
            return OptimizationRecommendation(
                resource_id=zone_id,
                resource_type="ROUTE53",
                action_type="TERMINATE",
                estimated_monthly_savings=monthly_cost,
                confidence="MEDIUM",
                reasoning=(
                    f"Route 53 hosted zone has minimal records ({record_count}). Consider "
                    "deleting if unused."
                ),
                auto_executable=False,
                current_configuration={},
                recommended_configuration={},
                tags={},
            )
        # Check for zones with many unused records (would require more detailed analysis)
        return None
    except Exception:
        logger.warning("Could not analyze Route 53 zone %s", zone_id)
        return None


# Transit Gateway Helper Functions
def _get_all_transit_gateways() -> list[dict[str, Any]]:
    gateways: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = ec2_client.describe_transit_gateways(**params)
        gateways.extend(
            g for g in response.get("TransitGateways") or [] if g.get("State") == "available"
        )
        next_token = response.get("NextToken")
        if not next_token:
            break
    return gateways


def _get_transit_gateway_attachments(transit_gateway_id: str) -> list[dict[str, Any]]:
    try:
        attachments: list[dict[str, Any]] = []
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {
                "Filters": [{"Name": "transit-gateway-id", "Values": [transit_gateway_id]}],
                "MaxResults": 100,
            }
            if next_token:
                params["NextToken"] = next_token
            response = ec2_client.describe_transit_gateway_attachments(**params)
            attachments.extend(response.get("TransitGatewayAttachments") or [])
            next_token = response.get("NextToken")
            if not next_token:
                break
        return attachments
    except Exception:
        logger.warning("Could not get Transit Gateway attachments for %s", transit_gateway_id)
        return []


def _bytes_in_gb(dimensions: list[dict[str, str]], days: int) -> float:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=days)
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/TransitGateway",
        MetricName="BytesIn",
        Dimensions=dimensions,
        StartTime=start_time,
        EndTime=end_time,
        Period=86400,  # Daily
        Statistics=["Sum"],
    )
    total_bytes = sum(dp.get("Sum") or 0 for dp in response.get("Datapoints") or [])
    return total_bytes / (1024 * 1024 * 1024)  # GB


def _get_transit_gateway_data_transfer(transit_gateway_id: str, days: int = 30) -> float:
    try:
        return _bytes_in_gb([{"Name": "TransitGateway", "Value": transit_gateway_id}], days)
    except Exception:
        logger.warning("Could not get data transfer metrics for %s", transit_gateway_id)
        return 0


def _get_attachment_data_transfer(
    transit_gateway_id: str, attachment_id: str, days: int = 30
) -> float:
    try:
        return _bytes_in_gb(
            [
                {"Name": "TransitGateway", "Value": transit_gateway_id},
                {"Name": "TransitGatewayAttachment", "Value": attachment_id},
            ],
            days,
        )
    except Exception:
        # Silently fail for individual attachments to avoid excessive logging
        return 0


# Cost calculation helper functions
def _calculate_transit_gateway_cost(attachment_count: int, data_transfer_gb: float) -> float:
    return attachment_count * _ATTACHMENT_MONTHLY + data_transfer_gb * _DATA_PROCESSING_GB


def _calculate_vpc_peering_cost(
    vpc_count: int, data_transfer_gb: float, cross_az: bool = True
) -> float:
    # VPC peering connection itself is free; assume cross-AZ traffic for a conservative estimate
    rate = VPC_PEERING_PRICING["CROSS_AZ"] if cross_az else VPC_PEERING_PRICING["SAME_AZ"]
    return data_transfer_gb * rate


@dataclass
class _Comparison:
    tgw_cost: float
    vpc_peering_cost: float
    savings: float
    recommendation: str


def _compare_transit_gateway_vs_vpc_peering(
    attachment_count: int, data_transfer_gb: float
) -> _Comparison:
    tgw_cost = _calculate_transit_gateway_cost(attachment_count, data_transfer_gb)
    vpc_peering_cost = _calculate_vpc_peering_cost(attachment_count, data_transfer_gb, True)

    if attachment_count <= 3 and data_transfer_gb < _LOW_DATA_VOLUME_GB:
        recommendation = "VPC Peering recommended: Low attachment count and low data volume"
    elif attachment_count >= OPTIMIZATION_THRESHOLDS["MIN_VPCS_FOR_TGW"]:
        recommendation = (
            "Transit Gateway appropriate: High attachment count benefits from centralized routing"
        )
    else:
        recommendation = "Marginal case: Consider network topology complexity and future growth"
    return _Comparison(tgw_cost, vpc_peering_cost, tgw_cost - vpc_peering_cost, recommendation)


@dataclass
class _Consolidation:
    has_opportunity: bool
    potential_savings: float
    details: str
    attachments_by_type: dict[str, int]


def _detect_attachment_consolidation_opportunities(
    attachments: list[dict[str, Any]],
) -> _Consolidation:
    """Redundant or inefficient attachment patterns."""
    attachments_by_type: dict[str, int] = {}
    attachments_by_resource_id: dict[str, int] = {}
    for attachment in attachments:
        kind = attachment.get("ResourceType") or "unknown"
        resource_id = attachment.get("ResourceId") or "unknown"
        attachments_by_type[kind] = attachments_by_type.get(kind, 0) + 1
        attachments_by_resource_id[resource_id] = attachments_by_resource_id.get(resource_id, 0) + 1

    # Check for duplicate attachments to the same resource
    duplicates = [count for count in attachments_by_resource_id.values() if count > 1]
    if duplicates:
        redundant = sum(count - 1 for count in duplicates)
        return _Consolidation(
            True,
            redundant * _ATTACHMENT_MONTHLY,
            f"Found {redundant} potentially redundant attachment(s) to the same resources. "
            f"Each duplicate attachment costs ${to_fixed(_ATTACHMENT_MONTHLY, 2)}/month.",
            attachments_by_type,
        )

    # Check for high number of VPC attachments (might benefit from hub-and-spoke optimization)
    vpc_count = attachments_by_type.get("vpc")
    if vpc_count is not None and vpc_count >= 15:
        return _Consolidation(
            True,
            0,  # Architecture recommendation, not direct cost savings
            f"High number of VPC attachments ({vpc_count}). Consider implementing a "
            "hub-and-spoke architecture with shared services VPC to reduce complexity and "
            "potentially consolidate routes.",
            attachments_by_type,
        )

    return _Consolidation(
        False, 0, "No obvious consolidation opportunities detected", attachments_by_type
    )


def _analyze_transit_gateway(
    gateway: dict[str, Any], attachments: list[dict[str, Any]]
) -> list[OptimizationRecommendation]:
    transit_gateway_id = gateway.get("TransitGatewayId")
    if not transit_gateway_id:
        return []

    recommendations: list[OptimizationRecommendation] = []
    attachment_count = len(attachments)

    tags: dict[str, str] = {}
    for tag in gateway.get("Tags") or []:
        if tag.get("Key") and tag.get("Value"):
            tags[tag["Key"]] = tag["Value"]

    # Check for Transit Gateway with no attachments
    if attachment_count == 0:
        monthly_cost = _ATTACHMENT_MONTHLY
        recommendations.append(
            OptimizationRecommendation(
                resource_id=transit_gateway_id,
                resource_type="TRANSIT_GATEWAY",
                action_type="TERMINATE",
                estimated_monthly_savings=monthly_cost,
                confidence="HIGH",
                reasoning=(
                    f"Transit Gateway has no attachments and is incurring "
                    f"${to_fixed(monthly_cost, 2)}/month in base costs. Consider deleting if "
                    "unused."
                ),
                auto_executable=False,
                current_configuration={"attachmentCount": 0, "monthlyCost": monthly_cost},
                recommended_configuration={"action": "Delete Transit Gateway"},
                tags=tags,
            )
        )
        return recommendations

    monthly_data_transfer_gb = _get_transit_gateway_data_transfer(transit_gateway_id, 30)
    current_tgw_cost = _calculate_transit_gateway_cost(attachment_count, monthly_data_transfer_gb)

    # Analyze each attachment for usage
    attachment_analysis = []
    for attachment in attachments:
        attachment_id = attachment.get("TransitGatewayAttachmentId") or ""
        attachment_analysis.append(
            {
                "id": attachment_id,
                "resourceId": attachment.get("ResourceId"),
                "resourceType": attachment.get("ResourceType"),
                "state": attachment.get("State"),
                "dataTransferGB": _get_attachment_data_transfer(
                    transit_gateway_id, attachment_id, 30
                ),
            }
        )

    # Check for unused attachments (zero traffic over 30 days)
    unused = [
        a for a in attachment_analysis if a["dataTransferGB"] == 0 and a["state"] == "available"
    ]
    if unused:
        total_savings = len(unused) * _ATTACHMENT_MONTHLY
        recommendations.append(
            OptimizationRecommendation(
                resource_id=transit_gateway_id,
                resource_type="TRANSIT_GATEWAY",
                action_type="MODIFY",
                estimated_monthly_savings=total_savings,
                confidence="HIGH",
                reasoning=(
                    f"Transit Gateway has {len(unused)} attachment(s) with zero data transfer "
                    "over the last 30 days. Removing unused attachments would save "
                    f"${to_fixed(total_savings, 2)}/month."
                ),
                auto_executable=False,
                current_configuration={
                    "totalAttachments": attachment_count,
                    "unusedAttachments": len(unused),
                    "unusedAttachmentIds": [a["id"] for a in unused],
                    "costPerAttachment": _ATTACHMENT_MONTHLY,
                },
                recommended_configuration={
                    "action": "Remove unused attachments",
                    "attachmentsToRemove": [
                        {
                            "id": a["id"],
                            "resourceId": a["resourceId"],
                            "resourceType": a["resourceType"],
                        }
                        for a in unused
                    ],
                },
                tags=tags,
            )
        )

    # Compare with VPC Peering for small deployments
    if attachment_count <= 3 and monthly_data_transfer_gb < _LOW_DATA_VOLUME_GB:
        comparison = _compare_transit_gateway_vs_vpc_peering(
            attachment_count, monthly_data_transfer_gb
        )
        if comparison.savings > 0:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=transit_gateway_id,
                    resource_type="TRANSIT_GATEWAY",
                    action_type="MODIFY",
                    estimated_monthly_savings=comparison.savings,
                    confidence="MEDIUM",
                    reasoning=(
                        f"Transit Gateway with {attachment_count} attachment(s) and "
                        f"{to_fixed(monthly_data_transfer_gb, 2)} GB/month data transfer costs "
                        f"${to_fixed(comparison.tgw_cost, 2)}/month. VPC Peering would cost "
                        f"${to_fixed(comparison.vpc_peering_cost, 2)}/month, saving "
                        f"${to_fixed(comparison.savings, 2)}/month. {comparison.recommendation}"
                    ),
                    auto_executable=False,
                    current_configuration={
                        "solution": "Transit Gateway",
                        "attachmentCount": attachment_count,
                        "monthlyDataTransferGB": _round2(monthly_data_transfer_gb),
                        "monthlyCost": _round2(comparison.tgw_cost),
                        "attachmentCost": _round2(attachment_count * _ATTACHMENT_MONTHLY),
                        "dataProcessingCost": _round2(
                            monthly_data_transfer_gb * _DATA_PROCESSING_GB
                        ),
                    },
                    recommended_configuration={
                        "solution": "VPC Peering",
                        "estimatedMonthlyCost": _round2(comparison.vpc_peering_cost),
                        "peeringConnectionsNeeded": 1 if attachment_count <= 2 else attachment_count,
                        "note": (
                            "VPC Peering is free to establish. Data transfer costs apply only "
                            "for cross-AZ traffic."
                        ),
                    },
                    tags=tags,
                )
            )

    # Check for high attachment counts (consolidation opportunities)
    if attachment_count >= OPTIMIZATION_THRESHOLDS["HIGH_ATTACHMENT_COUNT"]:
        consolidation = _detect_attachment_consolidation_opportunities(attachments)
        cost_summary = {
            "totalAttachments": attachment_count,
            "attachmentsByType": consolidation.attachments_by_type,
            "monthlyAttachmentCost": _round2(attachment_count * _ATTACHMENT_MONTHLY),
            "monthlyDataProcessingCost": _round2(monthly_data_transfer_gb * _DATA_PROCESSING_GB),
            "totalMonthlyCost": _round2(current_tgw_cost),
        }
        if consolidation.has_opportunity and consolidation.potential_savings > 0:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=transit_gateway_id,
                    resource_type="TRANSIT_GATEWAY",
                    action_type="MODIFY",
                    estimated_monthly_savings=consolidation.potential_savings,
                    confidence="MEDIUM",
                    reasoning=(
                        f"Transit Gateway has {attachment_count} attachments. "
                        f"{consolidation.details}"
                    ),
                    auto_executable=False,
                    current_configuration=cost_summary,
                    recommended_configuration={
                        "action": "Consolidate redundant attachments",
                        "potentialSavings": _round2(consolidation.potential_savings),
                    },
                    tags=tags,
                )
            )
        else:
            # General review recommendation for high attachment count
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=transit_gateway_id,
                    resource_type="TRANSIT_GATEWAY",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f"Transit Gateway has {attachment_count} attachments. "
                        f"{consolidation.details} Review the network topology to ensure "
                        "efficient routing."
                    ),
                    auto_executable=False,
                    current_configuration=cost_summary,
                    recommended_configuration={
                        "action": "Review network topology",
                        "suggestion": (
                            "Consider optimizing routing patterns or implementing "
                            "hub-and-spoke architecture"
                        ),
                    },
                    tags=tags,
                )
            )

    # If minimal attachments but not covered by VPC peering comparison above
    if attachment_count == 1 and monthly_data_transfer_gb >= _LOW_DATA_VOLUME_GB:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=transit_gateway_id,
                resource_type="TRANSIT_GATEWAY",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f"Transit Gateway has only {attachment_count} attachment with "
                    f"{to_fixed(monthly_data_transfer_gb, 2)} GB/month data transfer. While "
                    "data volume justifies the data processing costs, consider if Transit "
                    "Gateway complexity is necessary for a single connection."
                ),
                auto_executable=False,
                current_configuration={
                    "attachmentCount": attachment_count,
                    "monthlyDataTransferGB": _round2(monthly_data_transfer_gb),
                    "monthlyCost": _round2(current_tgw_cost),
                },
                recommended_configuration={
                    "reviewNecessity": True,
                    "note": (
                        "Single attachment may indicate over-engineering unless planned for "
                        "future growth"
                    ),
                },
                tags=tags,
            )
        )

    return recommendations
