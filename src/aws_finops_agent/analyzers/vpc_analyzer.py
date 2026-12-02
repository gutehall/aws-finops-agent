"""VPC Analyzer.

Consolidates NAT Gateway, VPC Endpoint, VPC peering, and data transfer analysis.
Reuses the NAT Gateway analyzer for NAT and endpoint logic; adds peering and data transfer.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.analyzers.nat_gateway_analyzer import NatGatewayAnalyzer
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import (
    OptimizationConfidence,
    OptimizationRecommendation,
    OptimizationResourceType,
)
from aws_finops_agent.services.data_transfer_optimization_service import (
    DataTransferOptimizationService,
)
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

ec2_client = regional_client("ec2")

# The TypeScript threshold config has no override source, so its defaults always apply.
INTER_AZ_COST_THRESHOLD_USD = 30


def analyze_vpc() -> list[OptimizationRecommendation]:
    """Network routing (NAT, endpoints), VPC peering inefficiencies, and data transfer."""
    try:
        return [
            *_analyze_nat_gateway_routing(),
            *_analyze_vpc_peering_inefficiencies(),
            *_analyze_vpc_data_transfer_costs(),
        ]
    except Exception:
        logger.exception("VPC analysis failed")
        return []


def _severity_confidence(severity: str) -> OptimizationConfidence:
    if severity in ("critical", "high"):
        return "HIGH"
    return "MEDIUM" if severity == "medium" else "LOW"


def _analyze_nat_gateway_routing() -> list[OptimizationRecommendation]:
    """Delegate NAT Gateway and VPC Endpoint analysis to NatGatewayAnalyzer, mapping its
    result back to recommendations.
    """
    try:
        result = NatGatewayAnalyzer().analyze()
        recs: list[OptimizationRecommendation] = []

        for waste in result.waste_detected:
            resource_type: OptimizationResourceType = (
                "VPC_ENDPOINT" if waste.resource_type == "VPC_ENDPOINT" else "NAT_GATEWAY"
            )
            recs.append(
                OptimizationRecommendation(
                    resource_id=waste.resource_id,
                    resource_type=resource_type,
                    current_configuration={
                        "wasteType": waste.waste_type,
                        "description": waste.description,
                    },
                    recommended_configuration={"action": waste.recommendation},
                    estimated_monthly_savings=waste.estimated_monthly_cost,
                    confidence=_severity_confidence(waste.severity),
                    action_type=(
                        "TERMINATE" if waste.waste_type in ("orphaned", "unused") else "MODIFY"
                    ),
                    reasoning=waste.description,
                    auto_executable=waste.auto_remediable,
                    tags={},
                )
            )

        for rec in result.recommendations:
            confidence: OptimizationConfidence = (
                "HIGH"
                if rec.confidence == "high"
                else "MEDIUM"
                if rec.confidence == "medium"
                else "LOW"
            )
            recs.append(
                OptimizationRecommendation(
                    resource_id=rec.resource_id,
                    resource_type=rec.resource_type,  # type: ignore[arg-type]
                    current_configuration={"configuration": rec.current_configuration},
                    recommended_configuration={"configuration": rec.recommended_configuration},
                    estimated_monthly_savings=rec.estimated_monthly_savings,
                    confidence=confidence,
                    action_type="MODIFY",
                    reasoning=rec.reasoning,
                    auto_executable=False,
                    tags={},
                )
            )
        return recs
    except Exception:
        logger.exception("NAT Gateway routing analysis failed")
        return []


def _analyze_vpc_peering_inefficiencies() -> list[OptimizationRecommendation]:
    """Orphaned (active with no route table references) or stale (pending-acceptance)
    VPC peering connections.
    """
    recommendations: list[OptimizationRecommendation] = []
    try:
        for conn in _get_vpc_peering_connections():
            conn_id = conn.get("VpcPeeringConnectionId")
            if not conn_id:
                continue

            status = (conn.get("Status") or {}).get("Code") or "unknown"
            requester_vpc_id = (conn.get("RequesterVpcInfo") or {}).get("VpcId")
            accepter_vpc_id = (conn.get("AccepterVpcInfo") or {}).get("VpcId")

            # Stale: pending-acceptance indicates unaccepted request
            if status == "pending-acceptance":
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=conn_id,
                        resource_type="VPC_PEERING",
                        current_configuration={
                            "status": status,
                            "requesterVpc": requester_vpc_id,
                            "accepterVpc": accepter_vpc_id,
                        },
                        recommended_configuration={},
                        estimated_monthly_savings=0,
                        confidence="MEDIUM",
                        action_type="TERMINATE",
                        reasoning=(
                            "VPC peering connection is pending acceptance. Consider accepting "
                            "or rejecting the request to clean up."
                        ),
                        auto_executable=False,
                        tags={},
                    )
                )
                continue

            # Orphaned: active but no route tables reference it
            if status == "active":
                if not requester_vpc_id or not accepter_vpc_id:
                    continue
                requester_has_routes = _vpc_has_peering_routes(requester_vpc_id, conn_id)
                accepter_has_routes = _vpc_has_peering_routes(accepter_vpc_id, conn_id)
                if not requester_has_routes and not accepter_has_routes:
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=conn_id,
                            resource_type="VPC_PEERING",
                            current_configuration={
                                "status": status,
                                "requesterVpc": requester_vpc_id,
                                "accepterVpc": accepter_vpc_id,
                            },
                            recommended_configuration={},
                            estimated_monthly_savings=0,
                            confidence="HIGH",
                            action_type="TERMINATE",
                            reasoning=(
                                "VPC peering connection has no route table entries in either "
                                "VPC. It appears orphaned and can likely be deleted."
                            ),
                            auto_executable=False,
                            tags={},
                        )
                    )
    except Exception:
        logger.exception("Error analyzing VPC peering inefficiencies")
    return recommendations


def _get_vpc_peering_connections() -> list[dict[str, Any]]:
    try:
        connections: list[dict[str, Any]] = []
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {"MaxResults": 100}
            if next_token:
                params["NextToken"] = next_token
            response = ec2_client.describe_vpc_peering_connections(**params)
            connections.extend(response.get("VpcPeeringConnections") or [])
            next_token = response.get("NextToken")
            if not next_token:
                break
        return connections
    except Exception:
        logger.exception("Error getting VPC peering connections")
        return []


def _vpc_has_peering_routes(vpc_id: str, peering_connection_id: str) -> bool:
    try:
        response = ec2_client.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )
        for rt in response.get("RouteTables") or []:
            for route in rt.get("Routes") or []:
                if route.get("VpcPeeringConnectionId") == peering_connection_id:
                    return True
        return False
    except Exception:
        return False


def _analyze_vpc_data_transfer_costs() -> list[OptimizationRecommendation]:
    """Cross-AZ data transfer cost from Cost Explorer, surfaced in VPC context."""
    recommendations: list[OptimizationRecommendation] = []
    try:
        if not _check_has_multi_az_vpcs():
            return recommendations

        breakdown = DataTransferOptimizationService().get_data_transfer_cost_breakdown().breakdown
        inter_az_cost = breakdown.inter_az_cost
        if inter_az_cost >= INTER_AZ_COST_THRESHOLD_USD and inter_az_cost > 0:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id="vpc-data-transfer-inter-az",
                    resource_type="DATA_TRANSFER",
                    current_configuration={
                        "category": "interAZ",
                        "monthlyCostUsd": to_fixed(inter_az_cost, 2),
                        "vpcContext": True,
                    },
                    recommended_configuration={
                        "action": (
                            "Consider consolidating workloads to fewer Availability Zones "
                            "where high availability is not required."
                        ),
                    },
                    estimated_monthly_savings=inter_az_cost * 0.2,
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"Cross-AZ data transfer costs ${to_fixed(inter_az_cost, 2)}/month. "
                        "VPCs span multiple Availability Zones. Consider consolidating workloads "
                        "to fewer AZs where high availability is not required to reduce data "
                        "transfer costs."
                    ),
                    auto_executable=False,
                    tags={},
                )
            )
    except Exception:
        # Best effort: ignore this failure.
        pass
    return recommendations


def _check_has_multi_az_vpcs() -> bool:
    try:
        for vpc in ec2_client.describe_vpcs().get("Vpcs") or []:
            vpc_id = vpc.get("VpcId")
            if not vpc_id:
                continue
            subnet_response = ec2_client.describe_subnets(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            )
            azs = {
                s.get("AvailabilityZone")
                for s in subnet_response.get("Subnets") or []
                if s.get("AvailabilityZone")
            }
            if len(azs) >= 2:
                return True
        return False
    except Exception:
        return False
