"""VPC Analyzer.

Analyzes VPC peering inefficiencies and cross-AZ data transfer in VPC context.
(NAT Gateways and VPC Endpoints are handled by the dedicated NatGatewayAnalyzer.)
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.services.data_transfer_optimization_service import (
    DataTransferOptimizationService,
)
from aws_finops_agent.utils.js_number import to_fixed

logger = logging.getLogger(__name__)

ec2_client = regional_client("ec2")

INTER_AZ_COST_THRESHOLD_USD = 30


def analyze_vpc() -> list[OptimizationRecommendation]:
    """VPC peering inefficiencies and cross-AZ data transfer."""
    return [
        *_analyze_vpc_peering_inefficiencies(),
        *_analyze_vpc_data_transfer_costs(),
    ]


def _analyze_vpc_peering_inefficiencies() -> list[OptimizationRecommendation]:
    """Orphaned (active with no route table references) or stale (pending-acceptance)
    VPC peering connections.
    """
    recommendations: list[OptimizationRecommendation] = []
    for conn in _get_vpc_peering_connections():
        conn_id = conn.get("VpcPeeringConnectionId")
        if not conn_id:
            continue
        try:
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
                # Route tables are visible only for VPCs of this account in this region.
                if not _both_sides_visible(conn):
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
        except Exception as error:
            skip_failed_resource("VPC", conn_id, error)
    return recommendations


def _get_vpc_peering_connections() -> list[dict[str, Any]]:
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


def _both_sides_visible(conn: dict[str, Any]) -> bool:
    """Both VPCs belong to one owner in the scanned region, so both route tables can be read."""
    requester = conn.get("RequesterVpcInfo") or {}
    accepter = conn.get("AccepterVpcInfo") or {}
    region = scan_region()
    return (
        bool(requester.get("OwnerId"))
        and requester.get("OwnerId") == accepter.get("OwnerId")
        and requester.get("Region", region) == region
        and accepter.get("Region", region) == region
    )


def _vpc_has_peering_routes(vpc_id: str, peering_connection_id: str) -> bool:
    # A failure raises: unknown routes must not make a peering look orphaned.
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]}
        if next_token:
            params["NextToken"] = next_token
        response = ec2_client.describe_route_tables(**params)
        for rt in response.get("RouteTables") or []:
            for route in rt.get("Routes") or []:
                if route.get("VpcPeeringConnectionId") == peering_connection_id:
                    return True
        next_token = response.get("NextToken")
        if not next_token:
            break
    return False


def _analyze_vpc_data_transfer_costs() -> list[OptimizationRecommendation]:
    """Cross-AZ data transfer cost from Cost Explorer, surfaced in VPC context."""
    recommendations: list[OptimizationRecommendation] = []
    try:
        if not _check_has_multi_az_vpcs():
            return recommendations

        region = scan_region()
        breakdown = (
            DataTransferOptimizationService(region=region)
            .get_data_transfer_cost_breakdown()
            .breakdown
        )
        inter_az_cost = breakdown.inter_az_cost
        if inter_az_cost >= INTER_AZ_COST_THRESHOLD_USD and inter_az_cost > 0:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"vpc-data-transfer-inter-az-{region}",
                    resource_type="DATA_TRANSFER",
                    current_configuration={
                        "category": "interAZ",
                        "region": region,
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
                    evidence="share",
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"Cross-AZ data transfer costs ${to_fixed(inter_az_cost, 2)}/month "
                        f"in {region}. VPCs span multiple Availability Zones. Consider "
                        "consolidating workloads to fewer AZs where high availability is "
                        "not required to reduce data transfer costs."
                    ),
                    auto_executable=False,
                    tags={},
                )
            )
    except Exception:
        raise
    return recommendations


def _check_has_multi_az_vpcs() -> bool:
    try:
        vpc_token: str | None = None
        while True:
            vpc_params: dict[str, Any] = {}
            if vpc_token:
                vpc_params["NextToken"] = vpc_token
            vpc_resp = ec2_client.describe_vpcs(**vpc_params)
            for vpc in vpc_resp.get("Vpcs") or []:
                vpc_id = vpc.get("VpcId")
                if not vpc_id:
                    continue
                azs: set[str] = set()
                sub_token: str | None = None
                while True:
                    sub_params: dict[str, Any] = {
                        "Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]
                    }
                    if sub_token:
                        sub_params["NextToken"] = sub_token
                    subnet_response = ec2_client.describe_subnets(**sub_params)
                    for subnet in subnet_response.get("Subnets") or []:
                        az = subnet.get("AvailabilityZone")
                        if az:
                            azs.add(az)
                    if len(azs) >= 2:
                        return True
                    sub_token = subnet_response.get("NextToken")
                    if not sub_token:
                        break
            vpc_token = vpc_resp.get("NextToken")
            if not vpc_token:
                break
        return False
    except Exception:
        raise
