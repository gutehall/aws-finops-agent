"""NAT Gateway Analyzer.

Analyzes NAT Gateways and VPC Endpoints for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Literal

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.identity import record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.utils.js_number import js_round, json_stringify, to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

ec2_client = regional_client("ec2")
cloudwatch_client = regional_client("cloudwatch")

NETWORK_PRICING = {
    "NAT_GATEWAY_HOUR": 0.045,
    "NAT_GATEWAY_DATA_GB": 0.045,
    "VPC_ENDPOINT_HOUR": 0.01,
    "VPC_ENDPOINT_DATA_GB": 0.01,
}

NAT_INSTANCE_PRICING = {
    "T3_NANO_MONTHLY": 3.8,
    "T3_MICRO_MONTHLY": 7.6,
}

NAT_INSTANCE_DATA_GB = 0.09

THRESHOLDS = {
    "IDLE_DAILY_GB": 0.1,
    "LOW_TRAFFIC_DAILY_GB": 15,
    "MULTI_AZ_MIN_NAT_COUNT": 2,
    "MIN_NAT_INSTANCE_SAVINGS": 10,
    "NAT_GATEWAY_MONTHLY_FIXED": 32.85,
}

UtilizationTier = Literal["IDLE", "LOW", "MODERATE", "HIGH"]


def _round2(value: float) -> float:
    """`Math.round(value * 100) / 100`."""
    return js_round(value * 100) / 100


def _sum_datapoints(response: dict[str, Any]) -> float:
    return float(sum(dp.get("Sum") or 0 for dp in response.get("Datapoints") or []))


class NatGatewayAnalyzer:
    def __init__(self) -> None:
        self.service_name = "NAT Gateway"
        self.version = "2.0.0"
        self.enabled = True
        self.priority = 7

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        start = time.monotonic()
        waste_detected: list[WasteDetectionResult] = []
        recommendations: list[RightSizingRecommendation] = []
        resource_count = 0
        total_monthly_cost = 0.0

        vpcs = self._get_all_vpcs()

        for vpc in vpcs:
            vpc_id = vpc.get("VpcId")
            if not vpc_id:
                continue

            try:
                nat_gateways = self._get_nat_gateways_for_vpc(vpc_id)
                vpc_endpoints = self._get_vpc_endpoints_for_vpc(vpc_id)

                resource_count += len(nat_gateways)

                subnet_ids = [ng["SubnetId"] for ng in nat_gateways if ng.get("SubnetId")]
                subnet_az_map = self._get_subnet_az_map(subnet_ids)

                for nat in nat_gateways:
                    nat_waste, nat_recs = self._analyze_nat_gateway(nat, vpc_id)
                    waste_detected.extend(nat_waste)
                    recommendations.extend(nat_recs)

                    # Estimate monthly cost for total (fixed hourly + data charges)
                    total_monthly_cost += THRESHOLDS["NAT_GATEWAY_MONTHLY_FIXED"]

                recommendations.extend(
                    self._analyze_multi_az_nat_gateways(vpc_id, nat_gateways, subnet_az_map)
                )

                endpoint_recs, endpoint_waste = self._analyze_vpc_endpoint_opportunities(
                    vpc_id, nat_gateways, vpc_endpoints
                )
                recommendations.extend(endpoint_recs)
                waste_detected.extend(endpoint_waste)
            except Exception:
                logger.exception("Error analyzing VPC %s:", vpc_id)

        return ServiceAnalysisResult(
            service_name=self.service_name,
            analyzed=True,
            resource_count=resource_count,
            total_monthly_cost=total_monthly_cost,
            recommendations=recommendations,
            waste_detected=waste_detected,
            metrics=ServiceMetrics(
                idle_resources=sum(1 for w in waste_detected if w.waste_type == "idle")
            ),
            analysis_time=(time.monotonic() - start) * 1000,
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return self.analyze().waste_detected

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return self.analyze().recommendations

    def _get_all_vpcs(self) -> list[dict[str, Any]]:
        try:
            vpcs: list[dict[str, Any]] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {}
                if next_token:
                    params["NextToken"] = next_token
                response = ec2_client.describe_vpcs(**params)
                vpcs.extend(response.get("Vpcs") or [])
                next_token = response.get("NextToken")
                if not next_token:
                    break
            return vpcs
        except Exception:
            logger.exception("Error getting VPCs")
            return []

    def _get_nat_gateways_for_vpc(self, vpc_id: str) -> list[dict[str, Any]]:
        try:
            nat_gateways: list[dict[str, Any]] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {
                    "Filter": [
                        {"Name": "vpc-id", "Values": [vpc_id]},
                        {"Name": "state", "Values": ["available"]},
                    ]
                }
                if next_token:
                    params["NextToken"] = next_token
                response = ec2_client.describe_nat_gateways(**params)
                page = list(response.get("NatGateways") or [])
                for nat in page:
                    record_identity(id=nat.get("NatGatewayId"), tags=nat.get("Tags"))
                nat_gateways.extend(page)
                next_token = response.get("NextToken")
                if not next_token:
                    break
            return nat_gateways
        except Exception:
            logger.exception("Error getting NAT Gateways for VPC %s:", vpc_id)
            return []

    def _get_vpc_endpoints_for_vpc(self, vpc_id: str) -> list[dict[str, Any]]:
        try:
            endpoints: list[dict[str, Any]] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {"Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]}
                if next_token:
                    params["NextToken"] = next_token
                response = ec2_client.describe_vpc_endpoints(**params)
                page = list(response.get("VpcEndpoints") or [])
                for endpoint in page:
                    record_identity(id=endpoint.get("VpcEndpointId"), tags=endpoint.get("Tags"))
                endpoints.extend(page)
                next_token = response.get("NextToken")
                if not next_token:
                    break
            return endpoints
        except Exception:
            logger.exception("Error getting VPC Endpoints for VPC %s:", vpc_id)
            return []

    def _get_subnet_az_map(self, subnet_ids: list[str]) -> dict[str, str]:
        if not subnet_ids:
            return {}
        try:
            response = ec2_client.describe_subnets(SubnetIds=subnet_ids)
            out: dict[str, str] = {}
            for subnet in response.get("Subnets") or []:
                if subnet.get("SubnetId") and subnet.get("AvailabilityZone"):
                    out[subnet["SubnetId"]] = subnet["AvailabilityZone"]
            return out
        except Exception:
            logger.exception("Error getting subnet AZ map")
            return {}

    @staticmethod
    def _get_utilization_tier(avg_daily_data_gb: float) -> UtilizationTier:
        if avg_daily_data_gb < THRESHOLDS["IDLE_DAILY_GB"]:
            return "IDLE"
        if avg_daily_data_gb < THRESHOLDS["LOW_TRAFFIC_DAILY_GB"]:
            return "LOW"
        if avg_daily_data_gb < 100:
            return "MODERATE"
        return "HIGH"

    def _analyze_nat_gateway(
        self, nat_gateway: dict[str, Any], vpc_id: str
    ) -> tuple[list[WasteDetectionResult], list[RightSizingRecommendation]]:
        waste: list[WasteDetectionResult] = []
        recs: list[RightSizingRecommendation] = []

        try:
            nat_id = nat_gateway.get("NatGatewayId")
            if not nat_id:
                return waste, recs

            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=7)

            bytes_out_response = cloudwatch_client.get_metric_statistics(
                Namespace="AWS/NatGateway",
                MetricName="BytesOutToDestination",
                Dimensions=[{"Name": "NatGatewayId", "Value": nat_id}],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Sum"],
            )
            total_bytes_out = _sum_datapoints(bytes_out_response)

            monthly_data_gb = (total_bytes_out / (1024 * 1024 * 1024)) * (30 / 7)
            avg_daily_data_gb = monthly_data_gb / 30

            monthly_hours = 24 * 30
            current_monthly_cost = (NETWORK_PRICING["NAT_GATEWAY_HOUR"] * monthly_hours) + (
                NETWORK_PRICING["NAT_GATEWAY_DATA_GB"] * monthly_data_gb
            )

            utilization_tier = self._get_utilization_tier(avg_daily_data_gb)

            base_configuration = json_stringify(
                {
                    "vpcId": vpc_id,
                    "state": nat_gateway.get("State"),
                    "avgDailyDataGB": to_fixed(avg_daily_data_gb, 2),
                    "currentMonthlyCost": _round2(current_monthly_cost),
                    "utilizationTier": utilization_tier,
                }
            )

            if utilization_tier == "IDLE":
                waste.append(
                    WasteDetectionResult(
                        resource_id=nat_id,
                        resource_type="NAT_GATEWAY",
                        waste_type="idle",
                        severity="high",
                        estimated_monthly_cost=_round2(current_monthly_cost),
                        description=(
                            "NAT Gateway has no traffic over the last 7 days "
                            f"({to_fixed(avg_daily_data_gb, 2)} GB/day)."
                        ),
                        recommendation="Consider terminating if no longer needed.",
                        auto_remediable=False,
                    )
                )
                return waste, recs

            if utilization_tier == "LOW":
                suggested_type = "t3.nano" if avg_daily_data_gb < 5 else "t3.micro"
                nat_instance_base = (
                    NAT_INSTANCE_PRICING["T3_NANO_MONTHLY"]
                    if suggested_type == "t3.nano"
                    else NAT_INSTANCE_PRICING["T3_MICRO_MONTHLY"]
                )
                nat_instance_data_cost = monthly_data_gb * NAT_INSTANCE_DATA_GB
                nat_instance_monthly_cost = nat_instance_base + nat_instance_data_cost
                savings = current_monthly_cost - nat_instance_monthly_cost

                if savings > THRESHOLDS["MIN_NAT_INSTANCE_SAVINGS"]:
                    recs.append(
                        RightSizingRecommendation(
                            resource_id=nat_id,
                            resource_type="NAT_GATEWAY",
                            current_configuration=base_configuration,
                            recommended_configuration=json_stringify(
                                {
                                    "convertToNatInstance": True,
                                    "suggestedType": suggested_type,
                                    "estimatedMonthlyCost": _round2(nat_instance_monthly_cost),
                                }
                            ),
                            estimated_monthly_savings=_round2(savings),
                            confidence="medium",
                            reasoning=(
                                f"NAT Gateway has low traffic ({to_fixed(avg_daily_data_gb, 2)} "
                                f"GB/day). Converting to NAT Instance ({suggested_type}) could "
                                f"save ~${to_fixed(savings, 2)}/month. Note: NAT Instance "
                                "requires maintenance and does not scale automatically."
                            ),
                        )
                    )
        except Exception:
            logger.exception("Error analyzing NAT Gateway %s:", nat_gateway.get("NatGatewayId"))

        return waste, recs

    def _analyze_multi_az_nat_gateways(
        self, vpc_id: str, nat_gateways: list[dict[str, Any]], subnet_az_map: dict[str, str]
    ) -> list[RightSizingRecommendation]:
        recs: list[RightSizingRecommendation] = []
        if len(nat_gateways) < THRESHOLDS["MULTI_AZ_MIN_NAT_COUNT"]:
            return recs

        # Insertion-ordered set, as a JavaScript Set.
        azs: dict[str, None] = {}
        for ng in nat_gateways:
            subnet_id = ng.get("SubnetId")
            az = subnet_az_map.get(subnet_id) if subnet_id else None
            if az:
                azs[az] = None
        if len(azs) < 2:
            return recs

        estimated_monthly_savings = (len(nat_gateways) - 1) * THRESHOLDS[
            "NAT_GATEWAY_MONTHLY_FIXED"
        ]

        recs.append(
            RightSizingRecommendation(
                resource_id=f"{vpc_id}/multi-az-nat",
                resource_type="NETWORK_ROUTING",
                current_configuration=json_stringify(
                    {
                        "vpcId": vpc_id,
                        "natGateways": len(nat_gateways),
                        "availabilityZones": list(azs),
                    }
                ),
                recommended_configuration=json_stringify(
                    {"consolidateToSingleNat": True, "estimatedNatCountAfterConsolidation": 1}
                ),
                estimated_monthly_savings=estimated_monthly_savings,
                confidence="medium",
                reasoning=(
                    f"VPC has NAT Gateways in {len(azs)} Availability Zones "
                    f"({len(nat_gateways)} total). For non-critical workloads, consolidating to a "
                    "single NAT Gateway can reduce costs by "
                    f"~${to_fixed(estimated_monthly_savings, 2)}/month."
                ),
            )
        )
        return recs

    def _analyze_vpc_endpoint_opportunities(
        self,
        vpc_id: str,
        nat_gateways: list[dict[str, Any]],
        vpc_endpoints: list[dict[str, Any]],
    ) -> tuple[list[RightSizingRecommendation], list[WasteDetectionResult]]:
        recommendations: list[RightSizingRecommendation] = []
        waste: list[WasteDetectionResult] = []

        try:
            if nat_gateways:
                nat_gateway = nat_gateways[0]
                nat_id = nat_gateway.get("NatGatewayId")
                if nat_id:
                    end_time = datetime.now(timezone.utc)
                    start_time = end_time - timedelta(days=30)

                    bytes_out_response = cloudwatch_client.get_metric_statistics(
                        Namespace="AWS/NatGateway",
                        MetricName="BytesOutToDestination",
                        Dimensions=[{"Name": "NatGatewayId", "Value": nat_id}],
                        StartTime=start_time,
                        EndTime=end_time,
                        Period=86400,
                        Statistics=["Sum"],
                    )
                    total_bytes_out = _sum_datapoints(bytes_out_response)

                    monthly_data_gb = total_bytes_out / (1024 * 1024 * 1024)
                    estimated_endpointable_traffic = monthly_data_gb * 0.4

                    if estimated_endpointable_traffic > 100:
                        nat_gateway_data_cost = (
                            NETWORK_PRICING["NAT_GATEWAY_DATA_GB"] * estimated_endpointable_traffic
                        )
                        interface_endpoint_cost = NETWORK_PRICING["VPC_ENDPOINT_HOUR"] * 24 * 30 * 2
                        interface_endpoint_data_cost = (
                            NETWORK_PRICING["VPC_ENDPOINT_DATA_GB"]
                            * estimated_endpointable_traffic
                            * 0.5
                        )
                        endpoint_monthly_cost = interface_endpoint_cost + interface_endpoint_data_cost
                        monthly_savings = nat_gateway_data_cost - endpoint_monthly_cost

                        if monthly_savings > 20:
                            recommendations.append(
                                RightSizingRecommendation(
                                    resource_id=f"{vpc_id}/network-routing",
                                    resource_type="NETWORK_ROUTING",
                                    current_configuration=json_stringify(
                                        {
                                            "vpcId": vpc_id,
                                            "natGateways": len(nat_gateways),
                                            "estimatedMonthlyDataGB": to_fixed(monthly_data_gb, 2),
                                            "natGatewayDataCost": to_fixed(nat_gateway_data_cost, 2),
                                            "natGatewayHourlyCost": to_fixed(
                                                NETWORK_PRICING["NAT_GATEWAY_HOUR"] * 24 * 30, 2
                                            ),
                                        }
                                    ),
                                    recommended_configuration=json_stringify(
                                        {
                                            "vpcEndpoints": (
                                                "S3 (Gateway - free), DynamoDB (Gateway - free), "
                                                "EC2/Lambda (Interface)"
                                            ),
                                            "estimatedMonthlyCost": to_fixed(
                                                endpoint_monthly_cost, 2
                                            ),
                                            "estimatedSavings": to_fixed(monthly_savings, 2),
                                        }
                                    ),
                                    estimated_monthly_savings=monthly_savings,
                                    evidence="share",
                                    confidence="medium",
                                    reasoning=(
                                        f"VPC Endpoints could save ~${to_fixed(monthly_savings, 2)}"
                                        "/month by avoiding NAT Gateway data charges for AWS "
                                        "services."
                                    ),
                                )
                            )

            for endpoint in vpc_endpoints:
                endpoint_waste = self._analyze_idle_endpoint(endpoint)
                if endpoint_waste:
                    waste.append(endpoint_waste)
        except Exception:
            logger.exception("Error analyzing VPC Endpoint opportunities for VPC %s:", vpc_id)

        return recommendations, waste

    def _analyze_idle_endpoint(self, endpoint: dict[str, Any]) -> WasteDetectionResult | None:
        endpoint_id = endpoint.get("VpcEndpointId")
        if endpoint.get("VpcEndpointType") != "Interface" or not endpoint_id:
            return None

        try:
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=30)

            bytes_response = cloudwatch_client.get_metric_statistics(
                Namespace="AWS/PrivateLinkEndpoints",
                MetricName="BytesProcessed",
                Dimensions=[{"Name": "VpcEndpointId", "Value": endpoint_id}],
                StartTime=start_time,
                EndTime=end_time,
                Period=86400,
                Statistics=["Sum"],
            )
            total_bytes = _sum_datapoints(bytes_response)

            monthly_data_gb = total_bytes / (1024 * 1024 * 1024)
            monthly_cost = (NETWORK_PRICING["VPC_ENDPOINT_HOUR"] * 24 * 30) + (
                NETWORK_PRICING["VPC_ENDPOINT_DATA_GB"] * monthly_data_gb
            )

            if monthly_data_gb < 1 and monthly_cost > 5:
                return WasteDetectionResult(
                    resource_id=endpoint_id,
                    resource_type="VPC_ENDPOINT",
                    waste_type="unused",
                    severity="medium",
                    estimated_monthly_cost=monthly_cost,
                    description=(
                        f"VPC Endpoint has minimal usage ({to_fixed(monthly_data_gb, 2)} GB/month)."
                    ),
                    recommendation=(
                        "Consider removing if no longer needed, or use NAT Gateway instead if "
                        "traffic is low."
                    ),
                    auto_remediable=False,
                )
        except Exception:
            pass  # Metrics might not be available, skip

        return None
