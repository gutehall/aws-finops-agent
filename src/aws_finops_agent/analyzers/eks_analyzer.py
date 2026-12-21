"""EKS Analyzer.

Analyzes EKS clusters and their node groups: idle and oversized clusters, Fargate versus
EC2 cost, Cluster Autoscaler settings, pod density, Spot savings, node group right-sizing
and cluster consolidation.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import OptimizationRecommendation, PriceSource
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_div, js_str, parse_float, to_fixed

logger = logging.getLogger(__name__)

eks_client = regional_client("eks")
ec2_client = regional_client("ec2")
cloudwatch_client = regional_client("cloudwatch")

# EKS pricing: $0.10 per hour per cluster + EC2/node costs
EKS_CLUSTER_HOURLY = 0.10
EKS_CLUSTER_MONTHLY = EKS_CLUSTER_HOURLY * 730

# Fargate pricing per vCPU-hour and GB-hour (fallback)
FARGATE_VCPU_PER_HOUR = 0.04048
FARGATE_MEMORY_GB_PER_HOUR = 0.004445

# Instance type pod capacity lookup (ENI-based calculations)
# Format: instanceType -> max pods
INSTANCE_POD_CAPACITY: dict[str, int] = {
    # t3 family
    "t3.nano": 4, "t3.micro": 4, "t3.small": 11, "t3.medium": 17, "t3.large": 35, "t3.xlarge": 58, "t3.2xlarge": 58,
    # t4g family (Graviton)
    "t4g.nano": 4, "t4g.micro": 4, "t4g.small": 11, "t4g.medium": 17, "t4g.large": 35, "t4g.xlarge": 58, "t4g.2xlarge": 58,
    # m5 family
    "m5.large": 29, "m5.xlarge": 58, "m5.2xlarge": 58, "m5.4xlarge": 234, "m5.8xlarge": 234, "m5.12xlarge": 234, "m5.16xlarge": 737, "m5.24xlarge": 737,
    # m6i family
    "m6i.large": 29, "m6i.xlarge": 58, "m6i.2xlarge": 58, "m6i.4xlarge": 234, "m6i.8xlarge": 234, "m6i.12xlarge": 234, "m6i.16xlarge": 737, "m6i.24xlarge": 737,
    # m7i family
    "m7i.large": 29, "m7i.xlarge": 58, "m7i.2xlarge": 58, "m7i.4xlarge": 234, "m7i.8xlarge": 234, "m7i.12xlarge": 234, "m7i.16xlarge": 737,
    # m7g family (Graviton3)
    "m7g.medium": 17, "m7g.large": 29, "m7g.xlarge": 58, "m7g.2xlarge": 58, "m7g.4xlarge": 234, "m7g.8xlarge": 234, "m7g.12xlarge": 234, "m7g.16xlarge": 737,
    # c5 family
    "c5.large": 29, "c5.xlarge": 58, "c5.2xlarge": 58, "c5.4xlarge": 234, "c5.9xlarge": 234, "c5.12xlarge": 234, "c5.18xlarge": 737, "c5.24xlarge": 737,
    # c6i family
    "c6i.large": 29, "c6i.xlarge": 58, "c6i.2xlarge": 58, "c6i.4xlarge": 234, "c6i.8xlarge": 234, "c6i.12xlarge": 234, "c6i.16xlarge": 737, "c6i.24xlarge": 737,
    # c7i family
    "c7i.large": 29, "c7i.xlarge": 58, "c7i.2xlarge": 58, "c7i.4xlarge": 234, "c7i.8xlarge": 234, "c7i.12xlarge": 234, "c7i.16xlarge": 737,
    # c7g family (Graviton3)
    "c7g.medium": 17, "c7g.large": 29, "c7g.xlarge": 58, "c7g.2xlarge": 58, "c7g.4xlarge": 234, "c7g.8xlarge": 234, "c7g.12xlarge": 234, "c7g.16xlarge": 737,
    # r5 family
    "r5.large": 29, "r5.xlarge": 58, "r5.2xlarge": 58, "r5.4xlarge": 234, "r5.8xlarge": 234, "r5.12xlarge": 234, "r5.16xlarge": 737, "r5.24xlarge": 737,
    # r6i family
    "r6i.large": 29, "r6i.xlarge": 58, "r6i.2xlarge": 58, "r6i.4xlarge": 234, "r6i.8xlarge": 234, "r6i.12xlarge": 234, "r6i.16xlarge": 737, "r6i.24xlarge": 737,
    # r7g family (Graviton3)
    "r7g.medium": 17, "r7g.large": 29, "r7g.xlarge": 58, "r7g.2xlarge": 58, "r7g.4xlarge": 234, "r7g.8xlarge": 234, "r7g.12xlarge": 234, "r7g.16xlarge": 737,
}  # fmt: skip


@dataclass(frozen=True)
class InstanceAlternative:
    family: str
    type: str
    vcpu: int
    memory_gb: int
    architecture: Literal["x86_64", "arm64"]


WorkloadType = Literal["compute-optimized", "general-purpose", "memory-optimized"]

# Alternative instance types for rightsizing recommendations
INSTANCE_ALTERNATIVES: dict[str, list[InstanceAlternative]] = {
    "compute-optimized": [
        InstanceAlternative("c6i", "c6i.large", 2, 4, "x86_64"),
        InstanceAlternative("c6i", "c6i.xlarge", 4, 8, "x86_64"),
        InstanceAlternative("c6i", "c6i.2xlarge", 8, 16, "x86_64"),
        InstanceAlternative("c7g", "c7g.large", 2, 4, "arm64"),
        InstanceAlternative("c7g", "c7g.xlarge", 4, 8, "arm64"),
        InstanceAlternative("c7g", "c7g.2xlarge", 8, 16, "arm64"),
    ],
    "general-purpose": [
        InstanceAlternative("m6i", "m6i.large", 2, 8, "x86_64"),
        InstanceAlternative("m6i", "m6i.xlarge", 4, 16, "x86_64"),
        InstanceAlternative("m6i", "m6i.2xlarge", 8, 32, "x86_64"),
        InstanceAlternative("m7g", "m7g.large", 2, 8, "arm64"),
        InstanceAlternative("m7g", "m7g.xlarge", 4, 16, "arm64"),
        InstanceAlternative("m7g", "m7g.2xlarge", 8, 32, "arm64"),
    ],
    "memory-optimized": [
        InstanceAlternative("r6i", "r6i.large", 2, 16, "x86_64"),
        InstanceAlternative("r6i", "r6i.xlarge", 4, 32, "x86_64"),
        InstanceAlternative("r6i", "r6i.2xlarge", 8, 64, "x86_64"),
        InstanceAlternative("r7g", "r7g.large", 2, 16, "arm64"),
        InstanceAlternative("r7g", "r7g.xlarge", 4, 32, "arm64"),
        InstanceAlternative("r7g", "r7g.2xlarge", 8, 64, "arm64"),
    ],
}


@dataclass
class ClusterAnalysisData:
    cluster: dict[str, Any]
    avg_cpu: float
    avg_memory: float
    total_nodes: int
    total_monthly_cost: float
    nodegroups: list[dict[str, Any]] = field(default_factory=list)
    fargate_profiles: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class NodegroupDetail:
    name: str
    instance_type: str
    node_count: int
    monthly_cost: float
    price_source: PriceSource
    min_size: int
    max_size: int
    desired_size: int
    capacity_type: str = "ON_DEMAND"


@dataclass
class SpotSavings:
    savings_percentage: float
    monthly_savings: float
    interruption_rate: float
    avg_spot_price: float
    price_source: PriceSource


def _dynamic_pricing() -> bool:
    value = get_config("ENABLE_DYNAMIC_PRICING")
    return value is not None and value.lower() == "true"


def analyze_eks_clusters() -> list[OptimizationRecommendation]:
    clusters = _get_all_eks_clusters()
    recommendations: list[OptimizationRecommendation] = []
    cluster_analysis_data: list[ClusterAnalysisData] = []

    for cluster in clusters:
        if not cluster.get("name"):
            continue
        try:
            cluster_recommendations, analysis_data = _analyze_eks_cluster(cluster)
            recommendations.extend(cluster_recommendations)
            if analysis_data:
                cluster_analysis_data.append(analysis_data)
        except Exception:
            logger.exception("Error analyzing EKS cluster %s", cluster.get("name"))

    # Perform cluster consolidation analysis across all clusters
    if len(cluster_analysis_data) > 1:
        recommendations.extend(_generate_cluster_consolidation_recommendations(cluster_analysis_data))

    return recommendations


def _get_all_eks_clusters() -> list[dict[str, Any]]:
    clusters: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"maxResults": 100}
        if next_token:
            params["nextToken"] = next_token
        response = eks_client.list_clusters(**params)
        for cluster_name in response.get("clusters") or []:
            try:
                described = eks_client.describe_cluster(name=cluster_name)
                if described.get("cluster"):
                    clusters.append(described["cluster"])
            except Exception as error:
                logger.warning("Error describing cluster %s: %s", cluster_name, error)
        next_token = response.get("nextToken")
        if not next_token:
            break
    return clusters


def _analyze_eks_cluster(
    cluster: dict[str, Any],
) -> tuple[list[OptimizationRecommendation], ClusterAnalysisData | None]:
    name = cluster.get("name")
    if not name or not cluster.get("arn"):
        return [], None

    recommendations: list[OptimizationRecommendation] = []

    # Check for exclusion tags
    tags: dict[str, str] = cluster.get("tags") or {}
    record_identity(id=name, tags=tags)
    if is_excluded(tags):
        return [], None

    nodegroups = _get_all_nodegroups(name)
    fargate_profiles = _get_all_fargate_profiles(name)

    # Calculate cluster cost (base cost + node costs)
    cluster_base_cost = EKS_CLUSTER_MONTHLY
    total_node_cost = 0.0
    total_nodes = 0
    region = scan_region()
    nodegroup_details: list[NodegroupDetail] = []
    node_quotes: list[PriceQuote] = []

    for nodegroup in nodegroups:
        scaling = nodegroup.get("scalingConfig")
        if not scaling:
            continue
        desired_size = scaling.get("desiredSize") or 0
        min_size = scaling.get("minSize") or 0
        max_size = scaling.get("maxSize") or 0
        instance_type = _first_instance_type(nodegroup)

        if instance_type != "unknown":
            try:
                if _dynamic_pricing():
                    node_quote = get_pricing_service().quote_on_demand_price(
                        "AmazonEC2", instance_type, region
                    )
                else:
                    node_quote = legacy_price(50)  # Rough estimate
            except Exception as error:
                logger.warning("Failed to get pricing for %s, using estimate: %s", instance_type, error)
                node_quote = legacy_price(50)  # Fallback estimate
        else:
            node_quote = legacy_price(50)  # Default estimate

        node_quotes.append(node_quote)
        nodegroup_cost = desired_size * node_quote.price
        total_node_cost += nodegroup_cost
        total_nodes += desired_size
        nodegroup_details.append(
            NodegroupDetail(
                name=nodegroup.get("nodegroupName") or "unknown",
                instance_type=instance_type,
                node_count=desired_size,
                monthly_cost=nodegroup_cost,
                price_source=node_quote.source,
                min_size=min_size,
                max_size=max_size,
                desired_size=desired_size,
                capacity_type=nodegroup.get("capacityType") or "ON_DEMAND",
            )
        )

    total_monthly_cost = cluster_base_cost + total_node_cost

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    # Container Insights metric names; they exist only when Container Insights is on.
    cpu_metrics = _get_eks_metrics(name, "node_cpu_utilization", start_time, end_time)
    memory_metrics = _get_eks_metrics(name, "node_memory_utilization", start_time, end_time)
    avg_cpu = _calculate_average(cpu_metrics)
    avg_memory = _calculate_average(memory_metrics)
    pod_metrics = _get_eks_metrics(name, "node_number_of_running_pods", start_time, end_time)
    # No datapoints (Container Insights off, or the query failed) is no evidence of low use:
    # no idle, oversized, consolidation or utilization-based node findings.
    has_metrics = bool(cpu_metrics) and bool(memory_metrics)

    analysis_data = None if not has_metrics else ClusterAnalysisData(
        cluster=cluster,
        avg_cpu=avg_cpu,
        avg_memory=avg_memory,
        total_nodes=total_nodes,
        total_monthly_cost=total_monthly_cost,
        nodegroups=nodegroups,
        fargate_profiles=fargate_profiles,
    )

    # Check for idle cluster
    if has_metrics and avg_cpu < 5 and avg_memory < 5:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="EKS",
                current_configuration={
                    "clusterName": name,
                    "nodegroups": len(nodegroups),
                    "fargateProfiles": len(fargate_profiles),
                    "totalNodes": total_nodes,
                    "monthlyCost": total_monthly_cost,
                    "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                    "avgMemoryUtilization": to_fixed(avg_memory, 2) + "%",
                },
                recommended_configuration={},
                estimated_monthly_savings=total_monthly_cost,
                price_source="legacy-table",  # includes the embedded EKS_CLUSTER_MONTHLY fee
                confidence="HIGH",
                action_type="TERMINATE",
                reasoning=(
                    f"EKS cluster has {js_str(total_nodes)} nodes with very low utilization "
                    f"(CPU: {to_fixed(avg_cpu, 2)}%, Memory: {to_fixed(avg_memory, 2)}%). "
                    "Consider terminating if no longer needed."
                ),
                auto_executable=False,
                tags=tags,
            )
        )

    # Check for oversized cluster with sophisticated right-sizing
    if has_metrics and avg_cpu < 30 and avg_memory < 30 and total_nodes > 0:
        cpu_based_nodes = math.ceil(total_nodes * (avg_cpu / 100) * 1.2)  # 20% headroom
        memory_based_nodes = math.ceil(total_nodes * (avg_memory / 100) * 1.2)
        recommended_nodes = max(1, max(cpu_based_nodes, memory_based_nodes))

        avg_node_cost = total_node_cost / total_nodes if total_nodes > 0 else 0
        recommended_node_cost = recommended_nodes * avg_node_cost
        savings = total_node_cost - recommended_node_cost

        if savings > 10 and recommended_nodes < total_nodes:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=name,
                    resource_type="EKS",
                    current_configuration={
                        "totalNodes": total_nodes,
                        "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                        "avgMemoryUtilization": to_fixed(avg_memory, 2) + "%",
                        "monthlyCost": total_monthly_cost,
                    },
                    recommended_configuration={
                        "totalNodes": recommended_nodes,
                        "estimatedMonthlyCost": cluster_base_cost + recommended_node_cost,
                    },
                    estimated_monthly_savings=savings,
                    price_source=combined_source(*node_quotes),
                    confidence="HIGH" if avg_cpu < 20 and avg_memory < 20 else "MEDIUM",
                    action_type="SCALE",
                    reasoning=(
                        "EKS cluster is oversized with low utilization "
                        f"(CPU: {to_fixed(avg_cpu, 2)}%, Memory: {to_fixed(avg_memory, 2)}%). "
                        f"Right-sizing from {js_str(total_nodes)} to {js_str(recommended_nodes)} "
                        f"nodes would save ${to_fixed(savings, 2)}/month."
                    ),
                    auto_executable=False,
                    tags=tags,
                )
            )

    # Fargate vs EC2 cost comparison
    if fargate_profiles and nodegroups:
        recommendations.extend(
            _analyze_fargate_vs_ec2(name, nodegroups, fargate_profiles, avg_cpu, avg_memory, tags)
        )

    # Cluster Autoscaler analysis
    recommendations.extend(_analyze_cluster_autoscaler(name, nodegroup_details, tags))

    # Pod density optimization
    recommendations.extend(_analyze_pod_density(name, nodegroup_details, pod_metrics, tags))

    # Add spot instance recommendations for cost savings
    for detail in nodegroup_details:
        # A SPOT nodegroup already runs on Spot.
        if detail.capacity_type == "SPOT":
            continue
        if detail.node_count > 0 and detail.instance_type != "unknown":
            try:
                spot = _calculate_spot_instance_savings(
                    detail.instance_type, region, detail.node_count
                )
                if spot.savings_percentage > 30 and spot.monthly_savings > 20:
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=f"{name}/{detail.instance_type}",
                            resource_type="EKS",
                            current_configuration={
                                "instanceType": detail.instance_type,
                                "nodeCount": detail.node_count,
                                "launchType": "On-Demand",
                                "monthlyCost": detail.monthly_cost,
                            },
                            recommended_configuration={
                                "launchType": "Spot",
                                "estimatedMonthlyCost": detail.monthly_cost - spot.monthly_savings,
                            },
                            estimated_monthly_savings=spot.monthly_savings,
                            price_source=spot.price_source,
                            confidence="HIGH" if spot.interruption_rate < 5 else "MEDIUM",
                            action_type="MODIFY",
                            reasoning=(
                                f"Consider using Spot instances for {detail.instance_type} nodes. "
                                f"Estimated {to_fixed(spot.savings_percentage, 1)}% savings "
                                f"(${to_fixed(spot.monthly_savings, 2)}/month) with "
                                f"{to_fixed(spot.interruption_rate, 1)}% interruption rate. "
                                "Suitable for fault-tolerant workloads."
                            ),
                            auto_executable=False,
                            tags=tags,
                        )
                    )
            except Exception as error:
                logger.warning(
                    "Error calculating spot savings for %s: %s", detail.instance_type, error
                )

    # Analyze individual nodegroups with enhanced rightsizing (needs utilization data)
    for nodegroup in nodegroups if has_metrics else []:
        if not nodegroup.get("nodegroupName"):
            continue
        recommendations.extend(_analyze_nodegroup(name, nodegroup, avg_cpu, avg_memory, tags))

    return recommendations, analysis_data


def _first_instance_type(nodegroup: dict[str, Any]) -> str:
    instance_types = nodegroup.get("instanceTypes") or []
    return (instance_types[0] if instance_types else None) or "unknown"


def _get_all_nodegroups(cluster_name: str) -> list[dict[str, Any]]:
    nodegroups: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"clusterName": cluster_name, "maxResults": 100}
        if next_token:
            params["nextToken"] = next_token
        response = eks_client.list_nodegroups(**params)
        for nodegroup_name in response.get("nodegroups") or []:
            try:
                described = eks_client.describe_nodegroup(
                    clusterName=cluster_name, nodegroupName=nodegroup_name
                )
                if described.get("nodegroup"):
                    nodegroups.append(described["nodegroup"])
            except Exception as error:
                logger.warning("Error describing nodegroup %s: %s", nodegroup_name, error)
        next_token = response.get("nextToken")
        if not next_token:
            break
    return nodegroups


def _get_all_fargate_profiles(cluster_name: str) -> list[dict[str, Any]]:
    """Every Fargate profile of a cluster; a failed listing keeps what was found so far."""
    profiles: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"clusterName": cluster_name, "maxResults": 100}
            if next_token:
                params["nextToken"] = next_token
            response = eks_client.list_fargate_profiles(**params)
            for profile_name in response.get("fargateProfileNames") or []:
                try:
                    described = eks_client.describe_fargate_profile(
                        clusterName=cluster_name, fargateProfileName=profile_name
                    )
                    if described.get("fargateProfile"):
                        profiles.append(described["fargateProfile"])
                except Exception as error:
                    logger.warning("Error describing Fargate profile %s: %s", profile_name, error)
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception:
        pass  # Cluster might not have Fargate profiles enabled
    return profiles


def _analyze_fargate_vs_ec2(
    cluster_name: str,
    nodegroups: list[dict[str, Any]],
    fargate_profiles: list[dict[str, Any]],
    avg_cpu: float,
    avg_memory: float,
    cluster_tags: dict[str, str],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    region = scan_region()

    try:
        use_dynamic_pricing = _dynamic_pricing()

        fargate_vcpu_price = FARGATE_VCPU_PER_HOUR
        fargate_memory_price = FARGATE_MEMORY_GB_PER_HOUR
        quotes: list[PriceQuote] = [
            legacy_price(fargate_vcpu_price),
            legacy_price(fargate_memory_price),
        ]

        if use_dynamic_pricing:
            try:
                pricing = get_pricing_service()
                vcpu_quote = pricing.quote_fargate_price("vcpu", region)
                memory_quote = pricing.quote_fargate_price("memory", region)
                fargate_vcpu_price = vcpu_quote.price
                fargate_memory_price = memory_quote.price
                quotes[0:2] = [vcpu_quote, memory_quote]
            except Exception as error:
                logger.warning("Failed to get Fargate pricing, using fallback: %s", error)

        # Estimate typical Fargate pod (0.25 vCPU, 0.5 GB)
        typical_pod_hourly = (0.25 * fargate_vcpu_price) + (0.5 * fargate_memory_price)
        typical_pod_monthly = typical_pod_hourly * 730

        # Calculate EC2 cost per pod based on node utilization
        total_ec2_node_cost = 0.0
        total_nodes = 0
        for nodegroup in nodegroups:
            scaling = nodegroup.get("scalingConfig")
            if not scaling:
                continue
            desired_size = scaling.get("desiredSize") or 0
            instance_type = _first_instance_type(nodegroup)
            if instance_type != "unknown" and desired_size > 0:
                try:
                    node_quote = (
                        get_pricing_service().quote_on_demand_price(
                            "AmazonEC2", instance_type, region
                        )
                        if use_dynamic_pricing
                        else legacy_price(50)
                    )
                    quotes.append(node_quote)
                    total_ec2_node_cost += node_quote.price * desired_size
                    total_nodes += desired_size
                except Exception as error:
                    logger.warning("Failed to get pricing for %s: %s", instance_type, error)

        # Estimate pods per node (assuming 70% pod density utilization)
        avg_pods_per_node = 20  # Conservative estimate
        total_estimated_pods = total_nodes * avg_pods_per_node * 0.7
        ec2_cost_per_pod = (
            total_ec2_node_cost / total_estimated_pods if total_estimated_pods > 0 else 0
        )

        if ec2_cost_per_pod > 0 and total_estimated_pods > 10:
            cost_difference = typical_pod_monthly - ec2_cost_per_pod
            cost_difference_pct = js_div(cost_difference, typical_pod_monthly) * 100

            # Recommend EC2 if Fargate is significantly more expensive (>20%)
            if cost_difference_pct > 20 and len(fargate_profiles) > 0:
                potential_savings = cost_difference * total_estimated_pods
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=f"{cluster_name}/fargate-profiles",
                        resource_type="EKS",
                        current_configuration={
                            "fargateProfiles": len(fargate_profiles),
                            "estimatedPods": total_estimated_pods,
                            "costPerPodMonthly": to_fixed(typical_pod_monthly, 4),
                            "launchType": "Fargate",
                        },
                        recommended_configuration={
                            "launchType": "EC2 Node Groups",
                            "estimatedCostPerPodMonthly": to_fixed(ec2_cost_per_pod, 4),
                            "reasoning": (
                                "EC2 node groups offer better cost efficiency for long-running "
                                "workloads"
                            ),
                        },
                        estimated_monthly_savings=max(0, potential_savings),
                        price_source=combined_source(*quotes),
                        confidence="MEDIUM",
                        action_type="MODIFY",
                        reasoning=(
                            f"Fargate costs approximately ${to_fixed(typical_pod_monthly, 4)}"
                            f"/pod/month vs EC2 at ${to_fixed(ec2_cost_per_pod, 4)}/pod/month "
                            f"({to_fixed(abs(cost_difference_pct), 1)}% more expensive). For "
                            f"{to_fixed(total_estimated_pods, 0)} estimated pods running "
                            "continuously, migrating to EC2 node groups could save "
                            f"${to_fixed(potential_savings, 2)}/month. Fargate is better suited "
                            "for sporadic, batch, or highly variable workloads."
                        ),
                        auto_executable=False,
                        tags=cluster_tags,
                    )
                )

            # Recommend Fargate if EC2 is significantly more expensive (>30% for long-running).
            # Unreachable as in the TypeScript analyzer: this runs only with Fargate profiles.
            if cost_difference_pct < -30 and len(fargate_profiles) == 0 and total_nodes > 0:
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=f"{cluster_name}/ec2-nodegroups",
                        resource_type="EKS",
                        current_configuration={
                            "nodeGroups": len(nodegroups),
                            "totalNodes": total_nodes,
                            "estimatedPods": total_estimated_pods,
                            "costPerPodMonthly": to_fixed(ec2_cost_per_pod, 4),
                            "launchType": "EC2",
                        },
                        recommended_configuration={
                            "launchType": "Fargate for variable workloads",
                            "estimatedCostPerPodMonthly": to_fixed(typical_pod_monthly, 4),
                        },
                        estimated_monthly_savings=0,  # Consider operational benefits
                        confidence="LOW",
                        action_type="MODIFY",
                        reasoning=(
                            "Consider Fargate for workloads with variable or sporadic usage "
                            "patterns. While per-pod cost is higher "
                            f"(${to_fixed(typical_pod_monthly, 4)} vs "
                            f"${to_fixed(ec2_cost_per_pod, 4)}), Fargate eliminates node "
                            "management overhead and scales to zero. Best for: batch jobs, CI/CD "
                            "pipelines, and microservices with unpredictable traffic. Not "
                            "recommended for steady-state workloads."
                        ),
                        auto_executable=False,
                        tags=cluster_tags,
                    )
                )
    except Exception as error:
        logger.warning("Error analyzing Fargate vs EC2: %s", error)

    return recommendations


def _analyze_cluster_autoscaler(
    cluster_name: str,
    nodegroup_details: list[NodegroupDetail],
    cluster_tags: dict[str, str],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []

    for detail in nodegroup_details:
        name = detail.name
        min_size, max_size = detail.min_size, detail.max_size
        desired_size, node_count = detail.desired_size, detail.node_count

        # Check for static sizing (min = max = desired)
        if min_size == max_size and max_size == desired_size and node_count > 0:
            rec_min = max(1, math.floor(desired_size * 0.5))
            rec_max = math.ceil(desired_size * 1.5)
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"{cluster_name}/{name}",
                    resource_type="EKS",
                    current_configuration={
                        "nodegroupName": name,
                        "minSize": min_size,
                        "maxSize": max_size,
                        "desiredSize": desired_size,
                        "scalingEnabled": False,
                    },
                    recommended_configuration={
                        "minSize": rec_min,
                        "maxSize": rec_max,
                        "scalingEnabled": True,
                        "recommendation": "Enable Cluster Autoscaler",
                    },
                    estimated_monthly_savings=0,  # Indirect savings through better utilization
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"Node group has static sizing (min={js_str(min_size)}, "
                        f"max={js_str(max_size)}, desired={js_str(desired_size)}), preventing "
                        "automatic scaling. Enable Cluster Autoscaler and configure appropriate "
                        "min/max boundaries to optimize costs during low-traffic periods. "
                        f"Recommended: min={js_str(rec_min)}, max={js_str(rec_max)} to allow "
                        "50% scale-down and 50% scale-up capacity."
                    ),
                    auto_executable=False,
                    tags=cluster_tags,
                )
            )

        # Check if hitting max capacity frequently (desired = max)
        if desired_size == max_size and max_size > min_size and node_count > 0:
            new_max = math.ceil(max_size * 1.3)
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"{cluster_name}/{name}",
                    resource_type="EKS",
                    current_configuration={
                        "nodegroupName": name,
                        "minSize": min_size,
                        "maxSize": max_size,
                        "desiredSize": desired_size,
                        "atMaxCapacity": True,
                    },
                    recommended_configuration={
                        "maxSize": new_max,
                        "recommendation": "Increase max capacity",
                    },
                    estimated_monthly_savings=0,
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"Node group is at maximum capacity (desired={js_str(desired_size)}, "
                        f"max={js_str(max_size)}), potentially causing pod scheduling failures. "
                        f"Increase max size to {js_str(new_max)} to provide headroom for traffic "
                        "spikes. Also consider adding overprovisioning pods for faster scaling "
                        "response."
                    ),
                    auto_executable=False,
                    tags=cluster_tags,
                )
            )

        # Check for overly restrictive min size
        if min_size > 0 and min_size < desired_size < min_size * 1.3 and node_count > 0:
            recommended_min = max(1, math.floor(min_size * 0.7))
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"{cluster_name}/{name}",
                    resource_type="EKS",
                    current_configuration={
                        "nodegroupName": name,
                        "minSize": min_size,
                        "desiredSize": desired_size,
                        "underutilizedCapacity": True,
                    },
                    recommended_configuration={
                        "minSize": recommended_min,
                        "recommendation": "Lower minimum node count",
                    },
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    action_type="MODIFY",
                    reasoning=(
                        f"Node group minimum ({js_str(min_size)}) is close to desired size "
                        f"({js_str(desired_size)}), limiting scale-down opportunities. Consider "
                        f"reducing minimum to {js_str(recommended_min)} to allow Cluster "
                        "Autoscaler to scale down during off-peak hours. Ensure this aligns with "
                        "your high-availability requirements."
                    ),
                    auto_executable=False,
                    tags=cluster_tags,
                )
            )

    return recommendations


def _analyze_pod_density(
    cluster_name: str,
    nodegroup_details: list[NodegroupDetail],
    pod_metrics: list[dict[str, Any]],
    cluster_tags: dict[str, str],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    region = scan_region()

    for detail in nodegroup_details:
        name, instance_type = detail.name, detail.instance_type
        node_count, monthly_cost = detail.node_count, detail.monthly_cost
        if node_count == 0 or instance_type == "unknown":
            continue

        max_pod_capacity = INSTANCE_POD_CAPACITY.get(instance_type)
        if not max_pod_capacity:
            continue

        # Running pods per node from Container Insights; without it there is nothing to judge.
        if not pod_metrics:
            continue
        avg_pods_per_node = _calculate_average(pod_metrics)
        pod_density = (avg_pods_per_node / max_pod_capacity) * 100

        # If pod density is low (< 40%), recommend smaller instance type
        if pod_density < 40 and avg_pods_per_node < 20:
            alternatives = _find_alternative_instance_types(
                instance_type, avg_pods_per_node, max_pod_capacity, region
            )
            if alternatives:
                best = alternatives[0]
                potential_savings = monthly_cost - best["estimatedMonthlyCost"]
                if potential_savings > 5:
                    new_density = to_fixed((avg_pods_per_node / best["maxPods"]) * 100, 1)
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=f"{cluster_name}/{name}",
                            resource_type="EKS",
                            current_configuration={
                                "nodegroupName": name,
                                "instanceType": instance_type,
                                "maxPodCapacity": max_pod_capacity,
                                "avgPodsPerNode": to_fixed(avg_pods_per_node, 1),
                                "podDensityUtilization": to_fixed(pod_density, 1) + "%",
                                "monthlyCost": monthly_cost,
                            },
                            recommended_configuration={
                                "instanceType": best["instanceType"],
                                "maxPodCapacity": best["maxPods"],
                                "estimatedMonthlyCost": best["estimatedMonthlyCost"],
                                "podDensityUtilization": new_density + "%",
                            },
                            estimated_monthly_savings=potential_savings,
                            price_source=combined_source(
                                PriceQuote(monthly_cost, detail.price_source),
                                PriceQuote(0, best["priceSource"]),
                            ),
                            confidence="MEDIUM" if avg_pods_per_node > 5 else "LOW",
                            action_type="RESIZE",
                            reasoning=(
                                f"Low pod density ({to_fixed(pod_density, 1)}%): Running "
                                f"{to_fixed(avg_pods_per_node, 1)} pods on nodes with "
                                f"{js_str(max_pod_capacity)} pod capacity. Instance type "
                                f"{instance_type} is over-provisioned for the workload. "
                                f"Switching to {best['instanceType']} (max "
                                f"{js_str(best['maxPods'])} pods) would improve pod density to "
                                f"{new_density}% and save ${to_fixed(potential_savings, 2)}"
                                "/month while maintaining adequate capacity."
                            ),
                            auto_executable=False,
                            tags=cluster_tags,
                        )
                    )

        # If pod density is very high (> 85%), warn about potential capacity issues
        if pod_density > 85:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"{cluster_name}/{name}",
                    resource_type="EKS",
                    current_configuration={
                        "nodegroupName": name,
                        "instanceType": instance_type,
                        "maxPodCapacity": max_pod_capacity,
                        "avgPodsPerNode": to_fixed(avg_pods_per_node, 1),
                        "podDensityUtilization": to_fixed(pod_density, 1) + "%",
                    },
                    recommended_configuration={
                        "recommendation": "Increase instance size or add nodes",
                        "warning": "High pod density may cause scheduling issues",
                    },
                    estimated_monthly_savings=0,
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"High pod density ({to_fixed(pod_density, 1)}%): Running "
                        f"{to_fixed(avg_pods_per_node, 1)} pods approaching the "
                        f"{js_str(max_pod_capacity)} pod limit. This leaves little room for new "
                        "pod scheduling and may cause deployment failures. Consider using larger "
                        "instance types with higher pod capacity or scaling out the node group."
                    ),
                    auto_executable=False,
                    tags=cluster_tags,
                )
            )

    return recommendations


def _find_alternative_instance_types(
    current_instance_type: str, avg_pods_per_node: float, current_max_pods: int, region: str
) -> list[dict[str, Any]]:
    """Up to three cheaper-first instance types whose pod capacity fits the workload."""
    alternatives: list[dict[str, Any]] = []
    try:
        use_dynamic_pricing = _dynamic_pricing()
        target_pod_capacity = math.ceil(avg_pods_per_node * 1.3)  # 30% headroom

        for instance_type, max_pods in INSTANCE_POD_CAPACITY.items():
            # Skip if pod capacity is too low or same as current
            if max_pods < target_pod_capacity or instance_type == current_instance_type:
                continue
            # Only consider instance types that are smaller or similarly sized
            if max_pods > current_max_pods * 0.8:
                continue
            try:
                quote = (
                    get_pricing_service().quote_on_demand_price("AmazonEC2", instance_type, region)
                    if use_dynamic_pricing
                    else legacy_price(50)
                )
                alternatives.append({
                    "instanceType": instance_type,
                    "maxPods": max_pods,
                    "estimatedMonthlyCost": quote.price,
                    "priceSource": quote.source,
                })
            except Exception:
                pass  # Best effort: ignore this failure.

        # Sort by cost (cheapest first)
        alternatives.sort(key=lambda a: a["estimatedMonthlyCost"])
        return alternatives[:3]
    except Exception as error:
        logger.warning("Error finding alternative instance types: %s", error)
        return []


def _analyze_nodegroup(
    cluster_name: str,
    nodegroup: dict[str, Any],
    avg_cpu: float,
    avg_memory: float,
    cluster_tags: dict[str, str],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    nodegroup_name = nodegroup.get("nodegroupName")
    scaling = nodegroup.get("scalingConfig")
    if not nodegroup_name or not scaling:
        return []

    desired_size = scaling.get("desiredSize") or 0
    instance_type = _first_instance_type(nodegroup)
    region = scan_region()
    resource_id = f"{cluster_name}/{nodegroup_name}"

    # Check for idle nodegroup
    if desired_size == 0:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="EKS",
                current_configuration={
                    "nodegroupName": nodegroup_name,
                    "desiredSize": 0,
                    "instanceType": instance_type,
                },
                recommended_configuration={},
                estimated_monthly_savings=0,  # No cost if already at 0
                confidence="LOW",
                action_type="TERMINATE",
                reasoning="Nodegroup has 0 desired nodes. Consider removing if not needed.",
                auto_executable=False,
                tags=cluster_tags,
            )
        )
        return recommendations

    # Enhanced rightsizing with multi-instance type analysis
    if instance_type != "unknown" and desired_size > 0:
        try:
            use_dynamic_pricing = _dynamic_pricing()
            pricing = get_pricing_service()

            current_quote = (
                pricing.quote_on_demand_price("AmazonEC2", instance_type, region)
                if use_dynamic_pricing
                else legacy_price(50)
            )
            current_monthly_cost = current_quote.price * desired_size

            # Determine workload profile based on CPU/Memory ratio
            cpu_memory_ratio = avg_cpu / avg_memory if avg_memory > 0 else 1
            workload_type: WorkloadType = "general-purpose"
            if cpu_memory_ratio > 1.5:
                workload_type = "compute-optimized"
            elif cpu_memory_ratio < 0.7:
                workload_type = "memory-optimized"

            best_alternatives: list[dict[str, Any]] = []
            for alt in INSTANCE_ALTERNATIVES.get(workload_type) or []:
                try:
                    alt_quote = (
                        pricing.quote_on_demand_price("AmazonEC2", alt.type, region)
                        if use_dynamic_pricing
                        else legacy_price(50)
                    )
                    alt_monthly_cost = alt_quote.price * desired_size
                    savings = current_monthly_cost - alt_monthly_cost
                    if savings > 10:
                        best_alternatives.append({
                            "instanceType": alt.type,
                            "monthlyCost": alt_monthly_cost,
                            "savings": savings,
                            "architecture": alt.architecture,
                            "family": alt.family,
                            "priceSource": combined_source(current_quote, alt_quote),
                        })
                except Exception:
                    pass  # Best effort: ignore this failure.

            # Sort by savings (highest first)
            best_alternatives.sort(key=lambda a: -a["savings"])

            if best_alternatives:
                best = best_alternatives[0]
                is_graviton = best["architecture"] == "arm64"
                label = (
                    "CPU-intensive"
                    if workload_type == "compute-optimized"
                    else "Memory-intensive"
                    if workload_type == "memory-optimized"
                    else "Balanced"
                )
                pct = to_fixed(js_div(best["savings"], current_monthly_cost) * 100, 1)
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=resource_id,
                        resource_type="EKS",
                        current_configuration={
                            "nodegroupName": nodegroup_name,
                            "instanceType": instance_type,
                            "nodeCount": desired_size,
                            "monthlyCost": current_monthly_cost,
                            "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                            "avgMemoryUtilization": to_fixed(avg_memory, 2) + "%",
                            "workloadType": workload_type,
                        },
                        recommended_configuration={
                            "instanceType": best["instanceType"],
                            "architecture": best["architecture"],
                            "family": best["family"],
                            "estimatedMonthlyCost": best["monthlyCost"],
                            "alternativeOptions": [
                                {
                                    "type": a["instanceType"],
                                    "savings": f"${to_fixed(a['savings'], 2)}/month",
                                    "architecture": a["architecture"],
                                }
                                for a in best_alternatives[:3]
                            ],
                        },
                        estimated_monthly_savings=best["savings"],
                        price_source=best["priceSource"],
                        confidence="HIGH" if avg_cpu > 10 and avg_memory > 10 else "MEDIUM",
                        action_type="RESIZE",
                        reasoning=(
                            f"{label} workload detected (CPU: {to_fixed(avg_cpu, 1)}%, Memory: "
                            f"{to_fixed(avg_memory, 1)}%). Current {instance_type} nodes can be "
                            f"optimized. Recommended: {best['instanceType']} ({best['family']} "
                            f"family, {best['architecture']} architecture)"
                            + (
                                " - Graviton-based instance offers better price-performance"
                                if is_graviton
                                else ""
                            )
                            + f". This would save ${to_fixed(best['savings'], 2)}/month "
                            f"({pct}% reduction)."
                            + (
                                " Note: Verify application ARM64 compatibility before migration."
                                if is_graviton
                                else ""
                            )
                        ),
                        auto_executable=False,
                        tags=cluster_tags,
                    )
                )

            # Check for burstable instance opportunity
            if avg_cpu < 20 and not instance_type.startswith("t3") and not instance_type.startswith(
                "t4g"
            ):
                burstable_option = "t4g.medium" if avg_cpu < 15 else "t4g.large"  # Graviton t4g
                try:
                    burstable_quote = (
                        pricing.quote_on_demand_price("AmazonEC2", burstable_option, region)
                        if use_dynamic_pricing
                        else legacy_price(30)
                    )
                    burstable_monthly_cost = burstable_quote.price * desired_size
                    burstable_savings = current_monthly_cost - burstable_monthly_cost
                    if burstable_savings > 20:
                        recommendations.append(
                            OptimizationRecommendation(
                                resource_id=resource_id,
                                resource_type="EKS",
                                current_configuration={
                                    "nodegroupName": nodegroup_name,
                                    "instanceType": instance_type,
                                    "avgCpuUtilization": to_fixed(avg_cpu, 2) + "%",
                                    "currentMonthlyCost": current_monthly_cost,
                                },
                                recommended_configuration={
                                    "instanceType": burstable_option,
                                    "instanceFamily": "Burstable (t4g - Graviton2)",
                                    "estimatedMonthlyCost": burstable_monthly_cost,
                                },
                                estimated_monthly_savings=burstable_savings,
                                price_source=combined_source(current_quote, burstable_quote),
                                confidence="HIGH" if avg_cpu < 15 else "MEDIUM",
                                action_type="RESIZE",
                                reasoning=(
                                    f"Low average CPU utilization ({to_fixed(avg_cpu, 1)}%) "
                                    "indicates burstable instances may be suitable. "
                                    f"{burstable_option} (Graviton2-based) provides baseline "
                                    "performance with burst capability at significantly lower "
                                    f"cost. Would save ${to_fixed(burstable_savings, 2)}/month. "
                                    "Best for workloads with sporadic CPU spikes. Monitor CPU "
                                    "credits to ensure burst capacity is sufficient."
                                ),
                                auto_executable=False,
                                tags=cluster_tags,
                            )
                        )
                except Exception:
                    pass  # Best effort: ignore this failure.
        except Exception as error:
            logger.warning("Error analyzing nodegroup %s: %s", nodegroup_name, error)

    return recommendations


def _generate_cluster_consolidation_recommendations(
    cluster_analysis_data: list[ClusterAnalysisData],
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []

    # Candidates: low utilization (< 30%), small node count (< 5), actual nodes running
    candidates_all = [
        d
        for d in cluster_analysis_data
        if d.avg_cpu < 30 and d.avg_memory < 30 and 0 < d.total_nodes < 5
    ]
    if len(candidates_all) < 2:
        return recommendations

    # Every candidate is keyed by the scan region, as in the TypeScript analyzer.
    candidates_by_region: dict[str, list[ClusterAnalysisData]] = {}
    for candidate in candidates_all:
        candidates_by_region.setdefault(scan_region(), []).append(candidate)

    for region, candidates in candidates_by_region.items():
        if len(candidates) < 2:
            continue

        total_nodes = sum(c.total_nodes for c in candidates)
        total_cost = sum((c.total_monthly_cost for c in candidates), 0.0)
        avg_utilization = sum((c.avg_cpu for c in candidates), 0.0) / len(candidates)

        num_clusters = len(candidates)
        consolidated_base_cost = EKS_CLUSTER_MONTHLY  # One cluster instead of N
        eliminated_cluster_costs = (num_clusters - 1) * EKS_CLUSTER_MONTHLY

        # Assume 20% node reduction through better bin-packing
        consolidated_node_count = math.ceil(total_nodes * 0.8)
        avg_node_cost = (
            (total_cost - num_clusters * EKS_CLUSTER_MONTHLY) / total_nodes if total_nodes > 0 else 0
        )
        consolidated_node_cost = consolidated_node_count * avg_node_cost
        consolidated_total_cost = consolidated_base_cost + consolidated_node_cost
        total_savings = total_cost - consolidated_total_cost

        if total_savings > 50:
            cluster_names = ", ".join(str(c.cluster.get("name")) for c in candidates)
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=f"consolidation/{region}/{num_clusters}-clusters",
                    resource_type="EKS",
                    current_configuration={
                        "clusters": num_clusters,
                        "clusterNames": cluster_names,
                        "totalNodes": total_nodes,
                        "totalMonthlyCost": total_cost,
                        "avgCpuUtilization": to_fixed(avg_utilization, 2) + "%",
                        "clusterDetails": [
                            {
                                "name": c.cluster.get("name"),
                                "nodes": c.total_nodes,
                                "cost": c.total_monthly_cost,
                                "utilization": f"{to_fixed(c.avg_cpu, 1)}%",
                            }
                            for c in candidates
                        ],
                    },
                    recommended_configuration={
                        "consolidatedClusters": 1,
                        "estimatedNodes": consolidated_node_count,
                        "estimatedMonthlyCost": consolidated_total_cost,
                        "strategy": "Namespace-based isolation",
                        "implementation": [
                            "Create single consolidated cluster",
                            "Use Kubernetes namespaces for workload isolation",
                            "Implement namespace-based RBAC policies",
                            "Configure resource quotas per team/application",
                            "Use network policies for namespace isolation",
                            "Migrate workloads incrementally",
                        ],
                    },
                    estimated_monthly_savings=total_savings,
                    evidence="share",
                    price_source="legacy-table",  # includes the embedded EKS_CLUSTER_MONTHLY fee
                    confidence="MEDIUM",
                    action_type="MODIFY",
                    reasoning=(
                        f"{num_clusters} underutilized clusters detected in {region} "
                        f"({cluster_names}). Combined: {js_str(total_nodes)} nodes, "
                        f"{to_fixed(avg_utilization, 1)}% average utilization, "
                        f"${to_fixed(total_cost, 2)}/month total cost. Consolidating into a "
                        f"single cluster would: 1) Eliminate {num_clusters - 1} × "
                        f"${js_str(EKS_CLUSTER_MONTHLY)}/month cluster base costs = "
                        f"${to_fixed(eliminated_cluster_costs, 2)}/month, 2) Improve "
                        "bin-packing efficiency (~20% node reduction), 3) Simplify operations "
                        "and reduce management overhead. Estimated consolidated cost: "
                        f"${to_fixed(consolidated_total_cost, 2)}/month. Total savings: "
                        f"${to_fixed(total_savings, 2)}/month "
                        f"({to_fixed(js_div(total_savings, total_cost) * 100, 1)}%). Use "
                        "Kubernetes namespaces for workload isolation with RBAC and resource "
                        "quotas."
                    ),
                    auto_executable=False,
                    tags={
                        "consolidation": "true",
                        "region": region,
                        "clusterCount": str(num_clusters),
                    },
                )
            )

    return recommendations


def _get_eks_metrics(
    cluster_name: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    try:
        response = cloudwatch_client.get_metric_statistics(
            Namespace="ContainerInsights",
            MetricName=metric_name,
            Dimensions=[{"Name": "ClusterName", "Value": cluster_name}],
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,  # 1 hour
            Statistics=["Average"],
        )
        return list(response.get("Datapoints") or [])
    except Exception as error:
        logger.warning(
            "Error getting EKS metrics for %s, metric %s: %s", cluster_name, metric_name, error
        )
        return []


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)


def _calculate_spot_instance_savings(instance_type: str, region: str, node_count: int) -> SpotSavings:
    pricing = get_pricing_service()
    try:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=7)
        response = ec2_client.describe_spot_price_history(
            InstanceTypes=[instance_type],
            ProductDescriptions=["Linux/UNIX"],
            StartTime=start_time,
            EndTime=end_time,
            MaxResults=1000,
        )
        spot_prices = response.get("SpotPriceHistory") or []

        if not spot_prices:
            # No spot price data, estimate 70% savings
            on_demand_price = pricing.get_on_demand_price("AmazonEC2", instance_type, region)
            estimated_spot_price = on_demand_price * 0.3  # 70% savings estimate
            return SpotSavings(
                savings_percentage=70,
                monthly_savings=(on_demand_price - estimated_spot_price) * node_count,
                interruption_rate=5,  # Conservative estimate
                avg_spot_price=estimated_spot_price,
                price_source="legacy-table",  # spot price estimated as 30% of on-demand
            )

        prices = [parse_float(sp.get("SpotPrice") or "0") for sp in spot_prices]
        avg_spot_price = sum(prices) / len(prices)
        avg_spot_monthly = avg_spot_price * 730

        on_demand_quote = pricing.quote_on_demand_price("AmazonEC2", instance_type, region)
        on_demand_monthly = on_demand_quote.price

        savings_percentage = js_div(on_demand_monthly - avg_spot_monthly, on_demand_monthly) * 100
        monthly_savings = (on_demand_monthly - avg_spot_monthly) * node_count

        # Estimate interruption rate (simplified - based on price volatility)
        price_std_dev = math.sqrt(sum((p - avg_spot_price) ** 2 for p in prices) / len(prices))
        cv = price_std_dev / avg_spot_price if avg_spot_price > 0 else 0
        interruption_rate = min(20, cv * 100)  # Higher volatility = higher interruption risk

        return SpotSavings(
            savings_percentage=savings_percentage,
            monthly_savings=monthly_savings,
            interruption_rate=interruption_rate,
            avg_spot_price=avg_spot_monthly,
            price_source=on_demand_quote.source,
        )
    except Exception as error:
        logger.warning("Error calculating spot savings for %s: %s", instance_type, error)
        # Return conservative estimate
        on_demand_price = pricing.get_on_demand_price("AmazonEC2", instance_type, region)
        return SpotSavings(
            savings_percentage=50,
            monthly_savings=on_demand_price * 0.5 * node_count,
            interruption_rate=10,
            avg_spot_price=on_demand_price * 0.5,
            price_source="legacy-table",  # spot price estimated as 50% of on-demand
        )
