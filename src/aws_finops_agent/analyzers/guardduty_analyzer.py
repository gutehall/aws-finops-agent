"""GuardDuty Analyzer.

Analyzes AWS GuardDuty for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import parse_float, to_fixed

logger = logging.getLogger(__name__)

guardduty_client = regional_client("guardduty")


@dataclass
class DetectorDetails:
    status: str
    finding_publishing_frequency: str
    features: list[dict[str, Any]]
    data_sources: dict[str, bool]


@dataclass
class UsageStatistics:
    total_cost: float
    s3_logs_cost: float
    kubernetes_cost: float
    malware_protection_cost: float
    cloud_trail_cost: float
    dns_logs_cost: float
    flow_logs_cost: float


def analyze_guardduty() -> list[OptimizationRecommendation]:
    logger.info("Starting GuardDuty analysis...")
    try:
        recommendations: list[OptimizationRecommendation] = []
        detector_ids = _get_all_detectors()
        logger.info("Found %d GuardDuty detectors", len(detector_ids))

        for detector_id in detector_ids:
            try:
                details = _get_detector_details(detector_id)
                usage = _get_usage_statistics(detector_id)
                member_count = _get_member_count(detector_id)
                recommendations.extend(_analyze_detector(detector_id, details, usage, member_count))
            except Exception:
                logger.exception("Error analyzing GuardDuty detector %s", detector_id)

        logger.info("Generated %d GuardDuty recommendations", len(recommendations))
        return recommendations
    except Exception:
        logger.exception("GuardDuty analysis failed")
        return []


def _get_all_detectors() -> list[str]:
    detector_ids: list[str] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"MaxResults": 50}
            if next_token:
                params["NextToken"] = next_token
            response = guardduty_client.list_detectors(**params)
            detector_ids.extend(response.get("DetectorIds") or [])
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Error listing GuardDuty detectors")
    return detector_ids


def _get_detector_details(detector_id: str) -> DetectorDetails | None:
    try:
        response = guardduty_client.get_detector(DetectorId=detector_id)
        features: list[dict[str, Any]] = response.get("Features") or []

        def enabled(name: str) -> bool:
            return any(f.get("Name") == name and f.get("Status") == "ENABLED" for f in features)

        data_sources = {
            "s3Logs": enabled("S3_DATA_EVENTS"),
            "kubernetes": enabled("EKS_AUDIT_LOGS"),
            "malwareProtection": enabled("EBS_MALWARE_PROTECTION"),
            "rdsLoginEvents": enabled("RDS_LOGIN_EVENTS"),
            "ebs": enabled("EBS_MALWARE_PROTECTION"),
            "lambdaNetworkLogs": enabled("LAMBDA_NETWORK_LOGS"),
            "runtime": enabled("RUNTIME_MONITORING"),
        }
        return DetectorDetails(
            status=response.get("Status") or "UNKNOWN",
            finding_publishing_frequency=response.get("FindingPublishingFrequency") or "SIX_HOURS",
            features=features,
            data_sources=data_sources,
        )
    except Exception:
        logger.warning("Could not get GuardDuty detector details for %s", detector_id)
        return None


def _get_usage_statistics(detector_id: str) -> UsageStatistics | None:
    try:
        response = guardduty_client.get_usage_statistics(
            DetectorId=detector_id,
            UsageStatisticType="SUM_BY_DATA_SOURCE",
            UsageCriteria={
                "DataSources": [
                    "FLOW_LOGS",
                    "CLOUD_TRAIL",
                    "DNS_LOGS",
                    "S3_LOGS",
                    "KUBERNETES_AUDIT_LOGS",
                    "EC2_MALWARE_SCAN",
                ],
            },
        )
        usage_by_data_source = (response.get("UsageStatistics") or {}).get("SumByDataSource") or []

        stats = UsageStatistics(0, 0, 0, 0, 0, 0, 0)
        for usage in usage_by_data_source:
            amount = (usage.get("Total") or {}).get("Amount")
            cost = parse_float(amount) if amount else 0
            stats.total_cost += cost
            source = usage.get("DataSource")
            if source == "S3_LOGS":
                stats.s3_logs_cost = cost
            elif source == "KUBERNETES_AUDIT_LOGS":
                stats.kubernetes_cost = cost
            elif source == "EC2_MALWARE_SCAN":
                stats.malware_protection_cost = cost
            elif source == "CLOUD_TRAIL":
                stats.cloud_trail_cost = cost
            elif source == "DNS_LOGS":
                stats.dns_logs_cost = cost
            elif source == "FLOW_LOGS":
                stats.flow_logs_cost = cost
        return stats
    except Exception:
        logger.warning("Could not get GuardDuty usage statistics for %s", detector_id)
        return None


def _get_member_count(detector_id: str) -> int:
    try:
        response = guardduty_client.list_members(
            DetectorId=detector_id, MaxResults=1, OnlyAssociated="true"
        )
        # If there are members, we'd need to paginate to get full count.
        # For cost analysis, we just need to know if there are any members.
        return len(response.get("Members") or [])
    except Exception:
        logger.warning("Could not get GuardDuty members for %s", detector_id)
        return 0


def _analyze_detector(
    detector_id: str,
    details: DetectorDetails | None,
    usage: UsageStatistics | None,
    member_count: int,
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    if not details:
        return recommendations
    sources = details.data_sources

    # Check for disabled detector (still incurs minimal cost)
    if details.status != "ENABLED":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="TERMINATE",
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                reasoning=(
                    f"GuardDuty detector is {details.status}. Remove if not needed, or enable "
                    "for security monitoring."
                ),
                auto_executable=False,
                current_configuration={"status": details.status},
                recommended_configuration={"action": "Remove or enable"},
                tags={},
            )
        )
        return recommendations

    # Analyze S3 protection costs
    if usage and usage.s3_logs_cost > 100:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="MODIFY",
                estimated_monthly_savings=usage.s3_logs_cost * 0.3,  # Assume 30% optimizable
                confidence="LOW",
                reasoning=(
                    f"GuardDuty S3 protection is costing ${to_fixed(usage.s3_logs_cost, 2)}/month. "
                    "Consider disabling for non-critical buckets or using S3 bucket policies for "
                    "specific buckets."
                ),
                auto_executable=False,
                current_configuration={
                    "s3ProtectionEnabled": sources["s3Logs"],
                    "s3LogsCost": usage.s3_logs_cost,
                },
                recommended_configuration={"action": "Review S3 protection scope"},
                tags={},
            )
        )

    # Analyze Kubernetes protection costs
    if usage and usage.kubernetes_cost > 100:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="MODIFY",
                estimated_monthly_savings=usage.kubernetes_cost * 0.2,
                confidence="LOW",
                reasoning=(
                    "GuardDuty Kubernetes protection is costing "
                    f"${to_fixed(usage.kubernetes_cost, 2)}/month. Review if all EKS clusters "
                    "need protection."
                ),
                auto_executable=False,
                current_configuration={
                    "kubernetesProtectionEnabled": sources["kubernetes"],
                    "kubernetesCost": usage.kubernetes_cost,
                },
                recommended_configuration={"action": "Review Kubernetes protection scope"},
                tags={},
            )
        )

    # Analyze Malware protection costs
    if usage and usage.malware_protection_cost > 50:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="MODIFY",
                estimated_monthly_savings=usage.malware_protection_cost * 0.2,
                confidence="LOW",
                reasoning=(
                    "GuardDuty Malware Protection is costing "
                    f"${to_fixed(usage.malware_protection_cost, 2)}/month. Review scan scope and "
                    "frequency."
                ),
                auto_executable=False,
                current_configuration={
                    "malwareProtectionEnabled": sources["malwareProtection"],
                    "malwareProtectionCost": usage.malware_protection_cost,
                },
                recommended_configuration={"action": "Review malware protection scope"},
                tags={},
            )
        )

    # Check for high overall costs
    if usage and usage.total_cost > 500:
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="MODIFY",
                estimated_monthly_savings=usage.total_cost * 0.1,  # Conservative 10%
                confidence="MEDIUM",
                reasoning=(
                    f"GuardDuty total cost is ${to_fixed(usage.total_cost, 2)}/month. Review "
                    "enabled features and data sources to optimize costs."
                ),
                auto_executable=False,
                current_configuration={
                    "totalCost": usage.total_cost,
                    "features": {
                        "s3Logs": sources["s3Logs"],
                        "kubernetes": sources["kubernetes"],
                        "malwareProtection": sources["malwareProtection"],
                        "rdsLoginEvents": sources["rdsLoginEvents"],
                        "lambdaNetworkLogs": sources["lambdaNetworkLogs"],
                        "runtime": sources["runtime"],
                    },
                },
                recommended_configuration={"action": "Review all enabled features"},
                tags={},
            )
        )

    # Check for frequent finding publishing (more frequent = higher API costs)
    if details.finding_publishing_frequency == "FIFTEEN_MINUTES":
        recommendations.append(
            OptimizationRecommendation(
                resource_id=detector_id,
                resource_type="GUARDDUTY",
                action_type="MODIFY",
                estimated_monthly_savings=5,  # Small savings
                confidence="LOW",
                reasoning=(
                    "GuardDuty is publishing findings every 15 minutes. Consider changing to "
                    "1 hour or 6 hours if real-time alerts aren't required."
                ),
                auto_executable=False,
                current_configuration={"findingPublishingFrequency": "FIFTEEN_MINUTES"},
                recommended_configuration={"findingPublishingFrequency": "ONE_HOUR"},
                tags={},
            )
        )

    return recommendations
