"""AWS Config Analyzer.

Analyzes AWS Config for cost optimization opportunities.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.analyzers import SECURITY_TRADE_OFF as TRADE_OFF
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

config_client = regional_client("config")


def analyze_config() -> list[OptimizationRecommendation]:
    logger.info("Starting AWS Config analysis...")
    recommendations: list[OptimizationRecommendation] = []

    # Get configuration recorders and their status
    recorders = _get_configuration_recorders()
    recorder_statuses = _get_configuration_recorder_statuses()
    rules = _get_config_rules()
    logger.info(
        "Found %d configuration recorders and %d config rules", len(recorders), len(rules)
    )

    # Analyze recorders
    for recorder in recorders:
        status = next(
            (s for s in recorder_statuses if s.get("name") == recorder.get("name")), None
        )
        recommendations.extend(_analyze_configuration_recorder(recorder, status))

    # Analyze overall Config costs
    recommendations.extend(_analyze_overall_config_costs(recorders, rules))

    logger.info("Generated %d AWS Config recommendations", len(recommendations))
    return recommendations


def _get_configuration_recorders() -> list[dict[str, Any]]:
    response = config_client.describe_configuration_recorders()
    return list(response.get("ConfigurationRecorders") or [])


def _get_configuration_recorder_statuses() -> list[dict[str, Any]]:
    response = config_client.describe_configuration_recorder_status()
    return list(response.get("ConfigurationRecordersStatus") or [])


def _get_config_rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        response = (
            config_client.describe_config_rules(NextToken=next_token)
            if next_token
            else config_client.describe_config_rules()
        )
        rules.extend(response.get("ConfigRules") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return rules


def _analyze_configuration_recorder(
    recorder: dict[str, Any], status: dict[str, Any] | None
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    name = recorder.get("name")
    if not name:
        return recommendations

    # Check if recorder is not recording
    if status and not status.get("recording"):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="CONFIG",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="LOW",
                reasoning=(
                    f'Configuration recorder "{name}" is not actively recording. Either start '
                    "recording or remove if not needed."
                ),
                auto_executable=False,
                current_configuration={"recording": False, "lastStatus": status.get("lastStatus")},
                recommended_configuration={"action": "Start recording or remove"},
                tags={},
            )
        )

    # Check recording group scope
    recording_group = recorder.get("recordingGroup")
    if recording_group:
        # Recording all resource types can be expensive
        if recording_group.get("allSupported") and not recording_group.get("resourceTypes"):
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=name,
                    resource_type="CONFIG",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,  # Depends on actual resource count
                    confidence="LOW",
                    reasoning=(
                        f'Configuration recorder "{name}" is recording all resource types. '
                        "Consider limiting to specific resource types to reduce costs."
                    ),
                    auto_executable=False,
                    current_configuration={"allSupported": True},
                    recommended_configuration={"action": "Limit to specific resource types"},
                    tags={},
                )
            )

        # Check if including global resources in multiple regions
        if recording_group.get("includeGlobalResourceTypes") and scan_region() != "us-east-1":
            region = scan_region()
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=name,
                    resource_type="CONFIG",
                    action_type="MODIFY",
                    # Assumed: only a saving if another region also records global resources,
                    # which a one-region pass cannot see.
                    estimated_monthly_savings=5,
                    evidence="share",
                    confidence="LOW",
                    reasoning=(
                        f'Configuration recorder "{name}" is recording global resources in '
                        f"{region}. If another region records them too, record global "
                        "resources in one region only to avoid duplicate configuration items."
                    ),
                    auto_executable=False,
                    current_configuration={"includeGlobalResourceTypes": True, "region": region},
                    recommended_configuration={"includeGlobalResourceTypes": False},
                    tags={},
                )
            )

    return recommendations


def _analyze_overall_config_costs(
    recorders: list[dict[str, Any]], rules: list[dict[str, Any]]
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []

    # Count rule types
    custom_rules = len(
        [r for r in rules if (r.get("Source") or {}).get("Owner") == "CUSTOM_LAMBDA"]
    )
    managed_rules = len(rules) - custom_rules

    # Config pricing: $0.003 per configuration item recorded
    # Config rules: $1/month AWS managed, $2/month custom
    rules_cost = (managed_rules * 1) + (custom_rules * 2)

    if len(rules) > 50:
        potential_savings = rules_cost * 0.2  # Assume 20% could be consolidated
        recommendations.append(
            OptimizationRecommendation(
                resource_id="AWS Config Rules",
                resource_type="CONFIG",
                action_type="MODIFY",
                estimated_monthly_savings=potential_savings,
                evidence="share",
                confidence="LOW",
                reasoning=(
                    f"{TRADE_OFF}You have {len(rules)} Config rules ({managed_rules} managed, "
                    f"{custom_rules} custom) costing approximately ${rules_cost}/month. "
                    "Consider reviewing and consolidating rules."
                ),
                auto_executable=False,
                current_configuration={
                    "totalRules": len(rules),
                    "managedRules": managed_rules,
                    "customRules": custom_rules,
                    "estimatedMonthlyCost": rules_cost,
                },
                recommended_configuration={"action": "Review and consolidate rules"},
                tags={},
            )
        )

    # Check for multiple recorders (unusual and potentially misconfigured)
    if len(recorders) > 1:
        recommendations.append(
            OptimizationRecommendation(
                resource_id="AWS Config Recorders",
                resource_type="CONFIG",
                action_type="MODIFY",
                estimated_monthly_savings=0,
                confidence="MEDIUM",
                reasoning=(
                    f"Found {len(recorders)} configuration recorders. Typically only one "
                    "recorder is needed per region."
                ),
                auto_executable=False,
                current_configuration={"recorderCount": len(recorders)},
                recommended_configuration={"action": "Consolidate to single recorder"},
                tags={},
            )
        )

    return recommendations
