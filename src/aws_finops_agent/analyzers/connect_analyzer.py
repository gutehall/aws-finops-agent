"""Amazon Connect Analyzer.

Analyzes Connect instances for cost optimization.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str

logger = logging.getLogger(__name__)

client = regional_client("connect")


def _get_all_instances() -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.list_instances(NextToken=next_token) if next_token else client.list_instances()
            )
            for inst in response.get("InstanceSummaryList") or []:
                if inst.get("Id") and inst.get("Arn"):
                    instances.append(inst)
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Connect ListInstances failed")
        raise
    return instances


def analyze_connect() -> list[OptimizationRecommendation]:
    logger.info("Starting Connect analysis")
    try:
        instances = _get_all_instances()
        recommendations: list[OptimizationRecommendation] = []

        for instance in instances:
            if not instance.get("Id") or not instance.get("Arn"):
                continue
            try:
                detail = client.describe_instance(InstanceId=instance["Id"]).get("Instance")
                if not detail:
                    continue

                instance_recs: list[OptimizationRecommendation] = []

                if js_str(detail.get("InstanceStatus")) == "SUSPENDED":
                    alias = detail.get("InstanceAlias") or instance["Id"]
                    instance_recs.append(
                        OptimizationRecommendation(
                            resource_id=instance["Arn"],
                            resource_type="CONNECT",
                            action_type="TERMINATE",
                            estimated_monthly_savings=0,
                            confidence="MEDIUM",
                            reasoning=(
                                f'Connect instance "{alias}" is suspended. Consider terminating '
                                "if no longer needed."
                            ),
                            auto_executable=False,
                            current_configuration={"status": "SUSPENDED"},
                            recommended_configuration={"action": "Terminate if unused"},
                            tags={},
                        )
                    )

                flow_module_count = 0
                flow_next_token: str | None = None
                while True:
                    params: dict[str, Any] = {"InstanceId": instance["Id"], "MaxResults": 100}
                    if flow_next_token:
                        params["NextToken"] = flow_next_token
                    flow_res = client.list_contact_flow_modules(**params)
                    flow_module_count += len(flow_res.get("ContactFlowModulesSummaryList") or [])
                    flow_next_token = flow_res.get("NextToken")
                    if not flow_next_token:
                        break

                if flow_module_count > 50:
                    instance_recs.append(
                        OptimizationRecommendation(
                            resource_id=instance["Arn"],
                            resource_type="CONNECT",
                            action_type="MODIFY",
                            estimated_monthly_savings=0,
                            confidence="LOW",
                            reasoning=(
                                f"Connect instance has {flow_module_count} contact flow modules. "
                                "Review and consolidate unused flows."
                            ),
                            auto_executable=False,
                            current_configuration={"contactFlowModuleCount": flow_module_count},
                            recommended_configuration={"action": "Review flow modules"},
                            tags={},
                        )
                    )

                recommendations.extend(instance_recs)
            except Exception as error:
                logger.warning(
                    "Connect instance details failed %s",
                    {"instanceId": instance.get("Id"), "error": error},
                )

        logger.info("Connect analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("Connect analysis failed")
        return []
