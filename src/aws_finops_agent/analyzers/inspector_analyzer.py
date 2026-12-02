"""Amazon Inspector Analyzer.

Analyzes Inspector coverage and findings for cost optimization.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("inspector2")

HIGH_COVERAGE_EC2_THRESHOLD = 500
SCAN_FREQUENCY_DAILY = "DAILY"


def _get_coverage() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.list_coverage(nextToken=next_token) if next_token else client.list_coverage()
            )
            items.extend(response.get("coveredResources") or [])
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Inspector ListCoverage failed")
        raise
    return items


def analyze_inspector() -> list[OptimizationRecommendation]:
    logger.info("Starting Inspector analysis")
    try:
        coverage = _get_coverage()
        recommendations: list[OptimizationRecommendation] = []

        ec2_count = len([c for c in coverage if c.get("resourceType") == "AWS_EC2_INSTANCE"])
        ecr_count = len([c for c in coverage if c.get("resourceType") == "AWS_ECR_CONTAINER_IMAGE"])

        if ec2_count > HIGH_COVERAGE_EC2_THRESHOLD:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id="Inspector-EC2-Coverage",
                    resource_type="INSPECTOR",
                    action_type="MODIFY",
                    estimated_monthly_savings=min(ec2_count * 0.02, 200),
                    confidence="MEDIUM",
                    reasoning=(
                        f"Inspector is scanning {ec2_count} EC2 instances. Consider limiting "
                        "coverage to production or high-risk instances to reduce costs."
                    ),
                    auto_executable=False,
                    current_configuration={"ec2InstanceCount": ec2_count},
                    recommended_configuration={"action": "Review and scope coverage"},
                    tags={},
                )
            )

        if ecr_count > 100:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id="Inspector-ECR-Coverage",
                    resource_type="INSPECTOR",
                    action_type="MODIFY",
                    estimated_monthly_savings=min(ecr_count * 0.05, 100),
                    confidence="MEDIUM",
                    reasoning=(
                        f"Inspector is scanning {ecr_count} ECR images. Consider scanning only "
                        "images deployed to production."
                    ),
                    auto_executable=False,
                    current_configuration={"ecrImageCount": ecr_count},
                    recommended_configuration={"action": "Scope ECR scan coverage"},
                    tags={},
                )
            )

        findings_count = 0
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {
                "filterCriteria": {
                    "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                },
                "maxResults": 100,
            }
            if next_token:
                params["nextToken"] = next_token
            find_res = client.list_findings(**params)
            findings_count += len(find_res.get("findings") or [])
            next_token = find_res.get("nextToken")
            if not (next_token and findings_count < 1000):
                break

        if findings_count > 500:
            recommendations.append(
                OptimizationRecommendation(
                    resource_id="Inspector-Findings",
                    resource_type="INSPECTOR",
                    action_type="MODIFY",
                    estimated_monthly_savings=0,
                    confidence="LOW",
                    reasoning=(
                        f"Inspector has {findings_count}+ active findings. Remediate "
                        "critical/high findings to reduce scan noise and potential scan costs."
                    ),
                    auto_executable=False,
                    current_configuration={"activeFindingsCount": findings_count},
                    recommended_configuration={"action": "Remediate findings"},
                    tags={},
                )
            )

        logger.info("Inspector analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("Inspector analysis failed")
        return []
