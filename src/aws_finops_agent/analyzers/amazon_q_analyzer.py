"""Amazon Q Business Analyzer.

Analyzes Amazon Q Business applications for cost optimization.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("qbusiness")


def _get_all_applications() -> list[dict[str, str]]:
    apps: list[dict[str, str]] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.list_applications(nextToken=next_token)
                if next_token
                else client.list_applications()
            )
            for a in response.get("applications") or []:
                if a.get("applicationId"):
                    apps.append({"applicationId": a["applicationId"]})
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Amazon Q ListApplications failed")
        raise
    return apps


def analyze_amazon_q() -> list[OptimizationRecommendation]:
    logger.info("Starting Amazon Q analysis")
    try:
        applications = _get_all_applications()
        recommendations: list[OptimizationRecommendation] = []

        for app in applications:
            app_id = app["applicationId"]
            try:
                app_detail = client.get_application(applicationId=app_id)
                # As in the TypeScript: GetApplication returns the fields at the top level, so
                # this nested `application` key is never present and every app is skipped.
                application: dict[str, Any] | None = app_detail.get("application")
                if not application or not application.get("applicationId"):
                    continue

                recs: list[OptimizationRecommendation] = []
                name = application.get("displayName") or app_id
                status = application.get("status")

                if status in ("FAILED", "CREATING"):
                    recs.append(
                        OptimizationRecommendation(
                            resource_id=application["applicationId"],
                            resource_type="AMAZON_Q",
                            action_type="MODIFY",
                            estimated_monthly_savings=0,
                            confidence="LOW",
                            reasoning=(
                                f'Amazon Q application "{name}" is {status}. Review or remove '
                                "if stuck."
                            ),
                            auto_executable=False,
                            current_configuration={"status": status},
                            recommended_configuration={"action": "Review application status"},
                            tags={},
                        )
                    )

                index_count = 0
                idx_next_token: str | None = None
                while True:
                    params: dict[str, Any] = {"applicationId": app_id}
                    if idx_next_token:
                        params["nextToken"] = idx_next_token
                    idx_res = client.list_indices(**params)
                    index_count += len(idx_res.get("indices") or [])
                    idx_next_token = idx_res.get("nextToken")
                    if not idx_next_token:
                        break

                if index_count > 10:
                    recs.append(
                        OptimizationRecommendation(
                            resource_id=application["applicationId"],
                            resource_type="AMAZON_Q",
                            action_type="MODIFY",
                            estimated_monthly_savings=0,
                            confidence="LOW",
                            reasoning=(
                                f'Amazon Q application "{name}" has {index_count} indices. '
                                "Review for consolidation."
                            ),
                            auto_executable=False,
                            current_configuration={"indexCount": index_count},
                            recommended_configuration={"action": "Review indices"},
                            tags={},
                        )
                    )

                recommendations.extend(recs)
            except Exception:
                logger.warning("Amazon Q GetApplication failed %s", {"applicationId": app_id})

        logger.info("Amazon Q analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("Amazon Q analysis failed")
        return []
