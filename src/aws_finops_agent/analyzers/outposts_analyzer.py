"""AWS Outposts Analyzer.

Analyzes Outposts capacity utilization.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("outposts")


def _get_all_outposts() -> list[dict[str, Any]]:
    outposts: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"MaxResults": 100}
            if next_token:
                params["NextToken"] = next_token
            response = client.list_outposts(**params)
            for outpost in response.get("Outposts") or []:
                if outpost.get("OutpostId") and outpost.get("OutpostArn"):
                    outposts.append(outpost)
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Outposts ListOutposts failed")
        raise
    return outposts


def analyze_outposts() -> list[OptimizationRecommendation]:
    logger.info("Starting Outposts analysis")
    try:
        outposts = _get_all_outposts()
        recommendations: list[OptimizationRecommendation] = []

        for outpost in outposts:
            if not outpost.get("OutpostId") or not outpost.get("OutpostArn"):
                continue
            try:
                o = client.get_outpost(OutpostId=outpost["OutpostId"]).get("Outpost")
                if not o:
                    continue

                if o.get("LifeCycleStatus") == "Available" and len(outposts) > 1:
                    name = o.get("Name") or o.get("OutpostId") or "unknown"
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=o.get("OutpostArn") or o.get("OutpostId") or "unknown",
                            resource_type="OUTPOSTS",
                            action_type="MODIFY",
                            estimated_monthly_savings=0,
                            confidence="LOW",
                            reasoning=(
                                f'Outposts rack "{name}" is available. With {len(outposts)} '
                                "total Outposts, verify capacity planning."
                            ),
                            auto_executable=False,
                            current_configuration={
                                "lifeCycleStatus": o.get("LifeCycleStatus"),
                                "totalOutposts": len(outposts),
                            },
                            recommended_configuration={"action": "Review capacity utilization"},
                            tags={},
                        )
                    )
            except Exception:
                logger.warning(
                    "Outposts GetOutpost failed %s", {"outpostId": outpost.get("OutpostId")}
                )

        logger.info("Outposts analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("Outposts analysis failed")
        return []
