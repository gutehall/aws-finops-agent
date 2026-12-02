"""AWS X-Ray Analyzer.

Analyzes X-Ray sampling rules and retention for cost optimization.
"""

from __future__ import annotations

import logging

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

client = regional_client("xray")

DEFAULT_SAMPLE_RATE = 0.05
# The TypeScript threshold config has no override source, so its defaults always apply.
HIGH_SAMPLE_RATE_THRESHOLD = 0.5


def analyze_xray() -> list[OptimizationRecommendation]:
    logger.info("Starting X-Ray analysis")
    try:
        recommendations: list[OptimizationRecommendation] = []

        rules = client.get_sampling_rules().get("SamplingRuleRecords") or []
        custom_rules = [
            r for r in rules
            if (r.get("SamplingRule") or {}).get("RuleName")
            and not r["SamplingRule"]["RuleName"].startswith("Default")
        ]

        for record in custom_rules:
            rule = record.get("SamplingRule")
            if not rule or not rule.get("RuleARN"):
                continue

            fixed_rate = rule.get("FixedRate")
            percent = rule.get("Percent")  # not in the API model; kept from the TypeScript
            rate = fixed_rate if fixed_rate is not None else percent if percent is not None else 0
            if rate > HIGH_SAMPLE_RATE_THRESHOLD:
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=rule["RuleARN"],
                        resource_type="XRAY",
                        action_type="MODIFY",
                        estimated_monthly_savings=20,
                        confidence="MEDIUM",
                        reasoning=(
                            f'X-Ray sampling rule "{rule.get("RuleName")}" has high sample rate '
                            f"({js_str(rate)}). Consider reducing to {js_str(DEFAULT_SAMPLE_RATE)} "
                            "for cost savings."
                        ),
                        auto_executable=False,
                        current_configuration={"fixedRate": fixed_rate, "percent": percent},
                        recommended_configuration={"fixedRate": DEFAULT_SAMPLE_RATE},
                        tags={},
                    )
                )

        try:
            summaries = (
                client.get_sampling_statistic_summaries().get("SamplingStatisticSummaries") or []
            )
            total_requests = sum(x.get("RequestCount") or 0 for x in summaries)
            total_sampled = sum(x.get("SampledCount") or 0 for x in summaries)
            effective_rate = total_sampled / total_requests if total_requests > 0 else 0

            if effective_rate > HIGH_SAMPLE_RATE_THRESHOLD and total_requests > 1000000:
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id="X-Ray-Sampling",
                        resource_type="XRAY",
                        action_type="MODIFY",
                        estimated_monthly_savings=50,
                        confidence="MEDIUM",
                        reasoning=(
                            f"X-Ray is sampling ~{to_fixed(effective_rate * 100, 1)}% of "
                            f"{to_fixed(total_requests / 1e6, 1)}M requests. High volume + high "
                            "sampling increases costs. Consider rule-based sampling."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "effectiveRate": effective_rate,
                            "totalRequests": total_requests,
                        },
                        recommended_configuration={"targetRate": DEFAULT_SAMPLE_RATE},
                        tags={},
                    )
                )
        except Exception:
            pass  # Best effort: ignore this failure.

        logger.info("X-Ray analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("X-Ray analysis failed")
        return []
