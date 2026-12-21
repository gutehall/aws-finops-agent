"""Wrap a function analyzer (a function returning OptimizationRecommendations) as a ServiceAnalyzer."""

from __future__ import annotations

import logging
import math
import time
from typing import TYPE_CHECKING, Any, cast

from aws_finops_agent.analyzers.partial_failures import collect_partial_warnings
from aws_finops_agent.utils.js_number import json_stringify
from aws_finops_agent.models import (
    Confidence,
    OptimizationRecommendation,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    Severity,
    WasteDetectionResult,
)

if TYPE_CHECKING:
    from aws_finops_agent.analyzers import AnalyzerFunction
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)


def error_message(error: BaseException) -> str:
    """The message a failed result carries: the AWS error message when there is one.

    For a botocore ClientError this is the service's message (what the AWS SDK for
    JavaScript reports as `error.message`), not botocore's "An error occurred (...)" text.
    """
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        message = (response.get("Error") or {}).get("Message")
        if message:
            return str(message)
    return str(error)


def _amount(value: float | None) -> float:
    """`value || 0` as JavaScript reads it: None, 0 and NaN become 0."""
    return value if value and not math.isnan(value) else 0


def _stringify(value: dict[str, Any] | None) -> str:
    """JSON.stringify(value || {})."""
    return json_stringify(value or {}, omit_none=False, default=str)


def _severity(confidence: str | None) -> Severity:
    conf = (confidence or "").upper() or "MEDIUM"
    if conf in ("HIGH", "CRITICAL"):
        return "high"
    if conf == "MEDIUM":
        return "medium"
    return "low"


# Action types that become right-sizing recommendations; TERMINATE becomes waste.
# REDUCE_TIMEOUT counts only when it saves something (a timeout alone costs nothing).
RIGHT_SIZING_ACTIONS = ("RESIZE", "MODIFY", "SCALE", "OPTIMIZE_MEMORY", "REDUCE_TIMEOUT")


def _is_right_sizing(rec: OptimizationRecommendation) -> bool:
    if rec.action_type == "REDUCE_TIMEOUT":
        return _amount(rec.estimated_monthly_savings) > 0
    return rec.action_type in RIGHT_SIZING_ACTIONS


def _right_sizing(recs: list[OptimizationRecommendation]) -> list[RightSizingRecommendation]:
    return [
        RightSizingRecommendation(
            resource_id=rec.resource_id,
            resource_type=rec.resource_type,
            current_configuration=_stringify(rec.current_configuration),
            recommended_configuration=_stringify(rec.recommended_configuration),
            estimated_monthly_savings=_amount(rec.estimated_monthly_savings),
            confidence=cast(Confidence, rec.confidence.lower() or "medium"),
            reasoning=rec.reasoning or "",
            price_source=rec.price_source,
            evidence=rec.evidence,
        )
        for rec in recs
        if _is_right_sizing(rec)
    ]


def _waste(recs: list[OptimizationRecommendation]) -> list[WasteDetectionResult]:
    return [
        WasteDetectionResult(
            resource_id=rec.resource_id,
            resource_type=rec.resource_type,
            waste_type="unused",
            severity=_severity(rec.confidence),
            estimated_monthly_cost=_amount(rec.estimated_monthly_savings),
            description=rec.reasoning or "Resource appears to be unused",
            recommendation=rec.reasoning or "Consider terminating this resource",
            auto_remediable=rec.auto_executable or False,
            price_source=rec.price_source,
            evidence=rec.evidence,
        )
        for rec in recs
        if rec.action_type == "TERMINATE"
    ]


class FunctionBasedAnalyzerAdapter:
    """A ServiceAnalyzer around a function analyzer.

    RESIZE, MODIFY, SCALE, OPTIMIZE_MEMORY and REDUCE_TIMEOUT actions become right-sizing
    recommendations (REDUCE_TIMEOUT only when it saves something),
    TERMINATE actions become waste findings; other action types are dropped and not counted.
    """

    def __init__(
        self, service_name: str, analyzer_function: AnalyzerFunction, priority: int = 5
    ) -> None:
        self.service_name = service_name
        self.version = "1.0.0"
        self.enabled = True
        self.priority = priority
        self._analyzer_function = analyzer_function

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        start = time.monotonic()
        try:
            with collect_partial_warnings() as partial:
                recommendations = self._analyzer_function()
            right_sizing = _right_sizing(recommendations)
            waste = _waste(recommendations)
            return ServiceAnalysisResult(
                service_name=self.service_name,
                analyzed=True,
                resource_count=len(right_sizing) + len(waste),
                total_monthly_cost=0.0,
                recommendations=right_sizing,
                waste_detected=waste,
                metrics=ServiceMetrics(),
                analysis_time=(time.monotonic() - start) * 1000,
                warnings=list(partial),
            )
        except Exception as error:
            logger.error("Error analyzing %s", self.service_name, exc_info=error)
            return ServiceAnalysisResult(
                service_name=self.service_name,
                analyzed=False,
                resource_count=0,
                total_monthly_cost=0,
                recommendations=[],
                waste_detected=[],
                metrics=ServiceMetrics(),
                analysis_time=(time.monotonic() - start) * 1000,
                error=error_message(error),
            )

    def detect_waste(self) -> list[WasteDetectionResult]:
        try:
            return _waste(self._analyzer_function())
        except Exception as error:
            logger.error("Error detecting waste for %s", self.service_name, exc_info=error)
            return []

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        try:
            return _right_sizing(self._analyzer_function())
        except Exception as error:
            logger.error(
                "Error getting right-sizing recommendations for %s",
                self.service_name,
                exc_info=error,
            )
            return []
