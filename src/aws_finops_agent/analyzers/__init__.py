"""Service analyzers: one module per analyzer, loaded lazily by the analyzer registry.

Every analyzer lives directly in this package as `<service>_analyzer.py`, e.g.
`analyzers/ec2_analyzer.py` or `analyzers/amazon_q_analyzer.py`.
The registry's catalog (`services/analyzer_registry.py`, `BUILT_IN_ANALYZERS`) names the
module and attribute each analyzer id imports at run time; a module that is missing or
fails to import gives a failed result for that service, not a crash.

Everything is synchronous. Analyzers run on worker threads, each inside a copy of the
caller's `contextvars` context with the scan's `ScanContext` set, so client handles from
`aws_finops_agent.aws.scan_scope` (`regional_client("ec2")`, `global_client("s3")`) and
`scan_region()` resolve to the active scan and region. Do not build boto3 clients or read
AWS_REGION directly. Raise on AWS errors (an access-denied call included): the registry
turns the exception into a failed result with the AWS error message, and the CLI lists it
as a warning while the other analyzers continue.

Two kinds of analyzer module exist.

Class analyzer. The module exposes a class (`EC2Analyzer`, `S3Analyzer`, ...) that the
registry builds with no arguments, so every constructor argument must have a default.
Building it must not call AWS or need a scan in progress. The instance satisfies `ServiceAnalyzer`::

    service_name: str
    version: str
    enabled: bool
    priority: int
    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult: ...
    def detect_waste(self) -> list[WasteDetectionResult]: ...
    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]: ...

`analyze` must accept the optional `ctx` argument even when it ignores it. The registry
finalises every result with `assemble_findings` (drops recommendations that save nothing,
marks prices of embedded-pricing analyzers) and sets `analysis_time` itself.

ECS is the one exception: `ecs_comprehensive_analyzer.ECSComprehensiveAnalyzer().analyze()`
returns an object with `recommendations: list[RightSizingRecommendation]`,
`waste_detected: list[WasteDetectionResult]`, `total_monthly_cost: float` and
`services: list` attributes; the registry wraps it without the function adapter.

Function analyzer. The module exposes a function (e.g. `analyze_rds_instances`)
satisfying `AnalyzerFunction`::

    def analyze_rds_instances() -> list[OptimizationRecommendation]: ...

The registry wraps it in `FunctionBasedAnalyzerAdapter`: RESIZE, MODIFY, SCALE,
OPTIMIZE_MEMORY and REDUCE_TIMEOUT actions become right-sizing recommendations, TERMINATE actions become waste
findings, and other action types are dropped.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext
    from aws_finops_agent.models import (
        OptimizationRecommendation,
        RightSizingRecommendation,
        ServiceAnalysisResult,
        WasteDetectionResult,
    )


class ServiceAnalyzer(Protocol):
    """What the registry runs for one analyzer id. See the module docstring."""

    service_name: str
    version: str
    enabled: bool
    priority: int

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult: ...

    def detect_waste(self) -> list[WasteDetectionResult]: ...

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]: ...


AnalyzerFunction = Callable[[], "list[OptimizationRecommendation]"]

SECURITY_TRADE_OFF = "Security trade-off: this saving lowers security coverage. "
"""Reasoning prefix for a saving that switches off or narrows a security control.

Such findings are graded "share", so they stay out of the actionable headline.
"""
