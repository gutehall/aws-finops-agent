"""Scan orchestration: run the analyzers for the billed services, region by region."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from aws_finops_agent.config import DEFAULT_CONCURRENCY
from aws_finops_agent.identity import join_identity
from aws_finops_agent.models import ActiveService, ServiceAnalysisResult
from aws_finops_agent.services.analyzer_registry import AnalyzerCatalog, AnalyzerRegistry

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

# Called as each analyzer starts (region None for global ones); the returned function
# is called when it ends.
OnAnalyzer = Callable[[str, "str | None"], "Callable[[], None] | None"]


def analyze_services(
    ctx: ScanContext,
    services: Sequence[ActiveService],
    *,
    regions: Sequence[str],
    concurrency: int | None = None,
    catalog: AnalyzerCatalog | None = None,
    on_analyzer: OnAnalyzer | None = None,
) -> list[ServiceAnalysisResult]:
    """Run the analyzers for the billed services from discovery.

    Global analyzers run once; regional analyzers then run once per region, one region at
    a time. Within each pass the highest-spend services start first, with at most
    `concurrency` analyzers in flight. Findings come back joined to the scan's identity
    index (see join_identity).
    """
    limit = concurrency if concurrency is not None else DEFAULT_CONCURRENCY
    registry = AnalyzerRegistry(catalog=catalog)
    registry.register_analyzers_for_services([s.service_name for s in services])

    def callback(region: str | None) -> Callable[[str], Callable[[], None] | None] | None:
        if on_analyzer is None:
            return None
        return lambda name: on_analyzer(name, region)

    results = registry.analyze_all_services(
        ctx, services, concurrency=limit, scope="global", on_analyzer=callback(None)
    )
    for region in regions:
        # Switch only between passes: use() closes the previous region's clients, and every
        # task of the previous pass has finished by now.
        ctx.use(region)
        regional = registry.analyze_all_services(
            ctx, services, concurrency=limit, scope="regional", on_analyzer=callback(region)
        )
        results.extend(_with_region(result, region) for result in regional)
    # The single join point: identity (name, tags, exclusion) is attached here, before render.
    return join_identity(ctx, results)


def _with_region(result: ServiceAnalysisResult, region: str) -> ServiceAnalysisResult:
    """Stamp the scanned region on a regional result and on findings that did not set one."""
    return result.model_copy(
        update={
            "region": region,
            "recommendations": [
                r if r.region is not None else r.model_copy(update={"region": region})
                for r in result.recommendations
            ],
            "waste_detected": [
                w if w.region is not None else w.model_copy(update={"region": region})
                for w in result.waste_detected
            ],
        }
    )
