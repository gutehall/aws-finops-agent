"""One scan pipeline shared by the CLI and the MCP server.

This module owns discovery, the service filter, the no-analyzer warning, analysis, the
optional model review, and `build_report`. The CLI adds progress display and report files.
Nothing here prints; progress goes to the callbacks.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from aws_finops_agent.config import DEFAULT_CONCURRENCY, DEFAULT_DAYS
from aws_finops_agent.models import ReportData, ServiceAnalysisResult

OnStep = Callable[[str], None]

# A region name such as eu-west-1 or us-gov-east-1.
REGION_NAME = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]+")

_DENIED = re.compile(r"AccessDenied|not authorized|UnauthorizedOperation", re.IGNORECASE)


class NoSpendError(Exception):
    """The service filter names a service with no spend in the Cost Explorer window."""

    def __init__(self, service: str, billed: Sequence[str]) -> None:
        listed = "\n".join(f"  {name}" for name in billed)
        super().__init__(f'"{service}" has no spend in the window. Billed services:\n{listed}')
        self.service = service
        self.billed = list(billed)


@dataclass(frozen=True)
class ScanRequest:
    profile: str | None = None
    regions: tuple[str, ...] = ()
    days: int = DEFAULT_DAYS
    service: str | None = None
    min_savings: float = 0
    concurrency: int = DEFAULT_CONCURRENCY


def warnings_from(results: Iterable[ServiceAnalysisResult]) -> list[str]:
    """Failed analyzers become warnings; the other analyzers have already continued."""
    warnings = []
    for r in results:
        where = f"{r.service_name}{f' in {r.region}' if r.region else ''}"
        if not r.analyzed and r.error:
            if _DENIED.search(r.error):
                warnings.append(f"Access denied for {where}: {r.error}")
            else:
                warnings.append(f"{where}: {r.error}")
        warnings.extend(r.warnings)
    return warnings


@contextmanager
def scan_context(profile: str | None, region: str) -> Iterator[Any]:
    """The ScanContext for one scan; its clients are released on exit, also on error."""
    from aws_finops_agent.aws.context import ScanContext

    ctx = ScanContext(profile=profile, region=region)
    try:
        yield ctx
    finally:
        ctx.destroy()


def caller_account(ctx: Any) -> str:
    """The account id from sts:GetCallerIdentity. Raises on an AWS or credential error."""
    return str(ctx.global_client("sts").get_caller_identity().get("Account") or "unknown")


def select_services(inventory: Any, service: str | None) -> list[Any]:
    """The billed services to analyze. Raises NoSpendError when the filter matches none."""
    if not service:
        return list(inventory.services)
    chosen = [s for s in inventory.services if s.service_name == service]
    if not chosen:
        raise NoSpendError(service, [s.service_name for s in inventory.services])
    return chosen


def no_analyzer_warning(service: str, *, prefix: str = "service") -> str:
    """Warning when the service filter names a billed service that has no analyzer."""
    return f"{prefix}: no analyzer covers {service}; it is listed under Spend only."


def run_pipeline(
    ctx: Any, request: ScanRequest, account_id: str, *, use_llm: bool = False,
    no_llm: bool = False,
    on_step: OnStep | None = None,
    warning_prefix: str = "service",
    warnings_seed: Sequence[str] | None = None,
    discover: Callable[..., Any] | None = None,
    analyze: Callable[..., list[ServiceAnalysisResult]] | None = None,
    load_policy_fn: Callable[..., Any] | None = None,
    build_report_fn: Callable[..., ReportData] | None = None,
    review_findings_fn: Callable[..., Any] | None = None,
    llm_client_fn: Callable[[], Any] | None = None,
    on_inventory: Callable[[Any], None] | None = None,
    on_policy: Callable[[Any], None] | None = None,
    on_analyzer: Callable[..., Any] | None = None,
    on_llm_call: Callable[[str], None] | None = None,
    on_review: Callable[[Any], None] | None = None,
) -> ReportData:
    """Discovery, the analyzers, the optional model review, and the report data.

    `request.regions` must be resolved (not empty). Raises NoSpendError when the service
    filter names a service without spend. Without `use_llm` and without `review_findings_fn`
    no LLM client is built. The CLI passes `review_findings_fn` so `--no-llm` still goes
    through `review_findings`.
    """
    from aws_finops_agent.analyze import analyze_services
    from aws_finops_agent.discovery import discover_services
    from aws_finops_agent.policy import load_policy
    from aws_finops_agent.report import build_report
    from aws_finops_agent.review import Review, review_findings

    discover_services = discover or discover_services
    analyze_services = analyze or analyze_services
    load_policy = load_policy_fn or load_policy
    build_report = build_report_fn or build_report

    def step(message: str) -> None:
        if on_step is not None:
            on_step(message)

    regions = list(request.regions)
    step(f"Cost Explorer: billed services over {request.days} days")
    inventory = discover_services(ctx, request.days)
    if on_inventory is not None:
        on_inventory(inventory)
    policy, warnings = load_policy()
    warnings = [*(warnings_seed or ()), *warnings]
    if on_policy is not None:
        on_policy(policy)

    to_analyze = select_services(inventory, request.service)
    if request.service and not to_analyze[0].has_analyzer:
        warnings.append(no_analyzer_warning(request.service, prefix=warning_prefix))

    def default_analyzer(name: str, region: str | None) -> None:
        step(f"Analyzer: {name} ({region or 'global'})")

    step(f"Analyzing {len(to_analyze)} billed services in {', '.join(regions)}")
    results = analyze_services(
        ctx, to_analyze, regions=regions, concurrency=request.concurrency,
        on_analyzer=on_analyzer or default_analyzer,
    )
    warnings.extend(warnings_from(results))

    if review_findings_fn is not None:
        client = llm_client_fn() if llm_client_fn is not None else None
        review = review_findings_fn(
            client, results, to_analyze, no_llm=no_llm,
            on_call=on_llm_call or (lambda label: step(f"LLM: {label}")),
        )
    elif use_llm:
        from aws_finops_agent.llm import LLMClient

        step("LLM review")
        review = review_findings(
            LLMClient(), results, to_analyze, on_call=lambda label: step(f"LLM: {label}")
        )
    else:
        review = Review()  # the --no-llm result: no verdicts, no notes, LLM skipped
    if on_review is not None:
        on_review(review)

    step("Building the report")
    return build_report(
        account_id=account_id, profile=request.profile, regions=regions, inventory=inventory,
        results=results, review=review, warnings=warnings, min_savings=request.min_savings,
        policy=policy,
    )
