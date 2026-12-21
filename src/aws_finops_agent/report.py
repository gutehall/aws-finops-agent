"""The scan result as one self-contained HTML page or as JSON, plus the money format.

Both come from the same `ReportData`, so the page and `--json` never disagree.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from aws_finops_agent.llm import result_line
from aws_finops_agent.models import (
    AnalyzerState,
    Inventory,
    Priority,
    RegionalSpend,
    ReportData,
    ReportFinding,
    ReportLLM,
    ReportSavings,
    ReportWindow,
    RightSizingRecommendation,
    SavingsByEvidence,
    ServiceAnalysisResult,
    ServiceRow,
)
from aws_finops_agent.policy import TagPolicy
from aws_finops_agent.review import (
    ReviewLike,
    _stringify,
    collect_findings,
    finding_id,
    savings_of,
)

TITLE = "aws-finops-agent"
TOP_ITEMS = 5
MAX_BARS = 12


def money(amount: float, currency: str) -> str:
    """`$1,234.50` for USD, `EUR 1,234.50` otherwise. Always two decimals, en-US grouping."""
    symbol = "$" if currency == "USD" else f"{currency} "
    if math.isnan(amount):
        return f"{symbol}NaN"
    if math.isinf(amount):
        return f"{symbol}{'-' if amount < 0 else ''}∞"
    # Decimal(float) is exact, so ties round away from zero like Intl.NumberFormat.
    rounded = Decimal(amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return f"{symbol}{rounded:,.2f}"


def priority_of(monthly_savings: float) -> Priority:
    """Priority from monthly savings, so waste and recommendations rank on one scale."""
    if monthly_savings >= 100:
        return "high"
    if monthly_savings >= 20:
        return "medium"
    return "low"


# ---------------------------------------------------------------- build


def _resource_group(resource_id: str, ids: set[str]) -> str:
    """Shortest id that is this resource or a parent (`cluster` owns `cluster/nodegroup`)."""
    parents = [item for item in ids if resource_id == item or resource_id.startswith(item + "/")]
    return min(parents, key=len) if parents else resource_id


def _consolidation_clusters(finding: ReportFinding) -> set[str]:
    if not finding.resource_id.startswith("consolidation/"):
        return set()
    raw = finding.current_configuration or ""
    try:
        config = json.loads(raw) if raw.startswith("{") else {}
    except json.JSONDecodeError:
        return set()
    names = config.get("clusterNames") or ""
    if not isinstance(names, str):
        return set()
    return {part.strip() for part in names.split(",") if part.strip()}


def _counted_ids(findings: Sequence[ReportFinding]) -> set[str]:
    """Ids of the findings the savings totals add up.

    Waste and right-size findings on one resource (service, region, resource id) are
    alternatives: an idle instance is removed, so its Graviton or resize saving never comes on
    top. A parent id also owns child ids (`cluster` and `cluster/nodegroup`). Only the largest
    one counts, waste first on a tie. An EKS consolidation finding is an alternative to the
    named clusters' own findings: the larger of those two totals counts. Commitments are kept
    apart and always count. Every finding stays on the page; only the totals change.
    """
    counted: set[str] = set()
    candidates: list[ReportFinding] = []
    ids_by_scope: dict[tuple[str, str], set[str]] = {}
    for f in findings:
        if f.kind == "governance":
            continue
        if f.commitment:
            counted.add(f.id)
            continue
        candidates.append(f)
        ids_by_scope.setdefault((f.service_name, f.region or ""), set()).add(f.resource_id)
    best: dict[tuple[str, str, str], ReportFinding] = {}
    for f in candidates:
        scope = (f.service_name, f.region or "")
        key = (*scope, _resource_group(f.resource_id, ids_by_scope[scope]))
        held = best.get(key)
        if held is None or (f.monthly_savings, f.kind == "waste") > (
            held.monthly_savings, held.kind == "waste"
        ):
            best[key] = f
    counted.update(f.id for f in best.values())

    by_id = {f.id: f for f in findings}
    for cons in [f for f in best.values() if f.resource_id.startswith("consolidation/")]:
        names = _consolidation_clusters(cons)
        if not names:
            continue
        overlapping = [
            by_id[fid]
            for fid in counted
            if fid != cons.id
            and fid in by_id
            and not by_id[fid].commitment
            and by_id[fid].kind != "governance"
            and by_id[fid].service_name == cons.service_name
            and (by_id[fid].region or "") == (cons.region or "")
            and any(
                by_id[fid].resource_id == name or by_id[fid].resource_id.startswith(name + "/")
                for name in names
            )
        ]
        overlap_total = sum(f.monthly_savings for f in overlapping)
        if cons.monthly_savings >= overlap_total:
            counted.difference_update(f.id for f in overlapping)
        else:
            counted.discard(cons.id)
    return counted


def build_report(
    *,
    account_id: str,
    regions: Sequence[str],
    inventory: Inventory,
    results: Sequence[ServiceAnalysisResult],
    review: ReviewLike,
    profile: str | None = None,
    generated: datetime | None = None,
    warnings: Sequence[str] | None = None,
    min_savings: float | None = None,
    policy: TagPolicy | None = None,
) -> ReportData:
    """Assemble the result once. Model verdicts are attached as labels; they change nothing else.

    `min_savings` (`--min-savings`): findings below this monthly amount leave the page and the totals.
    `policy`: adds $0 governance findings for missing required tags (never dropped by the floor,
    never totalled), and marks and sorts non-prod findings last. Dollar amounts never change.
    """
    floor = (
        max(float(min_savings), 0.0)
        if min_savings is not None and math.isfinite(min_savings)
        else 0.0
    )
    findings: list[ReportFinding] = []
    for service_name, f in collect_findings(results):
        savings = savings_of(f)
        if not savings >= floor:
            continue
        fid = finding_id(service_name, f)
        base: dict[str, Any] = {
            "id": fid,
            "priority": priority_of(savings),
            "service_name": service_name,
            "resource_id": f.resource_id,
            "resource_type": f.resource_type,
            "name": f.name,
            "tags": f.tags,
            "region": f.region,
            "price_source": f.price_source,
            "evidence": f.evidence,
            "monthly_savings": savings,
            "verdict": review.verdicts.get(fid),
        }
        if isinstance(f, RightSizingRecommendation):
            findings.append(ReportFinding(
                **base, kind="right-size", commitment=f.commitment is True,
                current_configuration=f.current_configuration,
                recommended_configuration=f.recommended_configuration,
                confidence=f.confidence, reasoning=f.reasoning,
            ))
        else:
            findings.append(ReportFinding(
                **base, kind="waste", commitment=False, waste_type=f.waste_type,
                severity=f.severity,
                reasoning=" ".join(part for part in (f.description, f.recommendation) if part),
            ))

    governance = _governance_findings(results, policy) if policy and policy.checks_tags else []
    if policy and policy.checks_environment:
        findings = _non_prod_last(findings, policy)
        governance = _non_prod_last(governance, policy)

    counted = _counted_ids(findings)

    def total(pick: Callable[[ReportFinding], bool]) -> float:
        return sum((f.monthly_savings for f in findings if f.id in counted and pick(f)), 0.0)

    waste = total(lambda f: f.kind == "waste")
    right_sizing = total(lambda f: f.kind == "right-size" and not f.commitment)
    commitment = total(lambda f: f.commitment)
    # Graded like `waste + right_sizing`: every counted non-commitment finding.
    savings_findings = (
        f for f in findings if f.id in counted and f.kind != "governance" and not f.commitment
    )
    graded: dict[str, float] = {"priced": 0.0, "rate": 0.0, "share": 0.0, "ungraded": 0.0}
    for finding in savings_findings:
        graded[finding.evidence or "ungraded"] += finding.monthly_savings
    by_evidence = SavingsByEvidence(**graded)

    # A result's service_name is its analyzer's name ("Lambda"), not the Cost Explorer name
    # ("AWS Lambda"); billed_services lists the Cost Explorer names the run covered.
    by_service: dict[str, list[ServiceAnalysisResult]] = {}
    for r in results:
        for name in dict.fromkeys([*r.billed_services, r.service_name]):
            by_service.setdefault(name, []).append(r)

    services: list[ServiceRow] = []
    for s in inventory.services:
        svc_results = by_service.get(s.service_name) or []
        if not s.has_analyzer:
            analyzer: AnalyzerState = "no analyzer"
            error: str | None = None
        elif not svc_results:
            analyzer = "not run"
            error = None
        else:
            failed = [r for r in svc_results if not r.analyzed]
            if failed:
                analyzer = "failed"
                parts = [
                    f"{r.region}: {r.error}" if r.region and len(svc_results) > 1 else r.error
                    for r in failed
                    if r.error
                ]
                error = "; ".join(parts) if parts else None
            else:
                analyzer = "ran"
                error = None
        services.append(ServiceRow(
            service_name=s.service_name, spend=s.spend, has_analyzer=s.has_analyzer,
            analyzer=analyzer, error=error,
        ))

    llm = review.llm
    when = generated if generated is not None else datetime.now(timezone.utc)
    return ReportData(
        title=TITLE,
        account_id=account_id,
        profile=profile,
        regions=list(regions),
        generated=_iso(when),
        window=ReportWindow(start=inventory.start, end=inventory.end, days=inventory.days),
        currency=inventory.currency,
        spend=inventory.total_spend,
        savings=ReportSavings(
            total=waste + right_sizing, waste=waste, right_sizing=right_sizing,
            commitment=commitment, floor=floor,
            actionable=by_evidence.priced + by_evidence.rate, by_evidence=by_evidence,
        ),
        llm=ReportLLM(
            status=llm.status, provider=llm.provider, model=llm.model, reason=llm.reason,
            line=result_line(llm),
        ),
        warnings=list(warnings or []),
        services=services,
        by_region=[RegionalSpend.model_validate(r.model_dump()) for r in inventory.by_region],
        findings=[*findings, *governance],
        notes=list(review.notes),
    )


def governance_id(service_name: str, resource_type: str, resource_id: str, region: str | None) -> str:
    """`f_<12 hex>` for a resource's governance finding: one per resource."""
    payload = _stringify(["governance", service_name, resource_type, resource_id, region or ""])
    return f"f_{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def _governance_findings(
    results: Sequence[ServiceAnalysisResult], policy: TagPolicy
) -> list[ReportFinding]:
    """One $0 finding per resource missing required tags, over every finding before the floor.

    Resources with unknown tags (None) are not judged. Opted-out resources are skipped.
    """
    # identity pulls in boto3; the CLI imports this module for --help, so load it only here.
    from aws_finops_agent.identity import is_excluded

    seen: set[tuple[str, str, str]] = set()
    out: list[ReportFinding] = []
    for service_name, f in collect_findings(results):
        key = (service_name, f.region or "", f.resource_id)
        if key in seen:
            continue
        seen.add(key)
        if f.tags is None or is_excluded(f.tags):
            continue
        missing = policy.missing(f.tags)
        if not missing:
            continue
        out.append(ReportFinding(
            id=governance_id(service_name, f.resource_type, f.resource_id, f.region),
            kind="governance", commitment=False, priority="low", service_name=service_name,
            resource_id=f.resource_id, resource_type=f.resource_type, name=f.name, tags=f.tags,
            region=f.region, monthly_savings=0.0, missing_tags=missing,
            reasoning=f"Missing required tag(s): {', '.join(missing)} (required by the tag policy).",
        ))
    return out


def _non_prod_last(findings: list[ReportFinding], policy: TagPolicy) -> list[ReportFinding]:
    """Mark non-prod findings and move them after the rest, keeping each group's order."""
    marked = [f.model_copy(update={"environment": policy.non_prod(f.tags)}) for f in findings]
    return sorted(marked, key=lambda f: f.environment is not None)


def _iso(when: datetime) -> str:
    """Date.prototype.toISOString: UTC with milliseconds. A naive datetime is local time."""
    utc = when.astimezone(timezone.utc)
    return f"{utc:%Y-%m-%dT%H:%M:%S}.{utc.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------- JSON

# Key order of the TypeScript finding objects: the shared fields, then the kind's own.
_FINDING_KEYS = {
    "right-size": [
        "id", "priority", "serviceName", "resourceId", "resourceType", "name", "tags", "region",
        "priceSource", "evidence", "monthlySavings", "verdict", "environment", "kind", "commitment",
        "currentConfiguration", "recommendedConfiguration", "confidence", "reasoning",
    ],
    "waste": [
        "id", "priority", "serviceName", "resourceId", "resourceType", "name", "tags", "region",
        "priceSource", "evidence", "monthlySavings", "verdict", "environment", "kind", "commitment",
        "wasteType", "severity", "reasoning",
    ],
    "governance": [
        "id", "priority", "serviceName", "resourceId", "resourceType", "name", "tags", "region",
        "priceSource", "evidence", "monthlySavings", "verdict", "environment", "kind", "commitment",
        "missingTags", "reasoning",
    ],
}

_SURROGATE = re.compile("[\ud800-\udfff]")


def _js_value(value: Any) -> Any:
    """Values as JSON.stringify writes them: whole floats as integers, NaN and infinities as null."""
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value.is_integer() and abs(value) < 1e21:
            return int(value)
        return value
    if isinstance(value, dict):
        return {k: _js_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_js_value(v) for v in value]
    return value


def _json_text(value: Any, indent: int | None) -> str:
    """JSON.stringify output: raw non-ASCII, lone surrogates escaped."""
    separators = (",", ":") if indent is None else (",", ": ")
    text = json.dumps(_js_value(value), indent=indent, ensure_ascii=False, separators=separators)
    return _SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def render_json(data: ReportData) -> str:
    """`--json`: the same result as the page, with the LLM labels."""
    # Absent values are left out, as JSON.stringify leaves out undefined.
    out = data.model_dump(mode="json", by_alias=True, exclude_none=True)
    out["findings"] = [
        {key: f[key] for key in _FINDING_KEYS[f["kind"]] if key in f} for f in out["findings"]
    ]
    return f"{_json_text(out, indent=2)}\n"


# ---------------------------------------------------------------- HTML

_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
_ESCAPE_RE = re.compile("[&<>\"']")


def _js(value: str | None) -> str:
    """A possibly missing string as a JavaScript template literal prints it."""
    return "undefined" if value is None else value


def _num(value: float) -> str:
    """A number as a JavaScript template literal prints it (whole floats without `.0`)."""
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    return str(value)


def esc(value: str | float | None) -> str:
    """Escape for text and quoted attributes. Every account-derived string goes through here."""
    if value is None:
        text = ""
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        text = _num(value)
    else:
        text = str(value)
    return _ESCAPE_RE.sub(lambda m: _ESCAPES[m.group()], text)


_PRICE_SOURCE = {
    "price-list": "AWS Price List API (live)",
    "legacy-table": "Published list figure (embedded table)",
}

_EVIDENCE = {"priced": "priced", "rate": "rate card", "share": "assumed share"}

_VERDICT_LABEL = {"confirm": "confirm", "false_positive": "false positive", "unsure": "unsure"}


def _tag_chips(tags: dict[str, str] | None) -> str:
    if tags is None:
        return '<div class="chips"><span class="chip muted">Tags unknown</span></div>'
    if not tags:
        return '<div class="chips"><span class="chip muted">No tags</span></div>'
    chips = "".join(
        f'<span class="chip tag"><b>{esc(k)}</b>{"" if v == "" else "=" + esc(v)}</span>'
        for k, v in tags.items()
    )
    return f'<div class="chips">{chips}</div>'


def _card(f: ReportFinding, currency: str) -> str:
    facts = [
        f"<span>Service: <b>{esc(f.service_name)}</b></span>",
        f"<span>Region: <b>{esc(f.region if f.region is not None else 'global')}</b></span>",
    ]
    if f.kind == "right-size":
        facts.append(f"<span>Current: <b>{esc(f.current_configuration)}</b></span>")
        facts.append(f"<span>Recommended: <b>{esc(f.recommended_configuration)}</b></span>")
    elif f.kind == "waste":
        facts.append(f"<span>Waste: <b>{esc(f.waste_type)}</b></span>")
    if f.kind == "governance":
        facts.append(f"<span>Missing tags: <b>{esc(', '.join(f.missing_tags or []))}</b></span>")
    else:
        facts.append(
            f'<span>Savings: <b class="save">{esc(money(f.monthly_savings, currency))}/mo</b></span>'
        )
    if f.environment is not None:
        facts.append(f"<span>Environment: <b>{esc(f.environment)}</b> (non-prod)</span>")
    if f.confidence:
        facts.append(f"<span>Confidence: <b>{esc(f.confidence)}</b></span>")
    if f.severity:
        facts.append(f"<span>Severity: <b>{esc(f.severity)}</b></span>")
    if f.kind != "governance":
        evidence = _EVIDENCE[f.evidence] if f.evidence else "ungraded"
        facts.append(f"<span>Evidence: <b>{esc(evidence)}</b></span>")
    if f.price_source:
        source = _PRICE_SOURCE.get(f.price_source, f.price_source)
        facts.append(f"<span>Price source: <b>{esc(source)}</b></span>")
    verdict = (
        f'<p class="verdict {esc(f.verdict.verdict)}">LLM verdict: '
        f"<b>{esc(_VERDICT_LABEL.get(f.verdict.verdict))}</b> — {esc(f.verdict.why)}</p>"
        if f.verdict
        else ""
    )
    name = f"\n    <span>Name: <b>{esc(f.name)}</b></span>" if f.name else ""
    return (
        f'<article class="finding" data-kind="{f.kind}" data-priority="{f.priority}" id="{esc(f.id)}">\n'
        f"  <header>\n"
        f'    <span class="badge {f.priority}">{f.priority}</span>\n'
        f'    <span class="kind">{"commitment" if f.commitment else f.kind}</span>\n'
        f"    <h3>{esc(f.resource_type)}</h3>\n"
        f"  </header>\n"
        f'  <div class="identity">\n'
        f"    <span>Resource id: <code>{esc(f.resource_id)}</code></span>{name}\n"
        f"  </div>\n"
        f"  {_tag_chips(f.tags)}\n"
        f'  <div class="facts">{"".join(facts)}</div>\n'
        f"  <h4>Reasoning</h4>\n"
        f"  <p>{esc(f.reasoning)}</p>\n"
        f"  {verdict}\n"
        f"</article>"
    )


def _to_fixed_1(value: float) -> str:
    """Number.prototype.toFixed(1): exact value, ties to the larger number."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    return str(Decimal(value).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _bars(all_: list[tuple[str, float]], currency: str) -> str:
    rows = all_[:MAX_BARS]
    values = [value for _, value in rows]
    # Math.max: any NaN makes the result NaN.
    scale = math.nan if any(math.isnan(v) for v in values) else max([*values, 0.0])
    if not rows or scale <= 0:
        return '<p class="empty">No spend in the window.</p>'
    more = len(all_) - len(rows)
    lines = []
    for label, value in rows:
        ratio = value / scale * 100
        width = _to_fixed_1(math.nan if math.isnan(ratio) else max(ratio, 0.5))
        lines.append(
            f'<div class="bar-row"><span class="bar-name" title="{esc(label)}">{esc(label)}</span>'
            f'<span class="track" aria-hidden="true"><span class="bar" style="width: {width}%">'
            f'</span></span><span class="bar-n">{esc(money(value, currency))}</span></div>'
        )
    if more > 0:
        lines.append(f'<p class="muted small">+{more} more in the Spend view</p>')
    return "\n".join(lines)


def _top_list(items: list[ReportFinding], currency: str) -> str:
    if not items:
        return '<p class="empty">None.</p>'
    parts = []
    for f in items:
        label = f.name if f.name is not None else f.resource_id
        region = f" · {esc(f.region)}" if f.region else ""
        chip = ' <span class="chip">commitment</span>' if f.commitment else ""
        what = (
            f"{f.current_configuration or ''} → {f.recommended_configuration or ''}"
            if f.kind == "right-size"
            else f.waste_type
        )
        parts.append(
            f'<li class="fix"><a href="#{esc(f.id)}">{esc(label)}</a> '
            f'<span class="muted">{esc(f.service_name)}{region}</span> '
            f'<span class="save">{esc(money(f.monthly_savings, currency))}/mo</span>{chip}'
            f'<div class="muted small">{esc(what)}</div></li>'
        )
    return f'<ol class="fixes">{"".join(parts)}</ol>'


def _warnings_block(warnings: list[str]) -> str:
    if not warnings:
        return ""
    items = "".join(f"<li>{esc(w)}</li>" for w in warnings)
    return f'<section class="warnings-list"><h2>Warnings</h2><ul>{items}</ul></section>'


def _filter(attr: str, value: str, label: str, n: int, pressed: bool = False) -> str:
    return (
        f'<button type="button" data-{attr}="{value}" aria-pressed="{"true" if pressed else "false"}" '
        f'aria-controls="findings">{label} ({n})</button>'
    )


_CSS = """  :root { color-scheme: dark;
    --bg: #0d1117; --fg: #e6edf3; --muted: #9198a1; --line: #30363d; --panel: #161b22;
    --high: #f47067; --medium: #e0a040; --low: #6cb6ff; --warn: #b083f0; --link: #58a6ff; --met: #3fb950; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg);
         font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
  main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  h2 { font-size: 16px; margin: 24px 0 8px; }
  a { color: var(--link); text-decoration: none; } a:hover, a:focus-visible { text-decoration: underline; }
  .meta { color: var(--muted); margin: 0 0 24px; display: flex; flex-wrap: wrap; gap: 4px 20px; }
  .meta b { color: var(--fg); font-weight: 600; }
  .muted { color: var(--muted); } .small { font-size: 13px; }
  .counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .count { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; background: var(--panel); }
  .count .n { font-size: 26px; font-weight: 600; }
  .count .label { color: var(--muted); font-size: 13px; }
  .count.savings .n { color: var(--met); } .count.warnings .n { color: var(--warn); }
  .warnings-list { border: 1px solid var(--line); border-left: 4px solid var(--warn); border-radius: 8px;
                   padding: 12px 16px; margin-bottom: 24px; background: var(--panel); }
  .warnings-list h2 { font-size: 15px; margin: 0 0 8px; } .warnings-list ul { margin: 0; padding-left: 20px; }
  .views, .tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 1px solid var(--line); }
  .views { margin: 8px 0 20px; } .tabs { margin-bottom: 16px; }
  .views button, .tabs button { background: none; border: 0; border-bottom: 2px solid transparent; color: var(--muted);
                                padding: 8px 14px; font: inherit; cursor: pointer; }
  .views button { font-size: 16px; }
  .views button[aria-pressed="true"] { color: var(--fg); border-bottom-color: var(--link); font-weight: 600; }
  .tabs button[aria-pressed="true"] { color: var(--fg); border-bottom-color: var(--fg); font-weight: 600; }
  .tabs .sep { width: 1px; background: var(--line); margin: 6px 6px; }
  .finding { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
  .finding header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px; }
  .finding h3 { font-size: 15px; margin: 0; }
  .finding h4 { font-size: 13px; margin: 12px 0 4px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .finding p { margin: 0; white-space: pre-wrap; }
  .badge { font-size: 12px; font-weight: 600; padding: 1px 8px; border-radius: 999px; border: 1px solid currentColor; text-transform: capitalize; }
  .badge.high { color: var(--high); } .badge.medium { color: var(--medium); } .badge.low { color: var(--low); }
  .kind { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .identity { margin: 8px 0 0; display: flex; flex-wrap: wrap; gap: 4px 16px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  .facts { color: var(--muted); font-size: 13px; margin: 8px 0 0; display: flex; flex-wrap: wrap; gap: 4px 16px; }
  .facts b { color: var(--fg); font-weight: 600; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; font-size: 12px; }
  .chip { border: 1px solid var(--line); border-radius: 999px; padding: 1px 8px; color: var(--muted); }
  .chip.tag b { color: var(--fg); font-weight: 600; }
  .verdict { margin-top: 10px !important; font-size: 13px; color: var(--muted); }
  .verdict.confirm b { color: var(--met); } .verdict.false_positive b { color: var(--high); } .verdict.unsure b { color: var(--medium); }
  .save { color: var(--met); }
  .empty { color: var(--muted); padding: 12px 0; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .chart { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; }
  .chart h3 { font-size: 13px; margin: 0 0 8px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .bar-row { display: grid; grid-template-columns: minmax(90px, 220px) 1fr auto; align-items: center; gap: 4px 12px; margin: 6px 0; font-size: 14px; }
  .bar-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .track { height: 14px; border-radius: 4px; background: var(--bg); overflow: hidden; display: block; }
  .bar { display: block; height: 100%; min-width: 3px; background: var(--link); }
  .bar-n { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
  .fixes { margin: 0; padding-left: 20px; display: grid; gap: 6px; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; }
  th, td { border-bottom: 1px solid var(--line); padding: 6px 8px; text-align: left; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  .notes { border: 1px dashed var(--line); border-radius: 8px; padding: 12px 16px; margin-top: 24px; }
  .notes h2 { margin-top: 0; } .notes ul { margin: 8px 0 0; padding-left: 20px; }
  @media (max-width: 560px) { .bar-row { grid-template-columns: 1fr auto; } .bar-row .track { grid-column: 1 / -1; grid-row: 2; } }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  [hidden] { display: none !important; }"""

_SCRIPT = """(function () {
  // Every view is in the markup unhidden, so the page still shows all of it without script.
  var views = document.querySelectorAll(".views button");
  function showView(name) {
    views.forEach(function (b) {
      var view = b.getAttribute("data-view");
      b.setAttribute("aria-pressed", view === name ? "true" : "false");
      document.getElementById("view-" + view).hidden = view !== name;
    });
  }
  views.forEach(function (b) { b.addEventListener("click", function () { showView(b.getAttribute("data-view")); }); });
  showView("summary");

  var want = { kind: "all", priority: "all" };
  var items = document.querySelectorAll("#findings .finding");
  var empty = document.querySelector("#findings .empty");
  function apply() {
    var shown = 0;
    items.forEach(function (item) {
      var show = (want.kind === "all" || item.getAttribute("data-kind") === want.kind)
        && (want.priority === "all" || item.getAttribute("data-priority") === want.priority);
      item.hidden = !show;
      if (show) { shown += 1; }
    });
    empty.hidden = shown > 0;
  }
  function choose(attr, value) {
    want[attr] = value;
    document.querySelectorAll(".tabs button[data-" + attr + "]").forEach(function (o) {
      o.setAttribute("aria-pressed", o.getAttribute("data-" + attr) === value ? "true" : "false");
    });
  }
  ["kind", "priority"].forEach(function (attr) {
    document.querySelectorAll(".tabs button[data-" + attr + "]").forEach(function (b) {
      b.addEventListener("click", function () { choose(attr, b.getAttribute("data-" + attr)); apply(); });
    });
  });
  // A top-list link clears the filters first, so its card is never hidden when the page jumps to it.
  document.querySelectorAll(".fixes a").forEach(function (a) {
    a.addEventListener("click", function () { choose("kind", "all"); choose("priority", "all"); apply(); showView("findings"); });
  });
})();"""


def render_html(data: ReportData) -> str:
    """One self-contained page: inline CSS and script, no external assets, readable with script off."""
    c = data.currency

    def count(pick: Callable[[ReportFinding], bool]) -> int:
        return sum(1 for f in data.findings if pick(f))

    region_rows = [(f"{r.service_name} · {r.region}", r.spend) for r in data.by_region]
    service_rows = [(s.service_name, s.spend) for s in data.services]
    recs = [f for f in data.findings if f.kind == "right-size" and f.monthly_savings > 0][
        :TOP_ITEMS
    ]
    waste = [f for f in data.findings if f.kind == "waste" and f.monthly_savings > 0][:TOP_ITEMS]
    floor = (
        f" Findings under {money(data.savings.floor, c)}/mo are left out."
        if data.savings.floor > 0
        else ""
    )
    commitment = (
        f", plus {esc(money(data.savings.commitment, c))}/mo from commitments"
        if data.savings.commitment > 0
        else ""
    )
    floor_line = f'<p class="muted small">{esc(floor.strip())}</p>' if floor else ""
    graded = data.savings.by_evidence
    evidence_line = (
        '<p class="muted small evidence-split">'
        f"Priced {esc(money(graded.priced, c))} · Rate card {esc(money(graded.rate, c))} · "
        f"Assumed share {esc(money(graded.share, c))} · Ungraded {esc(money(graded.ungraded, c))}"
        f" — {esc(money(data.savings.total, c))}/mo across all findings, each resource counted"
        " once at its largest saving. The headline is priced plus rate card.</p>"
    )
    by_priority = {
        p: sum(1 for f in data.findings if f.priority == p) for p in ("high", "medium", "low")
    }
    priorities = "\n      ".join(
        _filter("priority", p, p[0].upper() + p[1:], n) for p, n in by_priority.items()
    )
    cards = "\n".join(_card(f, c) for f in data.findings)
    empty_hidden = " hidden" if data.findings else ""
    notes = ""
    if data.notes:
        note_items = "".join(
            f'<li><b>{esc(n.service_name)}</b> <span class="muted">'
            f"({esc(money(n.spend, c))} in the window)</span>: {esc(n.why)}</li>"
            for n in data.notes
        )
        notes = (
            '<section class="notes">\n'
            "      <h2>Unverified notes</h2>\n"
            '      <p class="muted small">Billed services with no analyzer that the model suggests'
            " a later look at. Not verified; spend is from Cost Explorer.</p>\n"
            f"      <ul>{note_items}</ul>\n"
            "    </section>"
        )
    service_table = "\n        ".join(
        f'<tr><td>{esc(s.service_name)}</td><td class="num">{esc(money(s.spend, c))}</td>'
        f"<td>{esc(s.analyzer)}{_error_span(s.error)}</td></tr>"
        for s in data.services
    )
    days = data.window.days
    n_findings = len(data.findings)
    n_governance = count(lambda f: f.kind == "governance")
    # Only with a tag policy, so a default page is unchanged.
    governance_filter = (
        f'\n      {_filter("kind", "governance", "Governance", n_governance)}' if n_governance else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{TITLE}</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
  <h1>{TITLE}</h1>
  <p class="meta">
    <span>Account: <b>{esc(data.account_id)}</b></span>
    <span>Profile: <b>{esc(data.profile if data.profile is not None else "default chain")}</b></span>
    <span>Regions: <b>{esc(", ".join(data.regions))}</b></span>
    <span>Window: <b>{esc(data.window.start)} to {esc(data.window.end)} ({days} days)</b></span>
    <span>Generated: <b>{esc(data.generated)}</b></span>
    <span>{esc(data.llm.line)}</span>
  </p>

  <nav class="views" aria-label="Report view">
    <button type="button" data-view="summary" aria-pressed="true" aria-controls="view-summary">Summary</button>
    <button type="button" data-view="findings" aria-pressed="false" aria-controls="view-findings">Findings ({n_findings})</button>
    <button type="button" data-view="spend" aria-pressed="false" aria-controls="view-spend">Spend ({len(data.services)} services)</button>
  </nav>

  <div id="view-summary">
    <h2 class="sr-only">Summary</h2>
    <section class="counts" aria-label="Totals">
      <div class="count"><div class="n">{esc(money(data.spend, c))}</div><div class="label">Spend in the last {days} days</div></div>
      <div class="count savings"><div class="n">{esc(money(data.savings.actionable, c))}/mo</div><div class="label">Actionable monthly savings{commitment}</div></div>
      <div class="count"><div class="n">{n_findings}</div><div class="label">Findings</div></div>
      <div class="count warnings"><div class="n">{len(data.warnings)}</div><div class="label">Warnings</div></div>
    </section>
    {evidence_line}
    {floor_line}
    <div class="charts">
      <figure class="chart"><h3>Spend by service</h3>{_bars(service_rows, c)}</figure>
      <figure class="chart"><h3>Spend by service and region</h3>{_bars(region_rows, c)}</figure>
    </div>
    <div class="charts">
      <section class="chart"><h3>Top recommendations</h3>{_top_list(recs, c)}</section>
      <section class="chart"><h3>Top waste</h3>{_top_list(waste, c)}</section>
    </div>
  </div>

  <div id="view-findings">
    <h2>Findings</h2>
    <nav class="tabs" aria-label="Filter findings">
      {_filter("kind", "all", "All", n_findings, True)}
      {_filter("kind", "waste", "Waste", count(lambda f: f.kind == "waste"))}
      {_filter("kind", "right-size", "Right-size", count(lambda f: f.kind == "right-size"))}{governance_filter}
      <span class="sep" aria-hidden="true"></span>
      {_filter("priority", "all", "Any priority", n_findings, True)}
      {priorities}
    </nav>
    <p class="muted small">Priority by monthly savings: high from {esc(money(100, c))}, medium from {esc(money(20, c))}, low below.{esc(floor)}</p>
    <section id="findings" aria-live="polite">
      {cards}
      <p class="empty"{empty_hidden}>No findings.</p>
    </section>
    {notes}
  </div>

  <div id="view-spend">
    <h2>Spend</h2>
    {_warnings_block(data.warnings)}
    <table>
      <thead><tr><th>Service</th><th class="num">Blended cost ({days} days)</th><th>Analyzer</th></tr></thead>
      <tbody>
        {service_table}
      </tbody>
    </table>
  </div>
</main>
<script>
{_SCRIPT}
</script>
</body>
</html>
"""


def _error_span(error: str | None) -> str:
    return f' <span class="muted small">({esc(error)})</span>' if error else ""
