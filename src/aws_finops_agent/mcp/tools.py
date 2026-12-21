"""What the MCP tools do, without the MCP SDK.

Each tool returns a JSON-ready dict. A problem the model should read raises ToolError, and the
server turns it into an error result: stdout is the JSON-RPC stream, so no traceback goes there.

A scan here is read-only like the CLI's, writes no report file, and calls a model only when
use_llm is true.
"""

from __future__ import annotations

import importlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    CredentialRetrievalError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from aws_finops_agent import scan
from aws_finops_agent.config import DEFAULT_CONCURRENCY, DEFAULT_DAYS
from aws_finops_agent.models import ReportData, ReportFinding, ServiceMapping
from aws_finops_agent.service_mappings import SERVICE_MAPPINGS

Progress = Callable[[str], None]

MAX_CONCURRENCY = 32  # the CLI's --concurrency cap
DEFAULT_LIMIT = 40
MAX_LIMIT = 200
LIST_ANALYZERS_LIMIT = 50
LIST_ANALYZERS_MAX = 200

_CREDENTIAL_ERRORS = (
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
    SSOTokenLoadError,
    CredentialRetrievalError,
)
_REFRESH = (
    "Refresh the credentials (for SSO: aws sso login) and try again. The server cannot prompt "
    "for an MFA code."
)


class ToolError(Exception):
    """A problem the model should read as the tool's result."""


class ScanCancelled(BaseException):
    """The client cancelled the call.

    A BaseException, so an analyzer's `except Exception` cannot catch it and carry on."""


# --- The scan and its cache -----------------------------------------------------------------

# (profile, regions, days, service, min_savings, concurrency, use_llm). Concurrency is part
# of the key: it can change which analyzers finish (timeouts, throttling), so results differ.
Key = tuple[str | None, tuple[str, ...], int, str | None, float, int, bool]
# (account id, window start, window end, regions, service)
Stamp = tuple[str, str, str, tuple[str, ...], str | None]


@dataclass(frozen=True)
class ScanRecord:
    """One finished scan and what it was asked for."""

    key: Key
    stamp: Stamp
    data: ReportData


class ScanState:
    """The last finished scan of this server process. get_finding reads it; a scan with the
    same arguments, account, and Cost Explorer window returns it instead of scanning again,
    unless refresh is true."""

    def __init__(self) -> None:
        self.last: ScanRecord | None = None
        # One scan at a time.
        self.lock = threading.Lock()


def _reporter(progress: Progress | None, cancelled: Callable[[], bool] | None) -> Progress:
    def report(message: str) -> None:
        check_cancelled(cancelled)
        if progress is not None:
            progress(message)

    return report


def check_cancelled(cancelled: Callable[[], bool] | None) -> None:
    if cancelled is not None and cancelled():
        raise ScanCancelled


def _validate(
    profile: str | None, regions: list[str] | None, days: int, service: str | None,
    min_savings: float, concurrency: int, limit: int,
) -> tuple[str | None, list[str] | None, str | None]:
    """The trimmed profile, regions (deduplicated, in order) and service, or ToolError."""
    if profile is not None:
        profile = profile.strip()
        if not profile:
            raise ToolError("profile needs a name, or leave it out for the default chain")
    if service is not None:
        service = service.strip()
        if not service:
            raise ToolError("service needs a Cost Explorer service name")
    if regions is not None:
        regions = list(dict.fromkeys(r.strip() for r in regions if r.strip()))
        if not regions:
            raise ToolError("regions needs at least one region, or leave it out")
        for region in regions:
            if not scan.REGION_NAME.fullmatch(region):
                raise ToolError(f"regions: not a region name: {region}")
    if isinstance(days, bool) or days < 1:
        raise ToolError(f"days must be at least 1, got {days}")
    if not min_savings >= 0 or min_savings == float("inf"):
        raise ToolError(f"min_savings must be a number of at least 0, got {min_savings}")
    if not 1 <= concurrency <= MAX_CONCURRENCY:
        raise ToolError(f"concurrency must be 1 to {MAX_CONCURRENCY}, got {concurrency}")
    if not 1 <= limit <= MAX_LIMIT:
        raise ToolError(f"limit must be 1 to {MAX_LIMIT}, got {limit}")
    return profile, regions, service


def _aws_error(error: BaseException, what: str) -> ToolError:
    """A credential, MFA or AWS error as a short message without a traceback."""
    if isinstance(error, _CREDENTIAL_ERRORS):
        return ToolError(f"AWS credentials are not usable: {error}. {_REFRESH}")
    if isinstance(error, ClientError):
        code = (error.response.get("Error") or {}).get("Code") or "ClientError"
        return ToolError(f"{what} failed: {code}: {error}")
    if isinstance(error, BotoCoreError):
        return ToolError(f"{what} failed: {type(error).__name__}: {error}")
    return ToolError(f"{what} failed: {error}. {_REFRESH}")


def _is_mfa_prompt(error: RuntimeError) -> bool:
    # aws.context.prompt_for_mfa_code: "Profile requires MFA (...) but stdin is not a terminal."
    return "requires MFA" in str(error)


def run_scan(
    state: ScanState,
    request: scan.ScanRequest,
    *,
    use_llm: bool = False,
    refresh: bool = False,
    progress: Progress | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[ScanRecord, bool]:
    """Scan, or return the cached scan when the arguments, account and window match.

    `request.regions` empty means the profile's default region. Returns (record, cached).
    refresh true skips the cache and scans again. Raises ScanCancelled when cancelled() turns
    true at a progress step; a cancelled scan is not cached. Raises ToolError when another
    scan already holds the lock."""
    from aws_finops_agent.aws.context import default_regions
    from aws_finops_agent.discovery import cost_window

    report = _reporter(progress, cancelled)
    try:
        regions = request.regions or tuple(default_regions(request.profile))
    except BotoCoreError as error:  # a malformed shared config file
        raise _aws_error(error, "AWS config") from None
    request = scan.ScanRequest(
        profile=request.profile, regions=regions, days=request.days, service=request.service,
        min_savings=request.min_savings, concurrency=request.concurrency,
    )
    key: Key = (
        request.profile, regions, request.days, request.service, request.min_savings,
        request.concurrency, use_llm,
    )
    if not state.lock.acquire(blocking=False):
        raise ToolError(
            "scan in progress: another scan_account call is already running. "
            "Wait for it to finish, then try again."
        )
    try:
        report(f"Profile: {request.profile or 'default credential chain'} · regions: "
               f"{', '.join(regions)}")
        try:
            with scan.scan_context(request.profile, regions[0]) as ctx:
                try:
                    account_id = scan.caller_account(ctx)
                except (*_CREDENTIAL_ERRORS, ClientError, BotoCoreError) as error:
                    raise _aws_error(error, "sts:GetCallerIdentity") from None
                start, end = cost_window(request.days)
                stamp: Stamp = (account_id, start, end, regions, request.service)
                last = state.last
                if (
                    not refresh
                    and last is not None
                    and last.key == key
                    and last.stamp == stamp
                ):
                    return last, True
                try:
                    data = scan.run_pipeline(
                        ctx, request, account_id, use_llm=use_llm, on_step=report
                    )
                except scan.NoSpendError as error:
                    raise ToolError(f"service: {error}") from None
                except (*_CREDENTIAL_ERRORS, ClientError, BotoCoreError) as error:
                    # Analyzer errors become warnings in the registry; this is discovery.
                    raise _aws_error(error, "Cost Explorer (ce:GetCostAndUsage)") from None
        except (ProfileNotFound, BotoCoreError) as error:  # raised when the session is built
            raise _aws_error(error, "profile") from None
        except RuntimeError as error:
            if _is_mfa_prompt(error):
                raise ToolError(f"{error} {_REFRESH}") from None
            raise
        # An analyzer may finish after the cancel; drop its result.
        check_cancelled(cancelled)
        record = ScanRecord(key, stamp, data)
        state.last = record
        return record, False
    finally:
        state.lock.release()


# --- Result shapes --------------------------------------------------------------------------


def _short(f: ReportFinding) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": f.id,
        "kind": f.kind,
        "priority": f.priority,
        "service_name": f.service_name,
        "resource_id": f.resource_id,
        "resource_type": f.resource_type,
        "region": f.region,
        "monthly_savings": f.monthly_savings,
        "evidence": f.evidence,
        "commitment": f.commitment,
    }
    if f.kind == "waste":
        row.update(waste_type=f.waste_type, severity=f.severity)
    elif f.kind == "right-size":
        row["confidence"] = f.confidence
    else:
        row["missing_tags"] = list(f.missing_tags or [])
    return row


def scan_result(record: ScanRecord, cached: bool, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    """The summary, the services, the notes that say what a zero means, and the short list."""
    data = record.data
    findings = data.findings
    return {
        "summary": {
            "account_id": data.account_id,
            "window": data.window.model_dump(),
            "currency": data.currency,
            "spend": data.spend,
            "savings": data.savings.model_dump(),
            "warnings": list(data.warnings),
        },
        "services": [
            {"service_name": s.service_name, "spend": s.spend, "analyzer": s.analyzer,
             "error": s.error}
            for s in data.services
        ],
        "notes": {
            "regions": list(data.regions),
            "service_filter": record.stamp[4],
            "min_savings": data.savings.floor,
            "llm": {"status": data.llm.status, "line": data.llm.line},
            # data.services keeps discovery's order: highest spend first.
            "services_without_analyzer": [
                s.service_name for s in data.services if not s.has_analyzer
            ],
            "total_findings": len(findings),
            "returned": min(len(findings), limit),
            "truncated": max(0, len(findings) - limit),
            "cached": cached,
        },
        "findings": [_short(f) for f in findings[:limit]],
    }


def scan_account(
    state: ScanState,
    profile: str | None = None,
    regions: list[str] | None = None,
    days: int = DEFAULT_DAYS,
    service: str | None = None,
    min_savings: float = 0,
    concurrency: int = DEFAULT_CONCURRENCY,
    use_llm: bool = False,
    limit: int = DEFAULT_LIMIT,
    refresh: bool = False,
    progress: Progress | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Scan the account (or reuse the cached scan) and return the short result."""
    profile, regions, service = _validate(
        profile, regions, days, service, min_savings, concurrency, limit
    )
    request = scan.ScanRequest(
        profile=profile, regions=tuple(regions or ()), days=days, service=service,
        min_savings=float(min_savings), concurrency=concurrency,
    )
    record, cached = run_scan(
        state, request, use_llm=use_llm, refresh=refresh, progress=progress,
        cancelled=cancelled,
    )
    return scan_result(record, cached, limit)


def get_finding(
    state: ScanState, finding_id: str, resource_id: str | None = None, region: str | None = None
) -> dict[str, Any]:
    """One finding from the last scan, in full. Never scans."""
    record = state.last
    if record is None:
        raise ToolError("No scan yet in this session: call scan_account first.")
    matches = [f for f in record.data.findings if f.id == finding_id]
    if resource_id is not None:
        matches = [f for f in matches if f.resource_id == resource_id]
    if region is not None:
        matches = [f for f in matches if f.region == region]
    if not matches:
        raise ToolError(f"No finding {finding_id} in the last scan of {record.data.account_id}.")
    if len(matches) > 1:
        listed = "; ".join(f"{f.resource_id} ({f.region or 'global'})" for f in matches)
        raise ToolError(
            f"{len(matches)} findings have id {finding_id}: {listed}. "
            "Pass resource_id and region."
        )
    return matches[0].model_dump(mode="json", exclude_none=True)


# --- Analyzer coverage ----------------------------------------------------------------------


def _describe(module: str | None, attribute: str | None) -> str | None:
    """The first docstring line of the analyzer, or of its module. Imports it; never calls AWS
    (clients are module-level handles that resolve only during a scan)."""
    if module is None:
        return None
    from aws_finops_agent.services.analyzer_registry import ANALYZERS_PACKAGE

    try:
        loaded = importlib.import_module(f"{ANALYZERS_PACKAGE}.{module}")
    except Exception:  # a description is optional; never fail the lookup over it
        return None
    for doc in (getattr(getattr(loaded, attribute or "", None), "__doc__", None), loaded.__doc__):
        if doc and doc.strip():
            return doc.strip().splitlines()[0]
    return None


def get_analyzer(key: str) -> dict[str, Any]:
    """A service mapping and its analyzer, by friendly name, Cost Explorer name or code."""
    from aws_finops_agent.services.analyzer_registry import BUILT_IN_ANALYZERS

    want = (key or "").strip().lower()
    matches = [
        m for m in SERVICE_MAPPINGS
        if want in (m.friendly_name.lower(), m.cost_explorer_name.lower(),
                    m.aws_service_code.lower())
    ]
    if not matches:
        raise ToolError(
            f"Unknown service: {key!r}. Use list_analyzers with a category or prefix."
        )
    if len(matches) > 1:
        listed = "; ".join(f"{m.friendly_name} ({m.cost_explorer_name})" for m in matches)
        raise ToolError(f"{key!r} matches {len(matches)} services: {listed}. Use a full name.")
    m = matches[0]
    analyzer_id = BUILT_IN_ANALYZERS.services.get(m.friendly_name)
    entry = BUILT_IN_ANALYZERS.analyzers.get(analyzer_id) if analyzer_id else None
    return {
        "id": m.friendly_name,
        "cost_explorer_name": m.cost_explorer_name,
        "aws_service_code": m.aws_service_code,
        "category": m.category,
        "has_analyzer": m.has_analyzer,
        "analyzer": None if entry is None else {
            "id": analyzer_id,
            "scope": entry.scope,
            "kind": entry.kind,
            "pricing": entry.pricing,
            "description": _describe(entry.module, entry.attribute),
        },
    }


def _row(m: ServiceMapping) -> dict[str, Any]:
    return {"id": m.friendly_name, "cost_explorer_name": m.cost_explorer_name,
            "category": m.category, "has_analyzer": m.has_analyzer}


def list_analyzers(
    category: str | None = None,
    prefix: str | None = None,
    has_analyzer: bool | None = None,
    limit: int = LIST_ANALYZERS_LIMIT,
) -> dict[str, Any]:
    """Compact rows for the service mappings that match every filter given. At least one
    filter is required."""
    if not category and not prefix and has_analyzer is None:
        raise ToolError(
            "list_analyzers needs category, prefix, or has_analyzer: the full list is too long."
        )
    if limit < 1:
        raise ToolError(f"limit must be at least 1, got {limit}")
    limit = min(limit, LIST_ANALYZERS_MAX)
    rows = list(SERVICE_MAPPINGS)
    if category:
        categories = sorted({m.category for m in SERVICE_MAPPINGS})
        wanted = category.strip().lower()
        if wanted not in categories:
            raise ToolError(f"category must be one of {', '.join(categories)}, got {category!r}")
        rows = [m for m in rows if m.category == wanted]
    if prefix:
        want = prefix.strip().lower()
        rows = [
            m for m in rows
            if m.friendly_name.lower().startswith(want)
            or m.cost_explorer_name.lower().startswith(want)
        ]
    if has_analyzer is not None:
        rows = [m for m in rows if m.has_analyzer is has_analyzer]
    rows.sort(key=lambda m: m.friendly_name.lower())
    return {
        "total": len(rows),
        "truncated": max(0, len(rows) - limit),
        "analyzers": [_row(m) for m in rows[:limit]],
    }
