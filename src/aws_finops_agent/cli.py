"""aws-finops-agent: a read-only cost scan of one AWS account, written as a self-contained HTML page.

Flags are parsed first; only then is the scan context built with the profile and regions.
"""

from __future__ import annotations

import importlib
import logging
import math
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from aws_finops_agent import __version__
from aws_finops_agent.config import DEFAULT_CONCURRENCY, DEFAULT_DAYS
from aws_finops_agent.models import ReportData, ServiceAnalysisResult
from aws_finops_agent.policy import TagPolicy, load_policy
from aws_finops_agent.progress import Progress
from aws_finops_agent.report import money

DEFAULT_OUT = "aws-finops-report.html"
TOP_ITEMS = 5
MAX_CONCURRENCY = 32
_MAX_SAFE_INTEGER = 2**53 - 1

USAGE = f"""Usage: aws-finops-agent [options]

Scan one AWS account read-only and write a self-contained HTML savings report.

Options:
  --profile <name>        AWS profile from the shared config (default: the default credential chain)
  --regions <a,b,...>     Regions to scan (default: the profile's region, else eu-west-1)
  --days <n>              Cost Explorer window in days (default: {DEFAULT_DAYS})
  --service <name>        Analyze only this Cost Explorer service, e.g. "Amazon Simple Storage Service"
  --min-savings <amount>  Leave out findings below this monthly amount (default: 0)
  --concurrency <n>       Analyzers in flight at once (default: {DEFAULT_CONCURRENCY})
  --out <file>            HTML report path (default: {DEFAULT_OUT})
  --json <file>           Also write the result, with LLM labels, as JSON
  --open                  Open the HTML report when done
  --no-llm                Skip the local model review
  --version               Print the version and exit
  -h, --help              Show this help

Environment:
  FINOPS_POLICY_FILE      Tag policy JSON file (default: ./finops-policy.json if it exists)
  FINOPS_REQUIRED_TAGS    Required tag keys, comma-separated; overrides the file
  FINOPS_ENVIRONMENT_TAG  Tag key that names the environment (default: Environment)
  FINOPS_NON_PROD_VALUES  Environment values that mark non-prod, comma-separated
"""


class UsageError(Exception):
    """A flag the CLI cannot use. The message is shown above the usage text."""


@dataclass(frozen=True)
class CliOptions:
    profile: str | None = None
    regions: list[str] | None = None
    days: int = DEFAULT_DAYS
    service: str | None = None
    min_savings: float = 0
    concurrency: int = DEFAULT_CONCURRENCY
    out: str = DEFAULT_OUT
    json: str | None = None
    open: bool = False
    no_llm: bool = False
    version: bool = False


# ---------------------------------------------------------------- flag parsing

# name -> (type, short)
_OPTIONS: dict[str, tuple[str, str | None]] = {
    "profile": ("string", None),
    "regions": ("string", None),
    "days": ("string", None),
    "service": ("string", None),
    "min-savings": ("string", None),
    "concurrency": ("string", None),
    "out": ("string", None),
    "json": ("string", None),
    "open": ("boolean", None),
    "no-llm": ("boolean", None),
    "version": ("boolean", None),
    "help": ("boolean", "h"),
}

# String.prototype.trim: WhiteSpace and LineTerminator code points.
_JS_WHITESPACE = (
    "\t\n\v\f\r              "
    "    　﻿"
)


def _trim(value: str) -> str:
    return value.strip(_JS_WHITESPACE)


@dataclass
class _Token:
    name: str
    raw_name: str
    value: str | None
    inline_value: bool


def _long_for_short(short: str) -> str:
    for name, (_, s) in _OPTIONS.items():
        if s == short:
            return name
    return short


def _type_of(name: str) -> str | None:
    spec = _OPTIONS.get(name)
    return spec[0] if spec else None


def _parse_args(argv: Sequence[str]) -> dict[str, str | bool]:
    """Strict flag parsing with the rules and messages of Node's util.parseArgs."""
    tokens: list[_Token | str] = []
    remaining = list(argv)
    while remaining:
        arg = remaining.pop(0)
        next_arg = remaining[0] if remaining else None
        if arg == "--":
            tokens.extend(remaining)
            break
        if len(arg) == 2 and arg[0] == "-" and arg[1] != "-":
            name = _long_for_short(arg[1])
            value = None
            if _type_of(name) == "string" and next_arg is not None:
                value = remaining.pop(0)
            tokens.append(_Token(name, arg, value, False))
            continue
        if len(arg) > 2 and arg[0] == "-" and arg[1] != "-":
            if _type_of(_long_for_short(arg[1])) != "string":
                expanded: list[str] = []
                for index in range(1, len(arg)):
                    name = _long_for_short(arg[index])
                    if _type_of(name) != "string" or index == len(arg) - 1:
                        expanded.append(f"-{arg[index]}")
                    else:
                        expanded.extend([f"-{arg[index]}", arg[index + 1 :]])
                        break
                remaining[0:0] = expanded
                continue
            # -fVALUE for a string short option: none is defined, so this is unreachable.
            name = _long_for_short(arg[1])
            tokens.append(_Token(name, arg[:2], arg[2:], True))
            continue
        if len(arg) > 2 and arg.startswith("--"):
            if "=" not in arg[3:]:
                name = arg[2:]
                value = None
                if _type_of(name) == "string" and next_arg is not None:
                    value = remaining.pop(0)
                tokens.append(_Token(name, arg, value, False))
            else:
                equals = arg.index("=", 3)
                name = arg[2:equals]
                tokens.append(_Token(name, f"--{name}", arg[equals + 1 :], True))
            continue
        tokens.append(arg)

    values: dict[str, str | bool] = {}
    for token in tokens:
        if isinstance(token, str):
            raise UsageError(
                f"Unexpected argument '{token}'. This command does not take positional arguments"
            )
        if token.name not in _OPTIONS:
            raise UsageError(f"Unknown option '{token.raw_name}'")
        kind, short = _OPTIONS[token.name]
        short_and_long = f"{f'-{short}, ' if short else ''}--{token.name}"
        if kind == "string" and token.value is None:
            raise UsageError(f"Option '{short_and_long} <value>' argument missing")
        if kind == "boolean" and token.value is not None:
            raise UsageError(f"Option '{short_and_long}' does not take an argument")
        value = token.value
        if not token.inline_value and value is not None and len(value) > 1 and value[0] == "-":
            example = (
                f"'{token.raw_name}=-XYZ'"
                if token.raw_name.startswith("--")
                else f"'--{token.name}=-XYZ' or '{token.raw_name}-XYZ'"
            )
            raise UsageError(
                f"Option '{token.raw_name}' argument is ambiguous.\n"
                f"Did you forget to specify the option argument for '{token.raw_name}'?\n"
                f"To specify an option argument starting with a dash use {example}."
            )
        values[token.name] = True if kind == "boolean" else (value or "")
    return values


def _str_value(values: dict[str, str | bool], name: str) -> str | None:
    value = values.get(name)
    return value if isinstance(value, str) else None


def parse_cli(argv: Sequence[str]) -> CliOptions | None:
    """Parse flags. Raises UsageError on anything it cannot use; returns None for --help.

    --version returns options with only `version` set; --help wins over it.
    """
    values = _parse_args(argv)
    if values.get("help") is True:
        return None
    if values.get("version") is True:
        return CliOptions(version=True)

    raw_regions = _str_value(values, "regions")
    regions = None
    if raw_regions is not None:
        regions = [r for r in (_trim(part) for part in raw_regions.split(",")) if r]
        if not regions:
            raise UsageError("--regions needs at least one region")
    for region in regions or []:
        if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]+", region):
            raise UsageError(f"--regions: not a region name: {region}")
    raw_profile = _str_value(values, "profile")
    profile = _trim(raw_profile) if raw_profile is not None else None
    if raw_profile is not None and not profile:
        raise UsageError("--profile needs a name")
    raw_service = _str_value(values, "service")
    service = _trim(raw_service) if raw_service is not None else None
    if raw_service is not None and not service:
        raise UsageError("--service needs a Cost Explorer service name")

    days = _positive_int("--days", _str_value(values, "days"), DEFAULT_DAYS)
    min_savings = _non_negative("--min-savings", _str_value(values, "min-savings"), 0)
    concurrency = _positive_int(
        "--concurrency", _str_value(values, "concurrency"), DEFAULT_CONCURRENCY, MAX_CONCURRENCY
    )
    out = _trim(_str_value(values, "out") or "") or DEFAULT_OUT
    json_path = _trim(_str_value(values, "json") or "") or None
    return CliOptions(
        profile=profile,
        regions=list(dict.fromkeys(regions)) if regions is not None else None,
        days=days,
        service=service,
        min_savings=min_savings,
        concurrency=concurrency,
        out=out,
        json=json_path,
        open=values.get("open") is True,
        no_llm=values.get("no-llm") is True,
    )


def _positive_int(flag: str, raw: str | None, fallback: int, max_: int = _MAX_SAFE_INTEGER) -> int:
    if raw is None:
        return fallback
    trimmed = _trim(raw)
    # Past 16 digits the value is not a safe integer; checking first keeps int() bounded.
    digits = trimmed.lstrip("0") if re.fullmatch(r"[0-9]+", trimmed) else ""
    n = int(digits) if 0 < len(digits) <= 16 else 0
    if n < 1 or n > _MAX_SAFE_INTEGER:
        raise UsageError(f"{flag} must be a positive whole number, got {raw}")
    if n > max_:
        raise UsageError(f"{flag} must be at most {max_}, got {raw}")
    return n


_JS_DECIMAL = re.compile(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
_JS_RADIX = {"x": (16, "0-9a-fA-F"), "o": (8, "0-7"), "b": (2, "01")}


def _js_number(raw: str) -> float:
    """Number(raw) for a string, as JavaScript reads it; NaN when it is not a number."""
    text = _trim(raw)
    if text == "":
        return 0.0
    if _JS_DECIMAL.fullmatch(text):
        return float(text.replace("Infinity", "inf"))
    if len(text) > 2 and text[0] == "0" and text[1].lower() in _JS_RADIX:
        base, digits = _JS_RADIX[text[1].lower()]
        if re.fullmatch(f"[{digits}]+", text[2:]):
            return float(int(text[2:], base))
    return math.nan


def _non_negative(flag: str, raw: str | None, fallback: float) -> float:
    if raw is None:
        return fallback
    n = _js_number(raw)
    if _trim(raw) == "" or not math.isfinite(n) or n < 0:
        raise UsageError(f"{flag} must be a number of at least 0, got {raw}")
    return n


# ---------------------------------------------------------------- summary

_DENIED = re.compile(r"AccessDenied|not authorized|UnauthorizedOperation", re.IGNORECASE)


def warnings_from(results: Iterable[ServiceAnalysisResult]) -> list[str]:
    """Failed analyzers become warnings; the other analyzers have already continued."""
    warnings = []
    for r in results:
        if r.analyzed or not r.error:
            continue
        where = f"{r.service_name}{f' in {r.region}' if r.region else ''}"
        if _DENIED.search(r.error):
            warnings.append(f"Access denied for {where}: {r.error}")
        else:
            warnings.append(f"{where}: {r.error}")
    return warnings


def _js(value: str | None) -> str:
    """A possibly missing string as a JavaScript template literal prints it."""
    return "undefined" if value is None else value


def format_summary(data: ReportData, html_path: str, json_path: str | None = None) -> list[str]:
    """The closing summary: account, spend, savings with its floor, top items, LLM line, and paths."""
    c = data.currency
    floor = (
        f" (findings under {money(data.savings.floor, c)}/mo left out)"
        if data.savings.floor > 0
        else ""
    )
    commitment = (
        f", plus {money(data.savings.commitment, c)}/mo from commitments"
        if data.savings.commitment > 0
        else ""
    )
    lines = [
        "",
        f"Account: {data.account_id}",
        f"Spend {data.window.start} to {data.window.end} ({data.window.days} days): "
        f"{money(data.spend, c)}",
        f"Estimated monthly savings: {money(data.savings.total, c)}/mo{commitment}{floor}",
    ]
    top = [f for f in data.findings if f.monthly_savings > 0][:TOP_ITEMS]
    if not top:
        lines.append("Top items: none")
    else:
        lines.append(f"Top {len(top)}:")
        for i, f in enumerate(top, start=1):
            who = f"{f.name} ({f.resource_id})" if f.name else f.resource_id
            what = (
                _js(f.waste_type)
                if f.kind == "waste"
                else f"{_js(f.current_configuration)} -> {_js(f.recommended_configuration)}"
            )
            region = f" {f.region}" if f.region else ""
            mark = " [commitment]" if f.commitment else ""
            lines.append(
                f"  {i}. {money(f.monthly_savings, c)}/mo  {who}  {f.service_name}{region}  {what}{mark}"
            )
    missing = sum(1 for f in data.findings if f.kind == "governance")
    if missing:
        lines.append(f"Tag policy: {missing} resources missing required tags")
    lines.append(data.llm.line)
    if data.warnings:
        lines.append(f"Warnings: {len(data.warnings)} (listed in the report's Spend view)")
    lines.append(f"Report: {html_path}")
    if json_path:
        lines.append(f"JSON: {json_path}")
    return lines


def policy_line(policy: TagPolicy) -> str:
    """The progress line naming an active tag policy and where it came from."""
    parts = []
    if policy.checks_tags:
        parts.append(f"required {', '.join(policy.required_tags)}")
    if policy.checks_environment:
        parts.append(f"non-prod {policy.environment_tag}={','.join(policy.non_prod_values)}")
    source = f" ({policy.source})" if policy.source else ""
    return f"Tag policy{source}: {' · '.join(parts)}"


def _yellow(line: str) -> str:
    """The line in yellow on a terminal; plain when stderr is a file or pipe."""
    isatty = getattr(sys.stderr, "isatty", None)
    return f"\x1b[33m{line}\x1b[0m" if callable(isatty) and isatty() else line


# ---------------------------------------------------------------- logging

# LOG_LEVEL values; anything else means warn. "silent" is above every level.
_LOG_LEVELS = {
    "info": logging.INFO,
    "warn": logging.WARNING,
    "error": logging.ERROR,
    "silent": logging.CRITICAL + 10,
}


def _level_name(levelno: int) -> str:
    if levelno >= logging.ERROR:
        return "error"
    if levelno >= logging.WARNING:
        return "warn"
    return "info"


class _LogFormatter(logging.Formatter):
    """`[level] message`, then ` Name: message` for an attached exception (no traceback)."""

    def format(self, record: logging.LogRecord) -> str:
        text = f"[{_level_name(record.levelno)}] {record.getMessage()}"
        error = record.exc_info[1] if record.exc_info else None
        if error is not None:
            text += f" {type(error).__name__}: {error}"
        return text


class _StderrHandler(logging.Handler):
    """Writes to the current sys.stderr, so stdout stays clean for the summary."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            sys.stderr.write(self.format(record) + "\n")
        except Exception:
            self.handleError(record)


def configure_logging(env: Mapping[str, str] | None = None) -> None:
    """Send this package's log records to stderr at LOG_LEVEL (info|warn|error|silent).

    The default is warn, so progress output is not drowned out. Calling it again replaces
    the handler it installed before.
    """
    level = (env if env is not None else os.environ).get("LOG_LEVEL", "warn").lower()
    package = logging.getLogger("aws_finops_agent")
    for handler in list(package.handlers):
        if isinstance(handler, _StderrHandler):
            package.removeHandler(handler)
    handler = _StderrHandler()
    handler.setFormatter(_LogFormatter())
    package.addHandler(handler)
    package.setLevel(_LOG_LEVELS.get(level, logging.WARNING))


# ---------------------------------------------------------------- run


def _open_file(path: str) -> None:
    if sys.platform == "darwin":
        command = ["open", path]
    elif sys.platform == "win32":
        # explorer.exe takes the path as one argument; going through cmd would let `&` or `^` in it
        # run commands.
        command = ["explorer.exe", path]
    else:
        command = ["xdg-open", path]
    try:
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        sys.stderr.write(f"Could not open {path}; open it yourself.\n")


def _step(module: str, name: str) -> Any:
    """A scan step from its module. Steps not ported yet fail with a clear message."""
    full = f"aws_finops_agent.{module}"
    try:
        loaded = importlib.import_module(full)
    except ModuleNotFoundError as error:
        if error.name is not None and full.startswith(error.name):
            raise NotImplementedError(f"scan step not available yet: {full}.{name}") from None
        raise
    if not hasattr(loaded, name):
        raise NotImplementedError(f"scan step not available yet: {full}.{name}")
    return getattr(loaded, name)


def _error_name(error: BaseException) -> str:
    """The AWS error code when there is one, else the exception class name."""
    response = getattr(error, "response", None)
    if isinstance(response, dict):
        code = (response.get("Error") or {}).get("Code")
        if code:
            return str(code)
    return type(error).__name__


def main(argv: Sequence[str]) -> int:
    """Run one scan. Returns the exit code."""
    try:
        options = parse_cli(argv)
    except UsageError as error:
        sys.stderr.write(f"{error}\n\n{USAGE}")
        return 2
    if options is None:
        sys.stdout.write(USAGE)
        return 0
    if options.version:
        sys.stdout.write(f"{__version__}\n")
        return 0
    configure_logging()
    return _scan(options)


def _scan(options: CliOptions) -> int:
    default_regions: Callable[..., list[str]] = _step("aws.context", "default_regions")
    scan_context: Callable[..., Any] = _step("aws.context", "ScanContext")
    discover_services: Callable[..., Any] = _step("discovery", "discover_services")
    analyze_services: Callable[..., list[ServiceAnalysisResult]] = _step(
        "analyze", "analyze_services"
    )
    build_report: Callable[..., ReportData] = _step("report", "build_report")
    render_html: Callable[[ReportData], str] = _step("report", "render_html")
    render_json: Callable[[ReportData], str] = _step("report", "render_json")

    progress = Progress()
    regions = options.regions if options.regions is not None else default_regions(options.profile)
    ctx = scan_context(profile=options.profile, region=regions[0])
    try:
        progress.info(
            f"Profile: {options.profile or 'default credential chain'} · regions: {', '.join(regions)}"
        )
        warnings: list[str] = []

        account_id = "unknown"
        try:
            account_id = ctx.global_client("sts").get_caller_identity().get("Account") or "unknown"
        except Exception as error:
            warnings.append(
                f"Could not read the account id (sts:GetCallerIdentity): {_error_name(error)}"
            )

        discovering = progress.start(f"Cost Explorer: billed services over {options.days} days")
        try:
            inventory = discover_services(ctx, options.days)
        except Exception as error:
            sys.stderr.write(f"Cost Explorer failed (ce:GetCostAndUsage): {error}\n")
            return 1
        finally:
            discovering()
        for s in inventory.services:
            no_analyzer = "" if s.has_analyzer else " (no analyzer)"
            progress.info(f"  {s.service_name}: {money(s.spend, inventory.currency)}{no_analyzer}")

        policy, policy_warnings = load_policy()
        warnings.extend(policy_warnings)
        if policy.checks_tags or policy.checks_environment:
            progress.info(policy_line(policy))

        to_analyze = inventory.services
        if options.service:
            to_analyze = [s for s in inventory.services if s.service_name == options.service]
            if not to_analyze:
                billed = "\n".join(f"  {s.service_name}" for s in inventory.services)
                sys.stderr.write(
                    f'--service: "{options.service}" has no spend in the window. '
                    f"Billed services:\n{billed}\n"
                )
                return 1
            if not to_analyze[0].has_analyzer:
                warnings.append(
                    f"--service: no analyzer covers {options.service}; "
                    "it is listed under Spend only."
                )

        def on_analyzer(name: str, region: str | None) -> Callable[[], None]:
            where = f" ({region})" if region else " (global)"
            return progress.start(f"Analyzer: {name}{where}")

        results = analyze_services(
            ctx, to_analyze, regions=regions, concurrency=options.concurrency,
            on_analyzer=on_analyzer,
        )
        warnings.extend(warnings_from(results))

        llm_client: Callable[[], Any] = _step("llm", "LLMClient")
        review_findings: Callable[..., Any] = _step("review", "review_findings")
        llm_step: list[Callable[[], None]] = []

        def on_call(label: str) -> None:
            if llm_step:
                llm_step.pop()()
            llm_step.append(progress.start(f"Ollama: {label}"))

        # With --service, the model's notes cover that service only, like the analyzers.
        review = review_findings(
            llm_client(), results, to_analyze, no_llm=options.no_llm, on_call=on_call
        )
        if llm_step:
            llm_step.pop()()
        hint = getattr(review, "context_hint", None)
        if hint:
            progress.info(_yellow(hint))

        data = build_report(
            account_id=account_id, profile=options.profile, regions=regions, inventory=inventory,
            results=results, review=review, warnings=warnings, min_savings=options.min_savings,
            policy=policy,
        )
        html_path = str(Path(options.out).resolve())
        Path(html_path).write_text(render_html(data), encoding="utf-8")
        json_path = str(Path(options.json).resolve()) if options.json else None
        if json_path:
            Path(json_path).write_text(render_json(data), encoding="utf-8")

        sys.stdout.write("\n".join(format_summary(data, html_path, json_path)) + "\n")
        if options.open:
            _open_file(html_path)
        return 0
    finally:
        progress.stop()
        destroy = getattr(ctx, "destroy", None)
        if callable(destroy):
            destroy()


def app(argv: Sequence[str] | None = None) -> NoReturn:
    """Console script entry point: run `main` and exit with its code."""
    try:
        code = main(sys.argv[1:] if argv is None else argv)
    except Exception as error:
        sys.stderr.write(f"aws-finops-agent: {error}\n")
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    app()
