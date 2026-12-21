import sys

import pytest

from aws_finops_agent import cli
from aws_finops_agent.cli import (
    DEFAULT_OUT,
    USAGE,
    CliOptions,
    UsageError,
    format_summary,
    main,
    parse_cli,
)
from aws_finops_agent.scan import warnings_from
from aws_finops_agent.models import ReportData, ReportFinding, ServiceAnalysisResult, ServiceMetrics
from aws_finops_agent.progress import Progress
from aws_finops_agent.report import money


class TestParseCli:
    def test_parses_the_documented_invocations(self):
        opts = parse_cli(["--profile", "prod", "--out", "report.html", "--open"])
        assert opts is not None
        assert (opts.profile, opts.out, opts.open) == ("prod", "report.html", True)
        opts = parse_cli(
            ["--profile", "prod", "--regions", "eu-west-1,eu-north-1", "--days", "30",
             "--min-savings", "5"]
        )
        assert opts is not None
        assert (opts.regions, opts.days, opts.min_savings) == (["eu-west-1", "eu-north-1"], 30, 5)
        opts = parse_cli(["--profile", "prod", "--service", "Amazon Simple Storage Service"])
        assert opts is not None and opts.service == "Amazon Simple Storage Service"
        opts = parse_cli(["--profile", "prod", "--no-llm"])
        assert opts is not None and opts.no_llm is True

    def test_defaults_concurrency_days_and_output_file(self):
        assert parse_cli([]) == CliOptions(
            profile=None, regions=None, days=30, service=None, min_savings=0, concurrency=4,
            out=DEFAULT_OUT, json=None, open=False, no_llm=False,
        )

    @pytest.mark.parametrize(
        "argv",
        [["--days", "0"], ["--days", "1.5"], ["--concurrency", "-1"], ["--min-savings", "abc"],
         ["--min-savings", "-2"], ["--regions", ","], ["--regions", "eu-west-1;rm"],
         ["--profile", " "], ["--concurrency", "33"], ["--bogus"], ["stray"]],
    )
    def test_rejects_bad_values_and_unknown_flags(self, argv):
        with pytest.raises(UsageError):
            parse_cli(argv)

    def test_returns_none_for_help(self):
        assert parse_cli(["--help"]) is None
        assert parse_cli(["-h"]) is None

    def test_version_flag(self):
        assert parse_cli(["--version"]) == CliOptions(version=True)
        assert parse_cli(["--version", "--days", "0"]) == CliOptions(version=True)
        assert parse_cli(["--version", "-h"]) is None
        assert parse_cli([]).version is False
        with pytest.raises(UsageError):
            parse_cli(["--version=1"])

    @pytest.mark.parametrize(
        ("argv", "message"),
        [
            (["--bogus"], "Unknown option '--bogus'"),
            (["stray"], "Unexpected argument 'stray'. This command does not take positional arguments"),
            (["--days"], "Option '--days <value>' argument missing"),
            (["--days", "-1"], "Option '--days' argument is ambiguous.\nDid you forget to specify the "
             "option argument for '--days'?\nTo specify an option argument starting with a dash use "
             "'--days=-XYZ'."),
            (["--open=1"], "Option '--open' does not take an argument"),
            (["-hx"], "Unknown option '-x'"),
            (["-h=1"], "Unknown option '-='"),
            (["--=x"], "Unknown option '--=x'"),
            (["--", "x"], "Unexpected argument 'x'. This command does not take positional arguments"),
            (["--days", "0"], "--days must be a positive whole number, got 0"),
            (["--days=-1"], "--days must be a positive whole number, got -1"),
            (["--concurrency", "33"], "--concurrency must be at most 32, got 33"),
            (["--min-savings", "abc"], "--min-savings must be a number of at least 0, got abc"),
            (["--min-savings", " "], "--min-savings must be a number of at least 0, got  "),
            (["--min-savings", "Infinity"], "--min-savings must be a number of at least 0, got Infinity"),
            (["--regions", ","], "--regions needs at least one region"),
            (["--regions", "eu-west-1;rm"], "--regions: not a region name: eu-west-1;rm"),
            (["--profile", " "], "--profile needs a name"),
            (["--service", ""], "--service needs a Cost Explorer service name"),
        ],
    )
    def test_error_messages_match_node(self, argv, message):
        with pytest.raises(UsageError) as caught:
            parse_cli(argv)
        assert str(caught.value) == message

    def test_node_parse_args_edge_cases(self):
        opts = parse_cli(["--days", "1", "--days", "2", "--regions", " eu-west-1 ,eu-west-1,", "--"])
        assert opts is not None and opts.days == 2 and opts.regions == ["eu-west-1"]
        opts = parse_cli(["--days= 007 ", "--min-savings", "0x10", "--out", "  ", "--json", " r.json "])
        assert opts is not None
        assert (opts.days, opts.min_savings, opts.out, opts.json) == (7, 16, DEFAULT_OUT, "r.json")
        assert parse_cli(["-h", "--days", "0"]) is None


def _result(service_name, analyzed, error=None, region=None):
    return ServiceAnalysisResult(
        service_name=service_name, analyzed=analyzed, resource_count=0, total_monthly_cost=0,
        recommendations=[], waste_detected=[], metrics=ServiceMetrics(), analysis_time=0,
        error=error, region=region,
    )


def test_warnings_from_turns_failed_analyzers_into_warnings_and_flags_denials():
    assert warnings_from([
        _result("Amazon ElastiCache", False,
                "User is not authorized to perform: elasticache:DescribeCacheClusters", "eu-north-1"),
        _result("AWS Lambda", False, "Throttling"),
        _result("Amazon Elastic Compute Cloud - Compute", True),
    ]) == [
        "Access denied for Amazon ElastiCache in eu-north-1: "
        "User is not authorized to perform: elasticache:DescribeCacheClusters",
        "AWS Lambda: Throttling",
    ]


def _finding(n, **extra):
    fields = dict(
        id=f"f_{n}", kind="right-size", commitment=False, priority="high", service_name="EC2",
        resource_id=f"i-{n}", resource_type="EC2 Instance", monthly_savings=100 - n,
        current_configuration="m5.xlarge", recommended_configuration="m5.large", reasoning="",
        region="eu-west-1",
    )
    fields.update(extra)
    return ReportFinding(**fields)


def _data(**overrides):
    fields = dict(
        title="aws-finops-agent", account_id="123456789012", regions=["eu-west-1"],
        generated="2026-11-25T00:00:00.000Z", currency="USD", spend=1500,
        window={"start": "2026-10-26", "end": "2026-11-25", "days": 30},
        savings={"total": 158, "waste": 8, "right_sizing": 150, "commitment": 60, "floor": 5,
                 "actionable": 158,
                 "by_evidence": {"priced": 158, "rate": 0, "share": 0, "ungraded": 0}},
        llm={"status": "skipped", "reason": "--no-llm", "line": "LLM: skipped (--no-llm)"},
        warnings=["x"], services=[], by_region=[], notes=[],
        findings=[_finding(1, name="web-1"), _finding(2, commitment=True), _finding(3),
                  _finding(4), _finding(5), _finding(6)],
    )
    fields.update(overrides)
    return ReportData(**fields)


class TestFormatSummary:
    def test_states_account_spend_savings_floor_top_five_llm_line_and_paths(self):
        text = "\n".join(format_summary(_data(), "/tmp/r.html", "/tmp/r.json"))
        assert "Account: 123456789012" in text
        assert "Spend 2026-10-26 to 2026-11-25 (30 days): $1,500.00" in text
        assert ("Estimated monthly savings: $158.00/mo, plus $60.00/mo from commitments "
                "(findings under $5.00/mo left out)") in text
        assert "Top 5:" in text
        assert "1. $99.00/mo  web-1 (i-1)" in text
        assert "[commitment]" in text
        assert "i-6" not in text
        assert "LLM: skipped (--no-llm)" in text
        assert "Report: /tmp/r.html" in text
        assert "JSON: /tmp/r.json" in text

    def test_exact_lines(self):
        data = _data(
            currency="EUR", warnings=[],
            savings={"total": 3, "waste": 3, "right_sizing": 0, "commitment": 0, "floor": 0,
                     "actionable": 3,
                     "by_evidence": {"priced": 0, "rate": 3, "share": 0, "ungraded": 0}},
            findings=[_finding(97, kind="waste", waste_type="orphaned", region=None,
                               current_configuration=None, recommended_configuration=None)],
        )
        assert format_summary(data, "/r.html") == [
            "",
            "Account: 123456789012",
            "Spend 2026-10-26 to 2026-11-25 (30 days): EUR 1,500.00",
            "Estimated monthly savings: EUR 3.00/mo",
            "Top 1:",
            "  1. EUR 3.00/mo  i-97  EC2  orphaned",
            "LLM: skipped (--no-llm)",
            "Report: /r.html",
        ]

    def test_leaves_zero_savings_findings_out_of_the_top_list(self):
        data = _data(findings=[
            _finding(1, kind="waste", resource_id="paid", monthly_savings=1),
            _finding(2, kind="waste", resource_id="free-1", monthly_savings=0),
            _finding(3, kind="waste", resource_id="free-2", monthly_savings=0),
        ])
        text = "\n".join(format_summary(data, "/tmp/r.html"))
        assert "Top 1:" in text
        assert "paid" in text
        assert "free-1" not in text

    def test_no_findings(self):
        lines = format_summary(_data(findings=[]), "/r.html")
        assert "Top items: none" in lines
        assert "Warnings: 1 (listed in the report's Spend view)" in lines


def test_money_rounds_like_intl():
    assert money(1234567.5, "USD") == "$1,234,567.50"
    assert money(0.125, "USD") == "$0.13"
    assert money(-2, "SEK") == "SEK -2.00"


class TestMain:
    def test_usage_error_exits_2_with_message_on_stderr(self, capsys):
        assert main(["--bogus"]) == 2
        captured = capsys.readouterr()
        assert captured.err == f"Unknown option '--bogus'\n\n{USAGE}"
        assert captured.out == ""

    def test_bad_out_exits_2_before_any_aws_call(self, monkeypatch, capsys, tmp_path):
        called: list[tuple[str, str]] = []

        def boom(module: str, name: str):
            called.append((module, name))
            raise AssertionError(f"scan step ran: {module}.{name}")

        monkeypatch.setattr(cli, "_step", boom)
        missing = tmp_path / "missing" / "report.html"
        assert main(["--regions", "eu-west-1", "--out", str(missing)]) == 2
        captured = capsys.readouterr()
        assert called == []
        assert captured.out == ""
        assert captured.err.startswith(f"--out directory does not exist: {missing.parent.resolve()}\n\n")
        assert USAGE in captured.err

    def test_help_exits_0_with_usage_on_stdout(self, capsys):
        assert main(["--help"]) == 0
        assert capsys.readouterr().out == USAGE

    def test_version_exits_0_with_package_version_on_stdout(self, capsys):
        from aws_finops_agent import __version__

        assert main(["--version"]) == 0
        captured = capsys.readouterr()
        assert captured.out == f"{__version__}\n"
        assert captured.err == ""
        with pytest.raises(SystemExit) as caught:
            cli.app(["--version"])
        assert caught.value.code == 0

    def test_app_exit_codes(self, capsys):
        with pytest.raises(SystemExit) as caught:
            cli.app(["--days", "0"])
        assert caught.value.code == 2
        with pytest.raises(SystemExit) as caught:
            cli.app(["-h"])
        assert caught.value.code == 0

    def test_usage_text(self):
        assert USAGE.startswith("Usage: aws-finops-agent [options]\n\n")
        assert "  --days <n>              Cost Explorer window in days (default: 30)\n" in USAGE
        assert "  --concurrency <n>       Analyzers in flight at once (default: 4)\n" in USAGE
        assert "  --out <file>            HTML report path (default: aws-finops-report.html)\n" in USAGE
        assert "  --version               Print the version and exit\n" in USAGE
        assert "  -h, --help              Show this help\n\nEnvironment:\n" in USAGE
        assert USAGE.endswith(
            "  FINOPS_NON_PROD_VALUES  Environment values that mark non-prod, comma-separated\n"
        )

    def test_missing_scan_step_is_reported_not_faked(self, monkeypatch):
        def missing(module, name):
            raise NotImplementedError(f"scan step not available yet: aws_finops_agent.{module}.{name}")

        monkeypatch.setattr(cli, "_step", missing)
        with pytest.raises(NotImplementedError, match="scan step not available yet"):
            main(["--no-llm"])


class FakeClock:
    """Fake time and a fake ticker: advancing the clock fires the tick every interval."""

    def __init__(self):
        self.now = 0.0
        self.callback = None
        self.interval = 0.0
        self.next_tick = 0.0

    def ticker(self, interval, callback):
        self.interval, self.callback = interval, callback
        self.next_tick = self.now + interval

        def cancel():
            self.callback = None

        return cancel

    def advance(self, seconds):
        end = self.now + seconds
        while self.callback is not None and self.next_tick <= end:
            self.now = self.next_tick
            self.next_tick += self.interval
            self.callback()
        self.now = end


def test_progress_repeats_a_step_still_running_after_15_seconds_and_stops_when_it_ends():
    clock = FakeClock()
    lines = []
    progress = Progress(write=lines.append, now=lambda: clock.now, ticker=clock.ticker)
    done = progress.start("Analyzer: EC2 (eu-west-1)")
    quick = progress.start("Analyzer: S3 (global)")
    quick()
    clock.advance(15)
    assert lines == [
        "→ Analyzer: EC2 (eu-west-1)",
        "→ Analyzer: S3 (global)",
        "… still running (15s): Analyzer: EC2 (eu-west-1)",
    ]
    clock.advance(5)
    late = progress.start("LLM: LLM verdicts 1/1 (3 findings)")
    clock.advance(14)
    assert len([line for line in lines if "LLM:" in line]) == 1  # not repeated before its own 15 s
    clock.advance(1)
    assert lines[-1] == "… still running (15s): LLM: LLM verdicts 1/1 (3 findings)"
    done()
    late()
    count = len(lines)
    clock.advance(30)
    assert len(lines) == count


# ---------------------------------------------------------------- logging and scan wiring

import importlib  # noqa: E402
import logging  # noqa: E402

from aws_finops_agent.models import BilledService, Inventory  # noqa: E402


@pytest.fixture(autouse=True)
def package_logger():
    """Restore the package logger after every test here: `main` configures it."""
    logger = logging.getLogger("aws_finops_agent")
    saved = (list(logger.handlers), logger.level, logger.propagate)
    yield logger
    logger.handlers[:] = saved[0]
    logger.setLevel(saved[1])
    logger.propagate = saved[2]


class TestConfigureLogging:
    def test_defaults_to_warn_on_stderr_in_the_ts_format(self, package_logger, capsys):
        cli.configure_logging({})
        log = logging.getLogger("aws_finops_agent.services.analyzer_registry")
        log.info("hidden")
        log.warning("Failed to register analyzer %s", "ec2", exc_info=ImportError("No module"))
        log.error("Error analyzing %s", "S3")
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == (
            "[warn] Failed to register analyzer ec2 ImportError: No module\n"
            "[error] Error analyzing S3\n"
        )

    @pytest.mark.parametrize(
        ("level", "shown"),
        [("info", ["info", "warn", "error"]), ("WARN", ["warn", "error"]), ("error", ["error"]),
         ("silent", []), ("bogus", ["warn", "error"])],
    )
    def test_log_level(self, package_logger, capsys, level, shown):
        cli.configure_logging({"LOG_LEVEL": level})
        cli.configure_logging({"LOG_LEVEL": level})  # again: still one handler
        log = logging.getLogger("aws_finops_agent.x")
        log.info("i")
        log.warning("w")
        log.error("e")
        lines = capsys.readouterr().err.splitlines()
        assert [line.split("]")[0][1:] for line in lines] == shown


class _FakeCtx:
    def __init__(self, *, profile=None, region):
        self.profile = profile
        self.region = region
        self.used = []
        self.destroyed = False

    def use(self, region):
        self.used.append(region)
        self.region = region

    def global_client(self, service, region=None):
        assert service == "sts"
        return type("Sts", (), {"get_caller_identity": lambda self: {"Account": "123456789012"}})()

    def destroy(self):
        self.destroyed = True


class _ReachedReview(Exception):
    pass


def test_main_runs_discovery_and_the_analyzers_up_to_the_review_step(
    monkeypatch, package_logger, capsys
):
    from aws_finops_agent.services import analyzer_registry
    from aws_finops_agent.services.analyzer_registry import AnalyzerCatalog, AnalyzerEntry

    class Ec2:
        service_name, version, enabled, priority = "EC2", "test", True, 1

        def analyze(self, ctx=None):
            return ServiceAnalysisResult(
                service_name="EC2", analyzed=True, resource_count=0, total_monthly_cost=0,
                recommendations=[], waste_detected=[], metrics=ServiceMetrics(), analysis_time=0,
            )

    def missing():
        return importlib.import_module("aws_finops_agent.analyzers.no_such_analyzer").S3Analyzer()

    monkeypatch.setattr(
        analyzer_registry, "BUILT_IN_ANALYZERS",
        AnalyzerCatalog(
            analyzers={
                "ec2": AnalyzerEntry(scope="regional", load=Ec2),
                "s3": AnalyzerEntry(scope="global", load=missing),
            },
            services={"EC2": "ec2", "S3": "s3"},
        ),
    )
    ec2, s3 = "Amazon Elastic Compute Cloud - Compute", "Amazon Simple Storage Service"

    def billed(name, spend):
        return BilledService(
            service_name=name, aws_service_code="", monthly_cost=spend, usage_quantity=0,
            currency="USD", has_analyzer=True, spend=spend,
        )

    inventory = Inventory(
        start="2026-11-01", end="2026-12-01", days=30, currency="USD", total_spend=30,
        services=[billed(ec2, 20), billed(s3, 10)], by_region=[],
    )
    contexts = []
    reviewed = {}

    def make_ctx(**kwargs):
        contexts.append(_FakeCtx(**kwargs))
        return contexts[-1]

    def review_findings(client, results, services, *, no_llm, on_call):
        reviewed.update(results=results, no_llm=no_llm)
        raise _ReachedReview

    fakes = {
        ("aws.context", "default_regions"): lambda profile: ["eu-west-1"],
        ("aws.context", "ScanContext"): make_ctx,
        ("discovery", "discover_services"): lambda ctx, days: inventory,
        ("llm", "LLMClient"): lambda: None,
        ("review", "review_findings"): review_findings,
    }
    real_step = cli._step
    monkeypatch.setattr(
        cli, "_step", lambda module, name: fakes.get((module, name)) or real_step(module, name)
    )

    with pytest.raises(_ReachedReview):
        main(["--no-llm", "--regions", "eu-west-1,eu-north-1", "--concurrency", "2"])

    assert reviewed["no_llm"] is True
    assert [(r.service_name, r.region, r.analyzed) for r in reviewed["results"]] == [
        (s3, None, False), ("EC2", "eu-west-1", True), ("EC2", "eu-north-1", True),
    ]
    assert reviewed["results"][0].error == (
        "Analyzer failed to load: No module named 'aws_finops_agent.analyzers.no_such_analyzer'"
    )
    assert contexts[0].used == ["eu-west-1", "eu-north-1"]
    assert contexts[0].destroyed
    err = capsys.readouterr().err
    assert "[warn] Failed to register analyzer s3 ModuleNotFoundError:" in err
    assert f"Analyzer: {ec2} (eu-north-1)" in err


@pytest.mark.parametrize("no_llm", [True, False])
def test_main_writes_the_html_and_json_report_end_to_end(
    monkeypatch, package_logger, capsys, tmp_path, no_llm
):
    """AWS stubbed; the real model review, report and writers. No scan step is missing."""
    import json
    import re

    from aws_finops_agent import llm
    from aws_finops_agent.models import RightSizingRecommendation

    ec2, kendra = "Amazon Elastic Compute Cloud - Compute", "Amazon Kendra"
    inventory = Inventory(
        start="2026-11-01", end="2026-12-01", days=30, currency="USD", total_spend=900,
        services=[
            BilledService(service_name=ec2, aws_service_code="ec2", monthly_cost=800,
                          usage_quantity=1, currency="USD", has_analyzer=True, spend=800),
            BilledService(service_name=kendra, aws_service_code="unknown", monthly_cost=100,
                          usage_quantity=1, currency="USD", has_analyzer=False, spend=100),
        ],
        by_region=[],
    )
    analyzed = [ServiceAnalysisResult(
        service_name=ec2, analyzed=True, resource_count=1, total_monthly_cost=800,
        recommendations=[RightSizingRecommendation(
            resource_id="i-1", resource_type="EC2 Instance", current_configuration="m5.xlarge",
            recommended_configuration="m5.large", estimated_monthly_savings=70,
            confidence="high", reasoning="CPU under 5%", region="eu-west-1",
        )],
        waste_detected=[], metrics=ServiceMetrics(), analysis_time=0,
    )]
    fakes = {
        ("aws.context", "default_regions"): lambda profile: ["eu-west-1"],
        ("aws.context", "ScanContext"): lambda **kwargs: _FakeCtx(**kwargs),
        ("discovery", "discover_services"): lambda ctx, days: inventory,
        ("analyze", "analyze_services"): lambda ctx, services, **kwargs: analyzed,
    }
    real_step = cli._step
    monkeypatch.setattr(
        cli, "_step", lambda module, name: fakes.get((module, name)) or real_step(module, name)
    )

    http_calls = []

    class Response:
        ok, status_code = True, 200

        def __init__(self, body):
            self.body = body

        def json(self):
            return self.body

    def post(url, **kwargs):
        http_calls.append(url)
        if url.endswith("/api/show"):
            return Response({})
        prompt = kwargs["json"]["messages"][1]["content"]
        if "Finding ids:" in prompt:
            ids = re.findall(r"^- (f_[0-9a-f]{12})$", prompt, re.MULTILINE)
            reply = {"verdicts": [{"finding_id": i, "verdict": "confirm", "why": "Idle"} for i in ids]}
        else:
            reply = {"notes": [{"service": kendra, "why": "Index runs around the clock"}]}
        return Response({"message": {"content": json.dumps(reply)}})

    def get(url, **_):
        http_calls.append(url)
        raise ConnectionError("refused")

    class Session:
        def mount(self, prefix, adapter):
            pass

    Session.post = staticmethod(post)
    Session.get = staticmethod(get)
    monkeypatch.setattr(llm.requests, "Session", Session)
    monkeypatch.setenv("OLLAMA_HOST", "http://ollama:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3:8b")

    html_path, json_path = tmp_path / "report.html", tmp_path / "report.json"
    argv = ["--regions", "eu-west-1", "--out", str(html_path), "--json", str(json_path)]
    assert main([*argv, "--no-llm"] if no_llm else argv) == 0

    assert "<title>aws-finops-agent</title>" in html_path.read_text(encoding="utf-8")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["savings"]["total"] == 70
    assert [f["resourceId"] for f in data["findings"]] == ["i-1"]
    out = capsys.readouterr().out
    assert f"Report: {html_path.resolve()}" in out
    if no_llm:
        assert http_calls == []
        assert data["llm"]["line"] == "LLM: skipped (--no-llm)"
        assert "verdict" not in data["findings"][0]
        assert data["notes"] == []
    else:
        # /api/show is asked once per model and process; its answer is cached.
        assert [u.rsplit("/", 1)[1] for u in http_calls] == ["show", "chat", "chat"]
        assert data["llm"]["line"] == "LLM: ollama/llama3:8b responded"
        assert data["findings"][0]["verdict"] == {"verdict": "confirm", "why": "Idle"}
        assert [n["serviceName"] for n in data["notes"]] == [kendra]


@pytest.mark.parametrize("tty", [True, False])
def test_main_prints_the_short_context_hint_in_yellow_on_a_terminal(
    monkeypatch, package_logger, capsys, tmp_path, tty
):
    from aws_finops_agent.review import Review

    inventory = Inventory(
        start="2026-11-01", end="2026-12-01", days=30, currency="USD", total_spend=0,
        services=[], by_region=[],
    )
    fakes = {
        ("aws.context", "default_regions"): lambda profile: ["eu-west-1"],
        ("aws.context", "ScanContext"): lambda **kwargs: _FakeCtx(**kwargs),
        ("discovery", "discover_services"): lambda ctx, days: inventory,
        ("analyze", "analyze_services"): lambda ctx, services, **kwargs: [],
        ("llm", "LLMClient"): lambda: None,
        ("review", "review_findings"): lambda *a, **k: Review(context_hint="LLM: short context"),
    }
    real_step = cli._step
    monkeypatch.setattr(
        cli, "_step", lambda module, name: fakes.get((module, name)) or real_step(module, name)
    )
    monkeypatch.setattr(sys.stderr, "isatty", lambda: tty, raising=False)
    assert main(["--regions", "eu-west-1", "--out", str(tmp_path / "r.html")]) == 0
    err = capsys.readouterr().err
    expected = "\x1b[33mLLM: short context\x1b[0m" if tty else "LLM: short context\n"
    assert expected in err


def test_error_name_survives_a_null_error_body():
    from aws_finops_agent.cli import _error_name

    class Boom(Exception):
        response = {"Error": None}

    assert _error_name(Boom()) == "Boom"
