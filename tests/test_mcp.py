"""The MCP tools, called as functions: no editor, no stdio, no AWS.

AWS is stubbed at the pipeline steps (ScanContext, discovery, the analyzers). The tool logic
(aws_finops_agent.mcp.tools) does not need the MCP SDK; the server test at the end needs the
mcp extra and talks to the server in-process.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest
from botocore.exceptions import (
    ClientError,
    ConfigParseError,
    EndpointConnectionError,
    NoCredentialsError,
)

from aws_finops_agent import analyze, discovery, llm
from aws_finops_agent.aws import context
from aws_finops_agent.mcp import tools
from aws_finops_agent.mcp.server import INSTRUCTIONS
from aws_finops_agent.models import (
    BilledService,
    Inventory,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.analyzer_registry import run_pool

REAL_CONTEXT = context.ScanContext
EC2 = "Amazon Elastic Compute Cloud - Compute"
KENDRA = "Amazon Kendra"


class FakeCtx:
    """ScanContext stand-in: sts answers with the account in `accounts[0]`."""

    instances: list[FakeCtx] = []
    accounts = ["123456789012"]
    sts_error: BaseException | None = None

    def __init__(self, *, profile=None, region):
        self.profile, self.region, self.destroyed = profile, region, False
        FakeCtx.instances.append(self)

    def use(self, region):
        self.region = region

    def global_client(self, service, region=None):
        assert service == "sts"
        error, account = FakeCtx.sts_error, FakeCtx.accounts[0]

        class Sts:
            def get_caller_identity(self):
                if error is not None:
                    raise error
                return {"Account": account}

        return Sts()

    def destroy(self):
        self.destroyed = True


def _inventory() -> Inventory:
    def billed(name, spend, covered):
        return BilledService(
            service_name=name, aws_service_code="ec2" if covered else "unknown",
            monthly_cost=spend, usage_quantity=1, currency="USD", has_analyzer=covered,
            spend=spend,
        )

    return Inventory(
        start="2026-11-03", end="2026-12-03", days=30, currency="USD", total_spend=900,
        services=[billed(EC2, 800, True), billed(KENDRA, 100, False)], by_region=[],
    )


def _results(region: str) -> list[ServiceAnalysisResult]:
    return [ServiceAnalysisResult(
        service_name=EC2, analyzed=True, resource_count=2, total_monthly_cost=800,
        recommendations=[RightSizingRecommendation(
            resource_id="i-1", resource_type="EC2 Instance", current_configuration="m5.xlarge",
            recommended_configuration="m5.large", estimated_monthly_savings=70,
            confidence="high", reasoning="CPU under 5% for 30 days", region=region,
            tags={"team": "a"}, price_source="price-list", evidence="priced",
        )],
        waste_detected=[WasteDetectionResult(
            resource_id="vol-1", resource_type="EBS Volume", waste_type="orphaned",
            severity="medium", estimated_monthly_cost=12.5, description="Unattached volume.",
            recommendation="Snapshot and delete it.", auto_remediable=False, region=region,
        )],
        metrics=ServiceMetrics(), analysis_time=0,
    )]


@pytest.fixture
def aws(monkeypatch, tmp_path):
    """Stub AWS at the pipeline steps; run in an empty cwd with no tag policy."""
    monkeypatch.chdir(tmp_path)
    for name in ("FINOPS_POLICY_FILE", "FINOPS_REQUIRED_TAGS", "FINOPS_ENVIRONMENT_TAG",
                 "FINOPS_NON_PROD_VALUES"):
        monkeypatch.delenv(name, raising=False)
    FakeCtx.instances = []
    FakeCtx.accounts = ["123456789012"]
    FakeCtx.sts_error = None
    calls = {"discover": 0, "analyze": 0}

    def discover(ctx, days):
        calls["discover"] += 1
        return _inventory()

    def analyze_services(ctx, services, *, regions, concurrency, on_analyzer=None):
        # Analyzers start on the registry's pool threads, as in a real scan.
        calls["analyze"] += 1

        def task(region):
            if on_analyzer is not None:
                on_analyzer(EC2, region)
            return _results(region)

        return [r for rs in run_pool(regions, concurrency, task) for r in rs]

    def no_llm_client(*a, **k):
        raise AssertionError("LLMClient was built")

    monkeypatch.setattr(context, "ScanContext", FakeCtx)
    monkeypatch.setattr(context, "default_regions", lambda profile=None: ["eu-west-1"])
    monkeypatch.setattr(discovery, "discover_services", discover)
    monkeypatch.setattr(analyze, "analyze_services", analyze_services)
    monkeypatch.setattr(llm, "LLMClient", no_llm_client)
    return calls


def _scan(state: tools.ScanState, **kwargs) -> dict:
    return tools.scan_account(state, **kwargs)


def test_scan_returns_a_short_finding_and_the_totals(aws):
    result = _scan(tools.ScanState())
    row = next(r for r in result["findings"] if r["resource_id"] == "i-1")
    assert row["monthly_savings"] == 70
    assert row["service_name"] == EC2 and row["region"] == "eu-west-1"
    assert row["kind"] == "right-size" and row["confidence"] == "high"
    assert row["evidence"] == "priced"
    waste = next(r for r in result["findings"] if r["resource_id"] == "vol-1")
    assert waste["waste_type"] == "orphaned" and waste["severity"] == "medium"
    assert waste["evidence"] is None
    summary = result["summary"]
    assert summary["account_id"] == "123456789012"
    assert summary["savings"]["total"] == 82.5
    assert summary["savings"]["right_sizing"] == 70 and summary["savings"]["waste"] == 12.5
    assert summary["savings"]["actionable"] == 70
    assert summary["savings"]["by_evidence"]["ungraded"] == 12.5
    assert summary["window"] == {"start": "2026-11-03", "end": "2026-12-03", "days": 30}
    notes = result["notes"]
    assert notes["regions"] == ["eu-west-1"]
    assert notes["service_filter"] is None and notes["min_savings"] == 0
    assert notes["llm"]["status"] == "skipped"
    assert notes["services_without_analyzer"] == [KENDRA]
    assert notes["total_findings"] == 2 and notes["truncated"] == 0
    assert notes["cached"] is False
    assert [s["analyzer"] for s in result["services"]] == ["ran", "no analyzer"]
    json.dumps(result)  # the payload is JSON as is


def test_short_rows_leave_out_the_long_fields(aws):
    for row in _scan(tools.ScanState())["findings"]:
        assert not {"reasoning", "tags", "verdict", "current_configuration",
                    "recommended_configuration"} & set(row)


def test_limit_truncates_the_short_list(aws):
    result = _scan(tools.ScanState(), limit=1)
    assert len(result["findings"]) == 1
    assert result["notes"]["returned"] == 1 and result["notes"]["truncated"] == 1


def test_get_finding_returns_the_reasoning_without_scanning(aws, monkeypatch):
    state = tools.ScanState()
    row = _scan(state)["findings"][0]
    monkeypatch.setattr(analyze, "analyze_services", lambda *a, **k: pytest.fail("scanned"))
    monkeypatch.setattr(context, "ScanContext", lambda **k: pytest.fail("scanned"))
    found = tools.get_finding(state, row["id"])
    assert found["resource_id"] == "i-1"
    assert found["reasoning"] == "CPU under 5% for 30 days"
    assert found["tags"] == {"team": "a"}
    with pytest.raises(tools.ToolError, match="No finding"):
        tools.get_finding(state, "f_000000000000")
    with pytest.raises(tools.ToolError, match="No finding"):
        tools.get_finding(state, row["id"], resource_id="i-2")


def test_get_finding_lists_candidates_when_ids_collide(aws):
    state = tools.ScanState()
    _scan(state)
    assert state.last is not None
    first = state.last.data.findings[0]
    twin = first.model_copy(update={"region": "eu-north-1"})
    state.last.data.findings.append(twin)
    with pytest.raises(tools.ToolError, match="Pass resource_id and region"):
        tools.get_finding(state, first.id)
    assert tools.get_finding(state, first.id, "i-1", "eu-north-1")["region"] == "eu-north-1"


def test_get_finding_before_any_scan_is_an_error():
    with pytest.raises(tools.ToolError, match="No scan yet"):
        tools.get_finding(tools.ScanState(), "f_000000000000")


def test_default_scan_never_builds_an_llm_client_and_writes_no_file(aws, tmp_path):
    # aws makes LLMClient raise and runs in tmp_path.
    _scan(tools.ScanState())
    assert list(tmp_path.iterdir()) == []


def test_use_llm_builds_the_client(aws, monkeypatch):
    from aws_finops_agent import review

    built = []
    monkeypatch.setattr(llm, "LLMClient", lambda: built.append(1) or object())
    monkeypatch.setattr(review, "review_findings", lambda client, *a, **k: review.Review())
    _scan(tools.ScanState(), use_llm=True)
    assert built == [1]


def test_context_is_destroyed_on_success_and_on_failure(aws):
    _scan(tools.ScanState())
    assert FakeCtx.instances[-1].destroyed
    FakeCtx.sts_error = NoCredentialsError()
    with pytest.raises(tools.ToolError):
        _scan(tools.ScanState())
    assert FakeCtx.instances[-1].destroyed


@pytest.mark.parametrize("error, message", [
    (NoCredentialsError(), "credentials are not usable"),
    (RuntimeError("Profile requires MFA (arn:aws:iam::1:mfa/me) but stdin is not a terminal."),
     "requires MFA"),
    (ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "GetCallerIdentity"),
     "sts:GetCallerIdentity failed: ExpiredToken"),
    (EndpointConnectionError(endpoint_url="https://sts.amazonaws.com"),
     "sts:GetCallerIdentity failed: EndpointConnectionError"),
])
def test_auth_failures_are_tool_errors(aws, error, message):
    FakeCtx.sts_error = error
    with pytest.raises(tools.ToolError, match=message):
        _scan(tools.ScanState())
    assert aws["discover"] == 0


def test_a_malformed_aws_config_is_a_tool_error(aws, monkeypatch):
    def broken(profile=None):
        raise ConfigParseError(path="~/.aws/config")

    monkeypatch.setattr(context, "default_regions", broken)
    with pytest.raises(tools.ToolError, match="AWS config failed: ConfigParseError"):
        tools.scan_account(tools.ScanState())
    assert aws["discover"] == 0


def test_a_missing_profile_is_a_tool_error(aws, aws_env, monkeypatch):
    # The real ScanContext: boto3 raises ProfileNotFound when it is built.
    monkeypatch.setattr(context, "ScanContext", REAL_CONTEXT)
    with pytest.raises(tools.ToolError, match="credentials are not usable"):
        tools.scan_account(tools.ScanState(), profile="nope", regions=["eu-west-1"])


def test_service_without_spend_is_a_tool_error(aws):
    with pytest.raises(tools.ToolError, match="no spend in the window"):
        _scan(tools.ScanState(), service="Amazon Neptune")


@pytest.mark.parametrize("kwargs, message", [
    ({"regions": ["eu-west"]}, "not a region name"),
    ({"regions": [" "]}, "at least one region"),
    ({"days": 0}, "days"),
    ({"min_savings": -1}, "min_savings"),
    ({"concurrency": 33}, "concurrency"),
    ({"limit": 0}, "limit"),
    ({"limit": 201}, "limit"),
])
def test_bad_arguments_are_tool_errors(aws, kwargs, message):
    with pytest.raises(tools.ToolError, match=message):
        _scan(tools.ScanState(), **kwargs)
    assert FakeCtx.instances == []


def test_same_arguments_account_and_window_reuse_the_scan(aws):
    state = tools.ScanState()
    _scan(state)
    again = _scan(state, limit=1)  # limit only shapes the result
    assert again["notes"]["cached"] is True
    assert aws == {"discover": 1, "analyze": 1}
    assert len(FakeCtx.instances) == 2  # the cache check still asks sts for the account


@pytest.mark.parametrize("change", [
    {"regions": ["eu-north-1"]},
    {"service": EC2},
    {"min_savings": 50},
    {"concurrency": 1},
    "account",
])
def test_a_changed_region_service_floor_concurrency_or_account_misses_the_cache(aws, change):
    state = tools.ScanState()
    _scan(state)
    if change == "account":
        FakeCtx.accounts = ["210987654321"]
        result = _scan(state)
        assert result["summary"]["account_id"] == "210987654321"
    else:
        result = _scan(state, **change)
    assert result["notes"]["cached"] is False
    assert aws["analyze"] == 2


def test_refresh_rescans_even_when_the_cache_matches(aws):
    state = tools.ScanState()
    _scan(state)
    again = _scan(state, refresh=True)
    assert again["notes"]["cached"] is False
    assert aws == {"discover": 2, "analyze": 2}


def test_a_second_scan_while_one_is_running_is_an_error(aws):
    state = tools.ScanState()
    assert state.lock.acquire(blocking=False)
    try:
        with pytest.raises(tools.ToolError, match="scan in progress"):
            _scan(state)
        assert aws["discover"] == 0 and aws["analyze"] == 0
        assert FakeCtx.instances == []
    finally:
        state.lock.release()


def test_progress_messages_reach_the_callback(aws):
    messages: list[str] = []
    _scan(tools.ScanState(), regions=["eu-west-1", "eu-north-1"], progress=messages.append)
    assert any(m.startswith("Cost Explorer:") for m in messages)
    assert f"Analyzer: {EC2} (eu-north-1)" in messages
    assert messages[-1] == "Building the report"


def test_cancel_raises_and_caches_nothing(aws):
    state = tools.ScanState()
    with pytest.raises(tools.ScanCancelled):
        _scan(state, cancelled=lambda: True)
    assert state.last is None and aws["discover"] == 0

    # Cancelled while an analyzer runs: the scan stops at the next step.
    flag = []
    with pytest.raises(tools.ScanCancelled):
        _scan(state, progress=lambda m: m.startswith("Analyzer:") and flag.append(1),
              cancelled=lambda: bool(flag))
    assert state.last is None and FakeCtx.instances[-1].destroyed


def test_instructions_cover_each_point():
    for point in ("scan_account", "resource_id", "service_name", "regions", "service_filter",
                  "min_savings", "llm", "services_without_analyzer", "get_finding",
                  "read-only", "remediation", "get_analyzer", "list_analyzers"):
        assert point in INSTRUCTIONS, point


def test_get_analyzer_by_name_or_code():
    by_name = tools.get_analyzer("amazon elastic compute cloud - compute")
    assert by_name["id"] == "EC2" and by_name["has_analyzer"] is True
    assert by_name["analyzer"]["scope"] == "regional"
    assert by_name["analyzer"]["description"]
    assert tools.get_analyzer("EC2") == by_name
    s3 = tools.get_analyzer("s3")
    assert s3["analyzer"]["scope"] == "global" and s3["category"] == "storage"
    assert tools.get_analyzer("DynamoDB")["analyzer"] is None
    with pytest.raises(tools.ToolError, match="Unknown service"):
        tools.get_analyzer("nope")


def test_get_analyzer_with_an_ambiguous_key_lists_the_matches(monkeypatch):
    from aws_finops_agent.service_mappings import _m

    twins = (_m("Service A", "A", "shared", "other", False),
             _m("Service B", "B", "shared", "other", False))
    monkeypatch.setattr(tools, "SERVICE_MAPPINGS", twins)
    with pytest.raises(tools.ToolError, match="matches 2 services: A"):
        tools.get_analyzer("shared")


def test_list_analyzers_needs_a_filter_and_caps_the_list():
    with pytest.raises(tools.ToolError, match="needs category, prefix, or has_analyzer"):
        tools.list_analyzers()
    compute = tools.list_analyzers(category="compute", limit=2)
    assert len(compute["analyzers"]) == 2 and compute["truncated"] == compute["total"] - 2
    assert set(compute["analyzers"][0]) == {"id", "cost_explorer_name", "category", "has_analyzer"}
    assert all(r["category"] == "compute" for r in compute["analyzers"])
    uncovered = tools.list_analyzers(has_analyzer=False, limit=200)
    assert "DynamoDB" in [r["id"] for r in uncovered["analyzers"]]
    assert [r["id"] for r in tools.list_analyzers(prefix="amazon elastic compute")["analyzers"]]
    with pytest.raises(tools.ToolError, match="category must be one of"):
        tools.list_analyzers(category="nope")


def test_server_imports_without_the_sdk():
    code = ("import sys; sys.modules['mcp'] = None; "
            "import aws_finops_agent, aws_finops_agent.mcp.server as s; assert s.INSTRUCTIONS")
    subprocess.run([sys.executable, "-c", code], check=True)


# --- The server, in-process (needs the mcp extra) ---------------------------------------------


def test_server_registers_read_only_tools_and_sends_progress_and_errors(aws):
    pytest.importorskip("mcp")
    import anyio
    from mcp.client.client import Client

    from aws_finops_agent.mcp import server

    async def main() -> None:
        progress: list[str] = []

        async def on_progress(value, total, message):
            progress.append(message)

        async with Client(server.build_server()) as client:
            assert client.instructions == INSTRUCTIONS
            listed = {t.name: t for t in (await client.list_tools()).tools}
            assert set(listed) == {"scan_account", "get_finding", "get_analyzer", "list_analyzers"}
            for tool in listed.values():
                assert tool.annotations.read_only_hint is True
                assert tool.annotations.destructive_hint is False
            assert listed["scan_account"].annotations.open_world_hint is True

            result = await client.call_tool(
                "scan_account", {"regions": ["eu-west-1"]}, progress_callback=on_progress
            )
            assert not result.is_error
            row = result.structured_content["findings"][0]
            assert row["resource_id"] == "i-1"
            assert f"Analyzer: {EC2} (eu-west-1)" in progress

            found = await client.call_tool("get_finding", {"id": row["id"]})
            assert not found.is_error and found.structured_content["reasoning"]

            bad = await client.call_tool("scan_account", {"regions": ["nowhere"]})
            assert bad.is_error and "not a region name" in bad.content[0].text
            unfiltered = await client.call_tool("list_analyzers", {})
            assert unfiltered.is_error

    server._STATE.last = None
    try:
        anyio.run(main)
    finally:
        server._STATE.last = None
