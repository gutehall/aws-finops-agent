import hashlib
import json
import math
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pytest

from aws_finops_agent import cli
from aws_finops_agent.models import (
    BilledService,
    ReportFinding,
    Inventory,
    RegionalSpend,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    ServiceNote,
    Verdict,
    WasteDetectionResult,
)
from aws_finops_agent.policy import TagPolicy
from aws_finops_agent.report import (
    build_report,
    governance_id,
    esc,
    finding_id,
    money,
    priority_of,
    render_html,
    render_json,
)

EC2 = "Amazon Elastic Compute Cloud - Compute"


def service(service_name: str, spend: float, has_analyzer: bool) -> BilledService:
    return BilledService(
        service_name=service_name, aws_service_code="x", spend=spend, monthly_cost=spend,
        usage_quantity=1, currency="USD", has_analyzer=has_analyzer,
    )


INVENTORY = Inventory(
    start="2026-10-26", end="2026-11-25", days=30, currency="USD", total_spend=1500,
    services=[service(EC2, 1200, True), service("Amazon Kendra", 300, False)],
    by_region=[
        RegionalSpend(service_name=EC2, region="eu-west-1", spend=1200),
        RegionalSpend(service_name="Amazon Kendra", region="eu-west-1", spend=300),
    ],
)
RESIZE = RightSizingRecommendation(
    resource_id="i-0abc", resource_type="EC2 Instance", current_configuration="m5.2xlarge",
    recommended_configuration="m5.large", estimated_monthly_savings=150, confidence="high",
    reasoning="CPU under 5% for 30 days", name="web-1", tags={"team": "payments", "Name": "web-1"},
    region="eu-west-1", price_source="price-list", evidence="priced",
)
RESERVE = RESIZE.model_copy(update={
    "recommended_configuration": "m5.2xlarge RI (1yr, No Upfront)",
    "estimated_monthly_savings": 60, "commitment": True, "price_source": "legacy-table",
    "evidence": "rate",
})
ORPHAN = WasteDetectionResult(
    resource_id="vol-1", resource_type="EBS Volume", waste_type="orphaned", severity="medium",
    estimated_monthly_cost=8, description="Unattached for 40 days.",
    recommendation="Snapshot and delete.", auto_remediable=False, tags={}, region="eu-north-1",
)
RESULTS = [ServiceAnalysisResult(
    service_name=EC2, analyzed=True, resource_count=2, total_monthly_cost=1200,
    recommendations=[RESIZE, RESERVE], waste_detected=[ORPHAN], metrics=ServiceMetrics(),
    analysis_time=1,
)]


@dataclass(frozen=True)
class LLM:
    status: str
    provider: str | None = None
    model: str | None = None
    reason: str | None = None
    text: str = ""


NO_LLM = LLM(status="skipped", reason="--no-llm")


@dataclass
class Review:
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    notes: list[ServiceNote] = field(default_factory=list)
    llm: LLM = NO_LLM


def make_input(review: Review | None = None, **extra):
    kwargs = {
        "account_id": "123456789012", "profile": "prod", "regions": ["eu-west-1", "eu-north-1"],
        "generated": datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc), "inventory": INVENTORY,
        "results": RESULTS, "review": review or Review(),
        "warnings": ["Access denied: elasticache:DescribeCacheClusters in eu-north-1"],
    }
    kwargs.update(extra)
    return kwargs


class TestBuildReport:
    def test_totals_commitments_apart_and_keeps_verdicts_as_labels_only(self):
        fid = finding_id(EC2, RESIZE)
        verdict = Verdict(verdict="false_positive", why="Batch host")
        labelled = build_report(**make_input(Review(verdicts={fid: verdict})))
        plain = build_report(**make_input())
        assert labelled.savings.model_dump() == {
            "total": 158, "waste": 8, "right_sizing": 150, "commitment": 60, "floor": 0,
            "actionable": 150,
            # The commitment's "rate" grade is not in any bucket; the orphan is ungraded.
            "by_evidence": {"priced": 150, "rate": 0, "share": 0, "ungraded": 8},
        }
        assert labelled.savings == plain.savings
        assert [f.id for f in labelled.findings] == [f.id for f in plain.findings]
        assert next(f for f in labelled.findings if f.id == fid).verdict == verdict

    def test_splits_the_headline_by_evidence_grade(self):
        graded = [
            RESIZE.model_copy(update={"resource_id": "i-p", "estimated_monthly_savings": 40}),
            RESIZE.model_copy(update={
                "resource_id": "i-r", "estimated_monthly_savings": 30, "evidence": "rate",
            }),
            RESIZE.model_copy(update={
                "resource_id": "i-s", "estimated_monthly_savings": 20, "evidence": "share",
            }),
            RESERVE,
        ]
        result = RESULTS[0].model_copy(update={"recommendations": graded})
        savings = build_report(**make_input(results=[result])).savings
        assert savings.actionable == 40 + 30
        assert savings.by_evidence.model_dump() == {
            "priced": 40, "rate": 30, "share": 20, "ungraded": 8,
        }
        buckets = savings.by_evidence
        assert buckets.priced + buckets.rate + buckets.share + buckets.ungraded == savings.total
        assert savings.commitment == 60

    def test_counts_overlapping_findings_on_one_resource_once(self):
        # An idle instance (waste at its full cost) that also has a Graviton recommendation:
        # removing it saves the instance cost, not that plus the Graviton saving.
        idle = WasteDetectionResult(
            resource_id="i-0abc", resource_type="EC2 Instance", waste_type="idle",
            severity="high", estimated_monthly_cost=200, description="CPU under 5%.",
            recommendation="Stop or terminate.", auto_remediable=False, region="eu-west-1",
            evidence="priced",
        )
        graviton = RESIZE.model_copy(update={
            "recommended_configuration": "m7g.2xlarge", "estimated_monthly_savings": 40,
        })
        result = RESULTS[0].model_copy(update={
            "recommendations": [graviton, RESIZE, RESERVE], "waste_detected": [idle, ORPHAN],
        })
        data = build_report(**make_input(results=[result]))
        # Every finding stays on the page.
        assert len(data.findings) == 5
        savings = data.savings
        assert (savings.total, savings.waste, savings.right_sizing) == (208, 208, 0)
        assert savings.by_evidence.model_dump() == {
            "priced": 200, "rate": 0, "share": 0, "ungraded": 8,
        }
        assert savings.commitment == 60
        # The same instance id in another region is another resource.
        moved = RESIZE.model_copy(update={"region": "eu-north-1"})
        other = result.model_copy(update={"recommendations": [graviton, moved]})
        assert build_report(**make_input(results=[other])).savings.total == 200 + 8 + 150

    def test_counts_a_parent_resource_and_its_children_once(self):
        idle = WasteDetectionResult(
            resource_id="prod", resource_type="EKS", waste_type="idle", severity="high",
            estimated_monthly_cost=100, description="Idle cluster.",
            recommendation="Terminate.", auto_remediable=False, region="eu-west-1",
        )
        spot = RightSizingRecommendation(
            resource_id="prod/m5.large", resource_type="EKS",
            current_configuration="On-Demand", recommended_configuration="Spot",
            estimated_monthly_savings=40, confidence="high", reasoning="Spot is cheaper.",
            region="eu-west-1",
        )
        other = RightSizingRecommendation(
            resource_id="prod/ng-b", resource_type="EKS",
            current_configuration="m5.large", recommended_configuration="m5.xlarge",
            estimated_monthly_savings=25, confidence="medium", reasoning="Low pod density.",
            region="eu-west-1",
        )
        result = ServiceAnalysisResult(
            service_name="EKS", analyzed=True, resource_count=1, total_monthly_cost=100,
            recommendations=[spot, other], waste_detected=[idle], metrics=ServiceMetrics(),
            analysis_time=1,
        )
        savings = build_report(**make_input(results=[result])).savings
        assert (savings.total, savings.waste, savings.right_sizing) == (100, 100, 0)

    def test_counts_eks_consolidation_or_the_named_clusters_not_both(self):
        prod = WasteDetectionResult(
            resource_id="prod", resource_type="EKS", waste_type="idle", severity="high",
            estimated_monthly_cost=100, description="Idle cluster.",
            recommendation="Terminate.", auto_remediable=False, region="eu-west-1",
        )
        staging = WasteDetectionResult(
            resource_id="staging", resource_type="EKS", waste_type="idle", severity="high",
            estimated_monthly_cost=50, description="Idle cluster.",
            recommendation="Terminate.", auto_remediable=False, region="eu-west-1",
        )
        consolidation = RightSizingRecommendation(
            resource_id="consolidation/eu-west-1/2-clusters", resource_type="EKS",
            current_configuration='{"clusterNames": "prod, staging"}',
            recommended_configuration="{}", estimated_monthly_savings=80,
            confidence="medium", reasoning="Consolidate.", region="eu-west-1", evidence="share",
        )
        result = ServiceAnalysisResult(
            service_name="EKS", analyzed=True, resource_count=2, total_monthly_cost=150,
            recommendations=[consolidation], waste_detected=[prod, staging],
            metrics=ServiceMetrics(), analysis_time=1,
        )
        savings = build_report(**make_input(results=[result])).savings
        assert (savings.total, savings.waste, savings.right_sizing) == (150, 150, 0)

        bigger = consolidation.model_copy(update={"estimated_monthly_savings": 200})
        result = result.model_copy(update={"recommendations": [bigger]})
        savings = build_report(**make_input(results=[result])).savings
        assert (savings.total, savings.waste, savings.right_sizing) == (200, 0, 200)

    def test_applies_the_savings_floor_to_the_findings_and_the_totals(self):
        data = build_report(**make_input(min_savings=10))
        assert [f.resource_type for f in data.findings] == ["EC2 Instance", "EC2 Instance"]
        assert (data.savings.total, data.savings.waste, data.savings.commitment) == (150, 0, 60)
        assert data.savings.floor == 10
        assert len(build_report(**make_input(min_savings=math.nan)).findings) == 3

    def test_marks_which_services_had_an_analyzer_run(self):
        rows = [(s.service_name, s.analyzer) for s in build_report(**make_input()).services]
        assert rows == [(EC2, "ran"), ("Amazon Kendra", "no analyzer")]

    def test_matches_rows_on_billed_services_not_the_analyzer_name(self):
        def billed(name):
            return service(name, 10, True)

        def ran(name, *covered):
            return ServiceAnalysisResult(
                service_name=name, analyzed=True, resource_count=0, total_monthly_cost=0,
                recommendations=[], waste_detected=[], metrics=ServiceMetrics(), analysis_time=1,
                billed_services=list(covered),
            )

        inventory = INVENTORY.model_copy(update={"services": [
            billed("AWS Lambda"), billed("AWS Step Functions"), billed("Amazon EventBridge"),
        ]})
        results = [
            ran("Lambda", "AWS Lambda"),
            ran("Workflow", "AWS Step Functions", "Amazon EventBridge"),
        ]
        data = build_report(**make_input(inventory=inventory, results=results))
        assert [s.analyzer for s in data.services] == ["ran", "ran", "ran"]

    def test_ranks_priority_by_monthly_savings(self):
        assert [priority_of(150), priority_of(20), priority_of(19.99)] == ["high", "medium", "low"]

    def test_finding_id_matches_the_typescript_hash(self):
        # sha256 of JSON.stringify(["svc","EBS Volume","vol-1","","waste","orphaned","d"]).
        waste = ORPHAN.model_copy(update={"region": None, "description": "d"})
        assert finding_id("svc", waste) == "f_" + hashlib.sha256(
            b'["svc","EBS Volume","vol-1","","waste","orphaned","d"]'
        ).hexdigest()[:12]

    def test_generated_is_iso_with_milliseconds(self):
        assert build_report(**make_input()).generated == "2026-11-25T12:00:00.000Z"


@pytest.fixture(scope="module")
def page() -> str:
    review = Review(
        verdicts={finding_id(EC2, RESIZE): Verdict(verdict="confirm", why="Idle for weeks")},
        notes=[ServiceNote(service_name="Amazon Kendra", why="Index runs around the clock", spend=300)],
        llm=LLM(status="ok", provider="ollama", model="llama3:8b"),
    )
    return render_html(build_report(**make_input(review)))


class TestRenderHtml:
    def test_is_one_self_contained_page_with_a_strict_csp_and_the_right_title(self, page):
        assert (
            'content="default-src \'none\'; style-src \'unsafe-inline\'; '
            'script-src \'unsafe-inline\'"'
        ) in page
        assert "<title>aws-finops-agent</title>" in page
        assert not re.search(r"<(link|img|iframe)\b|\bsrc=|url\(|@import|https?://", page)

    def test_headline_is_actionable_savings_with_the_evidence_split_beneath(self, page):
        assert re.search(
            r'<div class="n">\$150\.00/mo</div><div class="label">Actionable monthly savings', page
        )
        for label in ("Priced $150.00", "Rate card $0.00", "Assumed share $0.00", "Ungraded $8.00"):
            assert label in page
        assert "Evidence: <b>priced</b>" in page
        assert "Evidence: <b>ungraded</b>" in page

    def test_keeps_every_view_in_the_markup_unhidden_for_script_off_readers(self, page):
        for view in ("view-summary", "view-findings", "view-spend"):
            assert f'<div id="{view}">' in page
        assert not re.search(r"<(div|section|article)[^>]*\shidden[\s>]", page)
        for label in (">Summary<", ">Findings (3)<", ">Spend (2 services)<"):
            assert label in page

    def test_shows_the_summary_facts_cards_bars_and_llm_line(self, page):
        for text in (
            "123456789012", "prod", "eu-west-1, eu-north-1", "2026-11-25T12:00:00.000Z",
            "LLM: ollama/llama3:8b responded", "$1,500.00", "$158.00/mo",
            "plus $60.00/mo from commitments", "Spend by service and region",
            "Top recommendations", "Top waste",
        ):
            assert text in page

    def test_leads_each_card_with_id_name_and_tag_chips_then_facts_and_price_source(self, page):
        card = page[page.index(f'id="{finding_id(EC2, RESIZE)}"'):]
        order = [
            "Resource id: <code>i-0abc</code>", "Name: <b>web-1</b>", "<b>team</b>=payments",
            "Service:", "Region:", "Current:", "Recommended:", "Savings:", "Confidence:",
            "Price source: <b>AWS Price List API (live)</b>", "CPU under 5% for 30 days",
            "LLM verdict: <b>confirm</b>",
        ]
        positions = [card.find(text) for text in order]
        assert all(p >= 0 for p in positions)
        assert sorted(positions) == positions
        assert "Published list figure (embedded table)" in page
        assert "No tags" in page
        top = page[page.index("Top recommendations"):page.index("Top waste")]
        assert re.search(r'\$60\.00/mo</span> <span class="chip">commitment</span>', top)

    def test_puts_unverified_notes_below_the_findings_and_warnings_at_the_top_of_spend(self, page):
        assert page.index("Unverified notes") > page.index('id="findings"')
        spend = page[page.index('<div id="view-spend">'):]
        assert spend.index("Access denied") < spend.index("<table>")
        assert "no analyzer" in spend
        assert "Unverified notes" not in render_html(build_report(**make_input()))

    def test_escapes_account_data(self):
        hostile = RESIZE.model_copy(update={
            "name": "<script>alert(1)</script>", "tags": {'"x': "<img onerror=1>"},
        })
        result = RESULTS[0].model_copy(update={"recommendations": [hostile], "waste_detected": []})
        html = render_html(build_report(**make_input(results=[result])))
        assert "<script>alert(1)</script>" not in html
        assert "<img onerror" not in html
        assert esc("<a href=\"x\">'&") == "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"

    def test_leaves_zero_savings_findings_out_of_the_top_lists(self):
        free_vol = ORPHAN.model_copy(update={"resource_id": "vol-free", "estimated_monthly_cost": 0})
        free_rec = RESIZE.model_copy(update={
            "resource_id": "i-free", "name": "free-box", "estimated_monthly_savings": 0,
        })
        result = RESULTS[0].model_copy(update={
            "recommendations": [RESIZE, free_rec], "waste_detected": [ORPHAN, free_vol],
        })
        html = render_html(build_report(**make_input(results=[result], min_savings=math.nan)))
        top = html[html.index("Top recommendations"):html.index('id="findings"')]
        assert "web-1" in top and "vol-1" in top
        assert "free-box" not in top and "vol-free" not in top
        assert "i-free" in html and "vol-free" in html

    def test_floor_line_and_bar_widths(self):
        html = render_html(build_report(**make_input(min_savings=10)))
        assert "Findings under $10.00/mo are left out." in html
        assert 'style="width: 100.0%"' in html
        assert 'style="width: 25.0%"' in html


class TestRenderJson:
    def test_writes_the_same_result_with_identity_price_source_and_llm_labels(self):
        fid = finding_id(EC2, RESIZE)
        data = build_report(**make_input(Review(
            verdicts={fid: Verdict(verdict="unsure", why="Needs a look")},
        )))
        text = render_json(data)
        assert text.endswith("}\n")
        parsed = json.loads(text)
        assert parsed == data.model_dump(mode="json", by_alias=True, exclude_none=True)
        finding = next(f for f in parsed["findings"] if f["id"] == fid)
        assert finding["name"] == "web-1"
        assert finding["tags"]["team"] == "payments"
        assert finding["region"] == "eu-west-1"
        assert finding["priceSource"] == "price-list"
        assert finding["verdict"]["verdict"] == "unsure"
        assert parsed["llm"]["line"] == "LLM: skipped (--no-llm)"

    def test_uses_typescript_key_names_order_and_number_format(self):
        data = build_report(**make_input())
        parsed = json.loads(render_json(data))
        assert list(parsed) == [
            "title", "accountId", "profile", "regions", "generated", "window", "currency",
            "spend", "savings", "llm", "warnings", "services", "byRegion", "findings", "notes",
        ]
        assert list(parsed["savings"]) == [
            "total", "waste", "rightSizing", "commitment", "floor", "actionable", "byEvidence",
        ]
        assert list(parsed["savings"]["byEvidence"]) == ["priced", "rate", "share", "ungraded"]
        assert list(parsed["findings"][0]) == [
            "id", "priority", "serviceName", "resourceId", "resourceType", "name", "tags",
            "region", "priceSource", "evidence", "monthlySavings", "kind", "commitment",
            "currentConfiguration", "recommendedConfiguration", "confidence", "reasoning",
        ]
        waste = next(f for f in parsed["findings"] if f["kind"] == "waste")
        assert "name" not in waste and waste["reasoning"] == "Unattached for 40 days. Snapshot and delete."
        # Whole numbers print like JSON.stringify: 1500, not 1500.0.
        assert '"spend": 1500,' in render_json(data)
        assert "error" not in parsed["services"][0]


class TestOpenFile:
    @pytest.mark.parametrize(
        ("platform", "command"),
        [("darwin", "open"), ("win32", "explorer.exe"), ("linux", "xdg-open")],
    )
    def test_uses_the_platform_opener_detached(self, monkeypatch, platform, command):
        calls = []
        monkeypatch.setattr(cli.sys, "platform", platform)
        monkeypatch.setattr(
            cli.subprocess, "Popen", lambda args, **kw: calls.append((args, kw))
        )
        cli._open_file("/tmp/r.html")
        assert calls[0][0] == [command, "/tmp/r.html"]
        assert calls[0][1]["start_new_session"] is True
        assert calls[0][1]["stdout"] is subprocess.DEVNULL

    def test_reports_a_missing_opener(self, monkeypatch, capsys):
        def fail(*args, **kwargs):
            raise FileNotFoundError("xdg-open")

        monkeypatch.setattr(cli.subprocess, "Popen", fail)
        cli._open_file("/tmp/r.html")
        assert "Could not open /tmp/r.html; open it yourself." in capsys.readouterr().err


OWNER = TagPolicy(required_tags=("Owner", "CostCenter"))


def governance(data) -> list[ReportFinding]:
    return [f for f in data.findings if f.kind == "governance"]


def with_findings(*findings):
    recs = [f for f in findings if isinstance(f, RightSizingRecommendation)]
    waste = [f for f in findings if isinstance(f, WasteDetectionResult)]
    return [RESULTS[0].model_copy(update={"recommendations": recs, "waste_detected": waste})]


class TestTagPolicy:
    def test_no_policy_or_an_empty_one_changes_nothing(self):
        plain = build_report(**make_input())
        assert governance(plain) == []
        assert all(f.environment is None for f in plain.findings)
        empty = build_report(**make_input(policy=TagPolicy()))
        assert render_json(empty) == render_json(plain)
        assert render_html(empty) == render_html(plain)
        assert 'data-kind="governance"' not in render_html(plain)

    def test_one_governance_finding_per_resource_listing_the_missing_keys(self):
        # RESIZE and RESERVE are the same instance; ORPHAN has no tags at all.
        data = build_report(**make_input(policy=OWNER))
        rows = governance(data)
        assert [(f.resource_id, f.missing_tags) for f in rows] == [
            ("i-0abc", ["Owner", "CostCenter"]), ("vol-1", ["Owner", "CostCenter"]),
        ]
        first = rows[0]
        assert (first.priority, first.monthly_savings, first.commitment) == ("low", 0.0, False)
        assert (first.name, first.region, first.price_source, first.verdict) == (
            "web-1", "eu-west-1", None, None,
        )
        assert first.reasoning == (
            "Missing required tag(s): Owner, CostCenter (required by the tag policy)."
        )
        assert first.id == governance_id(EC2, "EC2 Instance", "i-0abc", "eu-west-1")
        assert first.id == "f_" + hashlib.sha256(
            f'["governance","{EC2}","EC2 Instance","i-0abc","eu-west-1"]'.encode()
        ).hexdigest()[:12]
        # Dollar findings first, in their usual order.
        assert [f.kind for f in data.findings] == [
            "right-size", "right-size", "waste", "governance", "governance",
        ]

    def test_tagged_unknown_and_opted_out_resources_are_silent(self):
        tagged = RESIZE.model_copy(update={"tags": {"Owner": "a", "CostCenter": "b"}})
        unknown = ORPHAN.model_copy(update={"tags": None})
        opted_out = ORPHAN.model_copy(update={
            "resource_id": "vol-2", "tags": {"CostOptimization": "disabled"},
        })
        data = build_report(**make_input(
            results=with_findings(tagged, unknown, opted_out), policy=OWNER,
        ))
        assert governance(data) == []

    def test_a_blank_value_counts_as_missing(self):
        blank = RESIZE.model_copy(update={"tags": {"Owner": " ", "CostCenter": "b"}})
        data = build_report(**make_input(results=with_findings(blank), policy=OWNER))
        assert [f.missing_tags for f in governance(data)] == [["Owner"]]

    def test_min_savings_keeps_governance_and_totals_are_unchanged(self):
        plain = build_report(**make_input(min_savings=1000))
        data = build_report(**make_input(min_savings=1000, policy=OWNER))
        assert [f.kind for f in data.findings] == ["governance", "governance"]
        assert data.savings == plain.savings
        assert build_report(**make_input(policy=OWNER)).savings == build_report(
            **make_input()
        ).savings

    def test_json_and_html_show_governance_rows(self):
        data = build_report(**make_input(policy=OWNER))
        parsed = json.loads(render_json(data))["findings"]
        gov = [f for f in parsed if f["kind"] == "governance"]
        assert list(gov[0]) == [
            "id", "priority", "serviceName", "resourceId", "resourceType", "name", "tags", "region",
            "monthlySavings", "kind", "commitment", "missingTags", "reasoning",
        ]
        assert gov[0]["missingTags"] == ["Owner", "CostCenter"]
        html = render_html(data)
        assert 'data-kind="governance"' in html
        assert '<span class="kind">governance</span>' in html
        assert "<span>Missing tags: <b>Owner, CostCenter</b></span>" in html
        assert (
            '<button type="button" data-kind="governance" aria-pressed="false" '
            'aria-controls="findings">Governance (2)</button>'
        ) in html
        card = html[html.index('<article class="finding" data-kind="governance"'):]
        card = card[:card.index("</article>")]
        assert "Savings:" not in card

    def test_summary_counts_resources_missing_tags(self):
        lines = cli.format_summary(build_report(**make_input(policy=OWNER)), "r.html")
        assert "Tag policy: 2 resources missing required tags" in lines
        assert not any(
            "Tag policy" in line for line in cli.format_summary(build_report(**make_input()), "r.html")
        )

    def test_non_prod_findings_are_marked_and_sorted_after_prod(self):
        dev = ORPHAN.model_copy(update={
            "resource_id": "vol-dev", "estimated_monthly_cost": 500, "tags": {"Environment": "Dev"},
        })
        results = with_findings(RESIZE, RESERVE, ORPHAN, dev)
        policy = TagPolicy(required_tags=("Owner",), non_prod_values=("dev",))
        plain = build_report(**make_input(results=results))
        data = build_report(**make_input(results=results, policy=policy))
        assert [f.resource_id for f in plain.findings] == ["vol-dev", "i-0abc", "i-0abc", "vol-1"]
        dollars = [f for f in data.findings if f.kind != "governance"]
        assert [(f.resource_id, f.environment) for f in dollars] == [
            ("i-0abc", None), ("i-0abc", None), ("vol-1", None), ("vol-dev", "Dev"),
        ]
        assert [f.resource_id for f in governance(data)] == ["i-0abc", "vol-1", "vol-dev"]
        assert governance(data)[-1].environment == "Dev"
        assert data.savings == plain.savings
        assert sorted(f.monthly_savings for f in dollars) == sorted(
            f.monthly_savings for f in plain.findings
        )
        assert "<span>Environment: <b>Dev</b> (non-prod)</span>" in render_html(data)
        assert json.loads(render_json(data))["findings"][3]["environment"] == "Dev"

    def test_environment_check_off_keeps_the_order(self):
        dev = ORPHAN.model_copy(update={
            "resource_id": "vol-dev", "estimated_monthly_cost": 500, "tags": {"Environment": "dev"},
        })
        results = with_findings(RESIZE, ORPHAN, dev)
        plain = build_report(**make_input(results=results))
        data = build_report(**make_input(
            results=results, policy=TagPolicy(environment_tag="Environment"),
        ))
        assert data.findings == plain.findings


def test_money_is_unchanged():
    assert money(1500, "USD") == "$1,500.00"
    assert money(1234.5, "EUR") == "EUR 1,234.50"
