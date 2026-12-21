"""The model review: labels only, never a changed finding, dollar amount or total."""

import json
import re
from datetime import datetime, timezone

import pytest

from aws_finops_agent import llm as llm_module
from aws_finops_agent.llm import LLMClient, LLMResult
from aws_finops_agent.models import (
    BilledService,
    Inventory,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.report import build_report
from aws_finops_agent.review import (
    MAX_VERDICT_BATCHES,
    NOTES_RESPONSE_SCHEMA,
    VERDICT_RESPONSE_SCHEMA,
    collect_findings,
    finding_id,
    review_findings,
    savings_of,
)
from aws_finops_agent.savings import summarize_savings

EC2 = "Amazon Elastic Compute Cloud - Compute"


def rec(id_, savings, **extra):
    return RightSizingRecommendation(
        resource_id=id_, resource_type="EC2 Instance", current_configuration="m5.xlarge",
        recommended_configuration="m5.large", estimated_monthly_savings=savings,
        confidence="high", reasoning="CPU under 5% for 30 days", **extra,
    )


def waste(id_, cost, **extra):
    return WasteDetectionResult(
        resource_id=id_, resource_type="EBS Volume", waste_type="orphaned", severity="medium",
        estimated_monthly_cost=cost, description="Unattached volume",
        recommendation="Snapshot and delete", auto_remediable=False, **extra,
    )


def result(recommendations, waste_detected=()):
    return ServiceAnalysisResult(
        service_name=EC2, analyzed=True, resource_count=1, total_monthly_cost=0,
        recommendations=list(recommendations), waste_detected=list(waste_detected),
        metrics=ServiceMetrics(), analysis_time=0,
    )


def service(name, spend, has_analyzer=False):
    return BilledService(
        service_name=name, aws_service_code="x", spend=spend, monthly_cost=spend,
        usage_quantity=1, currency="USD", has_analyzer=has_analyzer,
    )


class FakeLlm:
    """Each call gets the next scripted reply; a string is an ok reply body."""

    def __init__(self, replies, prompt_chars=48_000):
        self.replies = list(replies)
        self.chars = prompt_chars
        self.prompts = []

    def prompt_chars(self, cap):
        return min(cap, self.chars)

    def complete(self, prompt, system, *, json=False, on_start=None):
        if on_start:
            on_start()
        self.prompts.append(prompt)
        self.formats = getattr(self, "formats", []) + [json]
        if not self.replies:
            return LLMResult(text=prompt, status="fallback", reason="no more replies")
        nxt = self.replies.pop(0)
        if callable(nxt):
            return LLMResult(text=nxt(prompt), status="ok", provider="ollama", model="m")
        if isinstance(nxt, str):
            return LLMResult(text=nxt, status="ok", provider="ollama", model="m")
        return nxt


def ids_in(prompt):
    return re.findall(r"^- (f_[0-9a-f]{12})$", prompt, re.MULTILINE)


def answer_all(verdict):
    return lambda prompt: json.dumps({"verdicts": [
        {"finding_id": i, "verdict": verdict, "why": "looks right"} for i in ids_in(prompt)
    ]})


def test_finding_id_separates_a_commitment_from_an_on_demand_change():
    assert finding_id("EC2", rec("i-1", 10)) != finding_id("EC2", rec("i-1", 10, commitment=True))


class TestVerdicts:
    results = [result(
        [rec("i-1", 50, name="web", tags={"team": "a"}, price_source="price-list"),
         rec("i-2", 200)],
        [waste("vol-1", 10)],
    )]
    services = [service(EC2, 500, True)]

    def test_labels_findings_by_id_highest_savings_first_without_touching_findings(self):
        before = [r.model_dump_json() for r in self.results]
        savings = summarize_savings(self.results)
        fake = FakeLlm([answer_all("false_positive")])
        review = review_findings(fake, self.results, self.services)

        ordered = collect_findings(self.results)
        assert [savings_of(f) for _, f in ordered] == [200, 50, 10]
        assert ids_in(fake.prompts[0]) == [finding_id(n, f) for n, f in ordered]
        assert {v.verdict for v in review.verdicts.values()} == {"false_positive"}
        assert len(review.verdicts) == 3
        assert [r.model_dump_json() for r in self.results] == before
        assert review.llm.status == "ok"
        assert summarize_savings(self.results) == savings

    def test_puts_id_name_tags_price_source_and_reasoning_inside_the_data_markers(self):
        fake = FakeLlm([answer_all("confirm")])
        review_findings(fake, self.results, self.services)
        prompt = fake.prompts[0]
        marker = re.search(r"<<<DATA_([0-9a-f]{16})>>>", prompt).group(1)
        data = prompt[prompt.index(f"\n<<<DATA_{marker}>>>\n"):prompt.rindex(f"<<<END_DATA_{marker}>>>")]
        for text in ["Resource id: i-1", "Name: web", '{"team":"a"}', "Price source: price-list",
                     "CPU under 5% for 30 days"]:
            assert text in data

    def test_drops_unknown_ids_bad_verdicts_and_empty_reasons(self):
        def reply(prompt):
            first, second, *_ = ids_in(prompt)
            return json.dumps({"verdicts": [
                {"finding_id": first, "verdict": "confirm", "why": "ok\nsure"},
                {"finding_id": "f_000000000000", "verdict": "confirm", "why": "invented"},
                {"finding_id": second, "verdict": "delete it", "why": "bad"},
            ]})

        review = review_findings(FakeLlm([reply]), self.results, self.services)
        assert [(v.verdict, v.why) for v in review.verdicts.values()] == [("confirm", "ok sure")]

    def test_retries_an_empty_or_non_json_reply_once_then_labels_nothing(self):
        fake = FakeLlm([
            "not json",
            LLMResult(text="", status="invalid", reason="Ollama returned an empty reply"),
        ])
        review = review_findings(fake, self.results, self.services)
        assert len(fake.prompts) == 2
        assert review.verdicts == {}
        assert review.llm.status == "invalid"

    def test_accepts_a_fenced_reply(self):
        fake = FakeLlm([lambda p: f"```json\n{answer_all('unsure')(p)}\n```"])
        assert len(review_findings(fake, self.results, self.services).verdicts) == 3

    def test_does_not_retry_a_connection_failure_and_skips_the_notes_call(self):
        fake = FakeLlm([LLMResult(text="p", status="fallback", reason="Ollama request failed")])
        review = review_findings(fake, self.results, [*self.services, service("Amazon Kendra", 30)])
        assert len(fake.prompts) == 1
        assert review.notes == []
        assert review.llm.status == "fallback"
        assert review.verdicts == {}

    def test_sends_at_most_five_batches(self):
        many = [result([rec(f"i-{i}", i + 1) for i in range(400)])]
        fake = FakeLlm([answer_all("unsure") for _ in range(10)], 4_800)
        review = review_findings(fake, many, self.services)
        assert len(fake.prompts) == MAX_VERDICT_BATCHES
        assert len(ids_in(fake.prompts[0])) == 2  # 20 per batch scaled to a 10x shorter context
        assert len(review.verdicts) == 10

    def test_reports_each_call_as_it_starts(self):
        labels = []
        review_findings(FakeLlm([answer_all("confirm")]), self.results, self.services,
                        on_call=labels.append)
        assert labels == ["LLM verdicts 1/1 (3 findings)"]

    def test_makes_no_call_with_no_llm(self):
        fake = FakeLlm([])
        review = review_findings(fake, self.results, self.services, no_llm=True)
        assert fake.prompts == []
        assert (review.llm.status, review.llm.reason) == ("skipped", "--no-llm")


class SizedLlm(FakeLlm):
    """A FakeLlm that also has the optional client methods: context, planning, concurrency."""

    def __init__(self, replies, prompt_chars=48_000, context=24576, concurrency=1):
        super().__init__(replies, prompt_chars)
        self.context, self.concurrency, self.planned = context, concurrency, []

    def capacity_tokens(self):
        return self.context

    def plan_context(self, chars):
        self.planned.append(chars)
        return 8192


class TestOllamaTuning:
    results = TestVerdicts.results

    def test_asks_for_the_verdict_and_notes_json_schemas(self):
        fake = FakeLlm([answer_all("confirm"), json.dumps({"notes": []})])
        review_findings(fake, self.results, [service(EC2, 500, True), service("Amazon Kendra", 9)])
        assert fake.formats == [VERDICT_RESPONSE_SCHEMA, NOTES_RESPONSE_SCHEMA]
        verdict = VERDICT_RESPONSE_SCHEMA["properties"]["verdicts"]["items"]["properties"]
        assert verdict["verdict"]["enum"] == ["confirm", "false_positive", "unsure"]

    def test_plans_one_num_ctx_from_the_largest_prompt_before_any_call(self):
        fake = SizedLlm([answer_all("confirm"), json.dumps({"notes": []})])
        review_findings(fake, self.results, [service(EC2, 500, True), service("Amazon Kendra", 9)])
        assert fake.planned == [max(len(p) for p in fake.prompts)]

    def test_runs_verdict_batches_in_parallel_up_to_the_client_concurrency(self):
        many = [result([rec(f"i-{i}", i + 1) for i in range(40)])]
        fake = SizedLlm([answer_all("confirm") for _ in range(4)], 4_800, concurrency=2)
        review = review_findings(fake, many, [service(EC2, 500, True)])
        assert len(fake.prompts) == MAX_VERDICT_BATCHES
        assert len(review.verdicts) == 2 * 4  # four batches of two answered, one ran out
        assert review.llm.status == "partial"

    def test_hints_when_a_short_context_shrank_the_batches(self):
        many = [result([rec(f"i-{i}", i + 1) for i in range(30)])]
        short = SizedLlm([answer_all("confirm") for _ in range(5)], 4_800, context=8192)
        hint = review_findings(short, many, [service(EC2, 500, True)]).context_hint
        assert hint.startswith("LLM: the model's 8192-token context cut verdict batches to 2")
        assert "20 of 30 findings got no verdict" in hint

    def test_hints_when_only_the_batch_limit_left_findings_out(self):
        many = [result([rec(f"i-{i}", i + 1) for i in range(120)])]
        fake = SizedLlm([answer_all("confirm") for _ in range(5)], context=8192)
        hint = review_findings(fake, many, [service(EC2, 500, True)]).context_hint
        assert hint is not None
        assert "20 of 120 findings got no verdict" in hint

    def test_no_hint_for_a_long_context_or_a_full_batch(self):
        long_ = SizedLlm([answer_all("confirm")], 4_800, context=32768)
        assert review_findings(long_, self.results, [service(EC2, 1, True)]).context_hint is None
        full = SizedLlm([answer_all("confirm")], context=8192)
        assert review_findings(full, self.results, [service(EC2, 1, True)]).context_hint is None


class TestNotes:
    services = [
        service("Amazon Kendra", 120), service("AWS Glue", 40),
        service("Amazon Simple Storage Service", 900, True),
    ]

    def test_lists_only_unanalyzed_services_with_spend_and_keeps_notes_for_listed_services(self):
        fake = FakeLlm([
            answer_all("confirm"),
            json.dumps({"notes": [
                {"service": "Amazon Kendra", "why": "Index runs 24/7", "savings": 999},
                {"service": "Amazon Made Up", "why": "not listed"},
                {"service": "Amazon Simple Storage Service", "why": "has an analyzer"},
                {"service": "Amazon Kendra", "why": "duplicate"},
            ]}),
        ])
        review = review_findings(fake, [result([rec("i-1", 5)])], self.services)
        assert "- Amazon Kendra: 120.00 USD" in fake.prompts[1]
        assert "- AWS Glue: 40.00 USD" in fake.prompts[1]
        assert "Amazon Simple Storage Service" not in fake.prompts[1]
        assert [n.model_dump() for n in review.notes] == [
            {"service_name": "Amazon Kendra", "why": "Index runs 24/7", "spend": 120}
        ]

    def test_drops_notes_for_services_cut_from_the_prompt_and_notes_with_dollar_amounts(self):
        big = [service(f"Service {i}", 1000 - i) for i in range(200)]
        fake = FakeLlm([json.dumps({"notes": [
            {"service": "Service 0", "why": "Steady spend, check usage"},
            {"service": "Service 1", "why": "Could save $40 a month"},
            {"service": "Service 199", "why": "Not in the prompt"},
        ]})], 3_000)
        review = review_findings(fake, [], big)
        assert len(fake.prompts[0]) <= 3_000
        assert "Service 199:" not in fake.prompts[0]
        assert [n.service_name for n in review.notes] == ["Service 0"]

    def test_keeps_at_most_20_notes(self):
        lots = [service(f"Service {i}", 30 - i) for i in range(30)]
        fake = FakeLlm([json.dumps({"notes": [
            {"service": s.service_name, "why": "look"} for s in lots
        ]})])
        assert len(review_findings(fake, [], lots).notes) == 20


# ---------------------------------------------------------------- real client, fake HTTP

INVENTORY = Inventory(
    start="2026-10-26", end="2026-11-25", days=30, currency="USD", total_spend=900,
    services=[service(EC2, 800, True), service("Amazon Kendra", 100)],
    by_region=[],
)
RESULTS = [ServiceAnalysisResult(
    service_name=EC2, analyzed=True, resource_count=2, total_monthly_cost=800,
    metrics=ServiceMetrics(), analysis_time=1,
    recommendations=[RightSizingRecommendation(
        resource_id="i-1", resource_type="EC2 Instance", current_configuration="m5.xlarge",
        recommended_configuration="m5.large", estimated_monthly_savings=70, confidence="high",
        reasoning="CPU under 5%", region="eu-west-1", price_source="price-list",
    )],
    waste_detected=[WasteDetectionResult(
        resource_id="vol-1", resource_type="EBS Volume", waste_type="orphaned", severity="low",
        estimated_monthly_cost=4, description="Unattached", recommendation="Delete",
        auto_remediable=False, region="eu-west-1",
    )],
)]


class _Response:
    def __init__(self, body):
        self.ok, self.status_code, self._body = True, 200, body

    def json(self):
        return self._body


def report_with(client, no_llm=False):
    review = review_findings(client, RESULTS, INVENTORY.services, no_llm=no_llm)
    data = build_report(
        account_id="123456789012", regions=["eu-west-1"], inventory=INVENTORY, results=RESULTS,
        review=review, generated=datetime(2026, 11, 25, tzinfo=timezone.utc),
    )
    return review, data


@pytest.fixture
def routes(monkeypatch):
    """Install a handler for every HTTP call; returns the URLs called."""
    calls = []

    def install(handler):
        def call(url, **_):
            calls.append(url)
            return handler(url)

        class Session:
            get = post = staticmethod(call)

            def mount(self, prefix, adapter):
                pass

        monkeypatch.setattr(llm_module.requests, "Session", Session)
        return calls

    return install


class TestFallback:
    def test_shows_unchanged_savings_when_no_model_answers(self, routes):
        def refused(url):
            raise ConnectionError("fetch failed")

        routes(refused)
        absent_review, absent = report_with(LLMClient({}))
        _, baseline = report_with(LLMClient({}), True)
        assert absent_review.llm.status == "skipped"
        assert absent_review.verdicts == {}
        assert absent.savings == baseline.savings
        assert absent.savings.total == 74
        assert [f.id for f in absent.findings] == [f.id for f in baseline.findings]

    def test_no_llm_makes_no_http_call(self, routes):
        calls = routes(lambda url: pytest.fail(f"unexpected call to {url}"))
        review, data = report_with(LLMClient({"OLLAMA_HOST": "http://ollama:11434"}), True)
        assert calls == []
        assert data.savings.total == 74
        assert data.llm.line == "LLM: skipped (--no-llm)"

    def test_shows_unchanged_savings_and_no_labels_when_the_model_returns_non_json(self, routes):
        def handler(url):
            if url.endswith("/api/show"):
                return _Response({})
            return _Response({"message": {"content": "Sure! Both findings look right to me."}})

        calls = routes(handler)
        client = LLMClient({"OLLAMA_HOST": "http://ollama:11434"})
        garbled_review, garbled = report_with(client)
        _, baseline = report_with(client, True)
        # One batch, retried once, no notes call.
        assert len([u for u in calls if u.endswith("/api/chat")]) == 2
        assert (garbled_review.llm.status, garbled_review.llm.reason) == (
            "invalid", "model reply was not JSON"
        )
        assert garbled_review.verdicts == {}
        assert garbled_review.notes == []
        assert garbled.savings == baseline.savings
        assert all(f.verdict is None for f in garbled.findings)

    def test_labels_but_never_re_prices_when_the_model_answers(self, routes):
        def handler(url):
            if url.endswith("/api/show"):
                return _Response({})
            return _Response({"message": {"content": json.dumps({"verdicts": [], "notes": []})}})

        routes(handler)
        client = LLMClient({"OLLAMA_HOST": "http://ollama:11434"})
        answered_review, answered = report_with(client)
        _, baseline = report_with(client, True)
        assert answered_review.llm.status == "ok"
        assert answered.savings == baseline.savings
