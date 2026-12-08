import logging

from botocore.exceptions import ClientError
from botocore.stub import Stubber

from aws_finops_agent.analyzers.function_adapter import FunctionBasedAnalyzerAdapter, error_message
from aws_finops_agent.analyzers.lambda_analyzer import analyze_lambda_functions
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.models import OptimizationRecommendation


def opt(resource_id, action, savings=5.0, confidence="HIGH", reasoning="why", **extra):
    return OptimizationRecommendation(
        resource_id=resource_id, resource_type="RDS", current_configuration={"size": "db.m5.large"},
        recommended_configuration={"size": "db.m5.médium"}, estimated_monthly_savings=savings,
        confidence=confidence, action_type=action, reasoning=reasoning, auto_executable=False,
        tags={}, **extra,
    )


def test_splits_actions_into_right_sizing_and_waste():
    recs = [
        opt("resize", "RESIZE", price_source="price-list"),
        opt("modify", "MODIFY", confidence="LOW", reasoning=""),
        opt("gone", "TERMINATE", savings=3, confidence="MEDIUM", reasoning=""),
        opt("sched", "SCHEDULE", savings=float("nan")),
        opt("timeout", "REDUCE_TIMEOUT", savings=0),
    ]
    out = FunctionBasedAnalyzerAdapter("RDS", lambda: recs).analyze()
    # Dropped actions (SCHEDULE, a REDUCE_TIMEOUT that saves nothing) are not counted.
    assert (out.service_name, out.analyzed, out.resource_count) == ("RDS", True, 3)
    assert out.total_monthly_cost == 0.0  # Function analyzers report savings, not total service spend
    assert [(r.resource_id, r.confidence, r.price_source) for r in out.recommendations] == [
        ("resize", "high", "price-list"), ("modify", "low", None),
    ]
    assert out.recommendations[0].current_configuration == '{"size":"db.m5.large"}'
    assert out.recommendations[0].recommended_configuration == '{"size":"db.m5.médium"}'
    assert out.recommendations[1].reasoning == ""
    [waste] = out.waste_detected
    assert (waste.resource_id, waste.waste_type, waste.severity, waste.estimated_monthly_cost) == (
        "gone", "unused", "medium", 3,
    )
    assert waste.description == "Resource appears to be unused"
    assert waste.recommendation == "Consider terminating this resource"


def test_scale_and_memory_actions_become_right_sizing():
    recs = [
        opt("nodes", "SCALE", savings=1500), opt("fn", "OPTIMIZE_MEMORY", savings=2),
        opt("slow", "REDUCE_TIMEOUT", savings=1),
    ]
    out = FunctionBasedAnalyzerAdapter("Redshift", lambda: recs).analyze()
    assert [(r.resource_id, r.estimated_monthly_savings) for r in out.recommendations] == [
        ("nodes", 1500), ("fn", 2), ("slow", 1),
    ]
    assert out.resource_count == 3


def test_a_failing_function_gives_a_failed_result_with_the_aws_message(caplog):
    def denied():
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "User is not authorized"}}, "Describe"
        )

    adapter = FunctionBasedAnalyzerAdapter("RDS", denied)
    with caplog.at_level(logging.ERROR, logger="aws_finops_agent"):
        out = adapter.analyze()
    assert (out.analyzed, out.error, out.total_monthly_cost) == (False, "User is not authorized", 0)
    assert "Error analyzing RDS" in caplog.text
    assert adapter.detect_waste() == []
    assert adapter.get_right_sizing_recommendations() == []


def test_a_function_analyzer_whose_listing_fails_is_not_reported_as_analyzed(aws_env):
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.regional_client("lambda")) as stub, scan_scope(ctx):
        stub.add_client_error("list_functions", "AccessDenied", "User is not authorized")
        out = FunctionBasedAnalyzerAdapter("Lambda", analyze_lambda_functions).analyze(ctx)
        stub.assert_no_pending_responses()
    assert (out.analyzed, out.error) == (False, "User is not authorized")
    assert (out.recommendations, out.waste_detected) == ([], [])


def test_error_message_falls_back_to_str():
    assert error_message(RuntimeError("boom")) == "boom"
    assert error_message(ClientError({"Error": {"Code": "X"}}, "Op")).startswith("An error occurred")


def test_stringify_prints_whole_floats_like_js():
    from aws_finops_agent.analyzers.function_adapter import _stringify

    assert _stringify({"memory": 14.0, "ratio": 0.5, "note": None}) == (
        '{"memory":14,"ratio":0.5,"note":null}'
    )


def test_keeps_the_evidence_grade_on_waste_and_right_sizing():
    recs = [
        opt("resize", "RESIZE", evidence="share"),
        opt("gone", "TERMINATE", evidence="rate"),
        opt("ungraded", "MODIFY"),
    ]
    out = FunctionBasedAnalyzerAdapter("RDS", lambda: recs).analyze()
    assert [(r.resource_id, r.evidence) for r in out.recommendations] == [
        ("resize", "share"), ("ungraded", None),
    ]
    assert [(w.resource_id, w.evidence) for w in out.waste_detected] == [("gone", "rate")]
