from datetime import UTC, datetime

import pytest
from botocore.stub import Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.discovery import discover_services

pytestmark = pytest.mark.usefixtures("aws_env")

EC2 = "Amazon Elastic Compute Cloud - Compute"
S3 = "Amazon Simple Storage Service"
NEW = "Some New Service"

BASE = {
    "TimePeriod": {"Start": "2026-09-26", "End": "2026-11-25"},
    "Granularity": "MONTHLY",
    "Metrics": ["BlendedCost", "UsageQuantity"],
}
BY_SERVICE = [{"Type": "DIMENSION", "Key": "SERVICE"}]
BY_REGION = [{"Type": "DIMENSION", "Key": "SERVICE"}, {"Type": "DIMENSION", "Key": "REGION"}]


def group(keys, cost, usage="1", usage_unit="N/A"):
    return {
        "Keys": keys,
        "Metrics": {
            "BlendedCost": {"Amount": cost, "Unit": "USD"},
            "UsageQuantity": {"Amount": usage, "Unit": usage_unit},
        },
    }


def page(buckets, next_token=None):
    response = {"ResultsByTime": [{"Groups": [group(*g) for g in b]} for b in buckets]}
    if next_token:
        response["NextPageToken"] = next_token
    return response


def request(group_by, token=None):
    params = {**BASE, "GroupBy": group_by}
    if token:
        params["NextPageToken"] = token
    return params


def test_sums_every_bucket_on_every_page_drops_zero_spend_and_sorts_by_spend():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.cost_explorer()) as ce:
        ce.add_response(
            "get_cost_and_usage",
            page([[([EC2], "10"), ([S3], "4")], [([EC2], "5"), (["Tax"], "0")]], "p2"),
            request(BY_SERVICE),
        )
        ce.add_response(
            "get_cost_and_usage",
            page([[([S3], "20"), ([NEW], "1.5")]]),
            request(BY_SERVICE, "p2"),
        )
        ce.add_response(
            "get_cost_and_usage",
            page([[([S3, "eu-west-1"], "24"), ([EC2, "eu-north-1"], "15")]], "r2"),
            request(BY_REGION),
        )
        ce.add_response(
            "get_cost_and_usage",
            page([[([NEW, ""], "1.5"), (["Tax", "eu-west-1"], "0")]]),
            request(BY_REGION, "r2"),
        )

        inv = discover_services(ctx, 60, datetime(2026, 11, 25, 12, tzinfo=UTC))
        ce.assert_no_pending_responses()

    assert inv.start == "2026-09-26"
    assert inv.end == "2026-11-25"
    assert inv.days == 60
    assert inv.currency == "USD"
    assert [(s.service_name, s.spend) for s in inv.services] == [(S3, 24), (EC2, 15), (NEW, 1.5)]
    assert inv.total_spend == 40.5
    s3 = inv.services[0]
    assert (s3.aws_service_code, s3.has_analyzer, s3.monthly_cost) == ("s3", True, 12)
    assert s3.usage_quantity == 2  # 1 + 1 across the two S3 groups, same unit
    assert (inv.services[2].aws_service_code, inv.services[2].has_analyzer) == ("unknown", False)
    assert [r.model_dump() for r in inv.by_region] == [
        {"service_name": S3, "region": "eu-west-1", "spend": 24},
        {"service_name": EC2, "region": "eu-north-1", "spend": 15},
        {"service_name": NEW, "region": "global", "spend": 1.5},
    ]
    assert ctx.cost_explorer().meta.endpoint_url == "https://ce.us-east-1.amazonaws.com"


def test_does_not_sum_usage_across_different_units():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.cost_explorer()) as ce:
        ce.add_response(
            "get_cost_and_usage",
            {
                "ResultsByTime": [
                    {"Groups": [group([EC2], "10", "5", "Hrs")]},
                    {"Groups": [group([EC2], "4", "9", "GB")]},
                ]
            },
            request(BY_SERVICE),
        )
        ce.add_response("get_cost_and_usage", {"ResultsByTime": []}, request(BY_REGION))
        inv = discover_services(ctx, 60, datetime(2026, 11, 25, 12, tzinfo=UTC))
        ce.assert_no_pending_responses()
    assert len(inv.services) == 1
    assert inv.services[0].spend == 14
    assert inv.services[0].usage_quantity == 0


def test_empty_account_defaults_to_usd():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.cost_explorer()) as ce:
        ce.add_response("get_cost_and_usage", {"ResultsByTime": []})
        ce.add_response("get_cost_and_usage", {"ResultsByTime": []})
        inv = discover_services(ctx)
    assert (inv.services, inv.by_region, inv.total_spend, inv.currency) == ([], [], 0, "USD")
    assert inv.days == 30


@pytest.mark.parametrize("days", [0, -1, 1.5, True])
def test_rejects_a_non_positive_window(days):
    ctx = ScanContext(region="eu-west-1")
    with pytest.raises(ValueError, match="days"):
        discover_services(ctx, days)
