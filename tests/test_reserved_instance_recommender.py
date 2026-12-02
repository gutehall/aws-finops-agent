import json

import pytest
from botocore.stub import ANY, Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.aws_pricing_service import clear_price_cache
from aws_finops_agent.services.reserved_instance_recommender import ReservedInstanceRecommender

pytestmark = pytest.mark.usefixtures("aws_env")


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_price_cache()
    yield
    clear_price_cache()


def on_demand(usd_per_hour: str) -> str:
    return json.dumps(
        {"terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": usd_per_hour}}}}}}}
    )


def queue_cpu(cw: Stubber, average: float) -> None:
    datapoints = [{"Average": average}, {"Average": average}]
    cw.add_response("get_metric_statistics", {"Datapoints": datapoints}, {
        "Namespace": "AWS/EC2", "MetricName": "CPUUtilization",
        "Dimensions": [{"Name": "InstanceId", "Value": "i-1"}],
        "StartTime": ANY, "EndTime": ANY, "Period": 3600,
        "Statistics": ["Average", "Minimum", "Maximum"],
    })
    cw.add_response("get_metric_statistics", {"Datapoints": []})


def test_recommends_from_live_offerings_as_price_list():
    ctx = ScanContext(region="us-east-1")
    with (
        Stubber(ctx.cloudwatch()) as cw,
        Stubber(ctx.pricing()) as price,
        Stubber(ctx.ec2()) as ec2,
        scan_scope(ctx),
    ):
        queue_cpu(cw, 90.0)
        price.add_response("get_products", {"PriceList": [on_demand("0.2")]})  # 146/month
        ec2.add_response(
            "describe_reserved_instances_offerings",
            {
                "ReservedInstancesOfferings": [
                    {
                        "ReservedInstancesOfferingId": "o-1",
                        "FixedPrice": 1200.0,
                        "UsagePrice": 0.01,
                        "Duration": 31536000,
                        "OfferingClass": "standard",
                        "OfferingType": "Partial Upfront",
                    },
                    # All Upfront offerings have UsagePrice=0.0 and must NOT be skipped.
                    {
                        "ReservedInstancesOfferingId": "o-2",
                        "FixedPrice": 900.0,
                        "UsagePrice": 0.0,
                        "Duration": 31536000,
                        "OfferingClass": "standard",
                        "OfferingType": "All Upfront",
                    },
                ]
            },
            {
                "InstanceType": "m5.large",
                "ProductDescription": "Linux/UNIX",
                "MaxResults": 100,
            },
        )
        rec = ReservedInstanceRecommender("us-east-1").recommend_reserved_instances(
            "i-1", "m5.large", "us-east-1"
        )

    assert rec is not None
    monthly = 900 / 12
    assert rec.estimated_monthly_cost == monthly
    assert rec.estimated_monthly_savings == 0.2 * 730 - monthly
    assert (rec.recommended_term, rec.recommended_ri_type, rec.recommended_payment_option) == (
        "1yr", "Standard", "all-upfront"
    )
    assert rec.price_source == "price-list"
    assert rec.confidence == "HIGH"
    assert rec.reasoning.startswith("Instance has consistent high utilization (avg 90.0%, min 90.0%). ")


def test_estimates_options_as_legacy_table_when_offerings_fail():
    ctx = ScanContext(region="us-east-1")
    with (
        Stubber(ctx.cloudwatch()) as cw,
        Stubber(ctx.pricing()) as price,
        Stubber(ctx.ec2()) as ec2,
        scan_scope(ctx),
    ):
        queue_cpu(cw, 90.0)
        price.add_response("get_products", {"PriceList": [on_demand("0.2")]})
        ec2.add_client_error("describe_reserved_instances_offerings", "UnauthorizedOperation")
        rec = ReservedInstanceRecommender("us-east-1").recommend_reserved_instances(
            "i-1", "m5.large", "us-east-1"
        )

    assert rec is not None
    # 3yr all-upfront scores 62 * 1.2 = 74.4, above 3yr no-upfront at 55 * 1.2 * 1.1 = 72.6.
    assert (rec.recommended_term, rec.recommended_payment_option) == ("3yr", "all-upfront")
    assert rec.estimated_monthly_cost == pytest.approx(146 * 0.38)
    assert rec.price_source == "legacy-table"


def test_low_utilisation_and_unpriced_instances_get_no_recommendation():
    ctx = ScanContext(region="us-east-1")
    with Stubber(ctx.cloudwatch()) as cw, Stubber(ctx.pricing()) as price, scan_scope(ctx):
        queue_cpu(cw, 10.0)
        assert ReservedInstanceRecommender().recommend_reserved_instances(
            "i-1", "m5.large", "us-east-1"
        ) is None
        queue_cpu(cw, 90.0)
        price.add_response("get_products", {"PriceList": []})
        assert ReservedInstanceRecommender().recommend_reserved_instances(
            "i-1", "x9.huge", "us-east-1"
        ) is None
