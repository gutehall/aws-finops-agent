from datetime import datetime, timezone

import pytest
from botocore.stub import Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.data_transfer_optimization_service import (
    DataTransferOptimizationService,
    categorize_usage_type,
    last_month_time_period,
)

pytestmark = pytest.mark.usefixtures("aws_env")


def group(keys: list[str], amount: str) -> dict:
    return {"Keys": keys, "Metrics": {"UnblendedCost": {"Amount": amount, "Unit": "USD"}}}


def test_last_month_wraps_the_year():
    assert last_month_time_period(datetime(2026, 1, 15, tzinfo=timezone.utc)) == {
        "start": "2025-12-01",
        "end": "2026-01-01",
    }
    assert last_month_time_period(datetime(2026, 12, 2, tzinfo=timezone.utc)) == {
        "start": "2026-11-01",
        "end": "2026-12-01",
    }


def test_categories():
    assert categorize_usage_type("EC2: Data Transfer - Region to Region (Out)") == "crossRegion"
    assert categorize_usage_type("EC2: Data Transfer - Inter AZ") == "other"
    assert categorize_usage_type("Inter-AZ transfer") == "interAZ"
    assert categorize_usage_type("S3: Data Transfer - Internet (Out)") == "s3Egress"
    assert categorize_usage_type("NAT Gateway bytes") == "nat"


def test_breakdown_aggregates_usage_type_groups_and_regions():
    ctx = ScanContext(region="eu-west-1")
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    period = {"Start": "2026-11-01", "End": "2026-12-01"}
    with Stubber(ctx.cost_explorer()) as ce, scan_scope(ctx):
        ce.add_response(
            "get_cost_and_usage",
            {
                "ResultsByTime": [
                    {
                        "Groups": [
                            group(["EC2: Data Transfer - Region to Region (Out)"], "10.5"),
                            group(["Inter-AZ transfer"], "4"),
                            group(["EC2: Running Hours"], "100"),
                            group(["S3: Data Transfer - Internet (Out)"], "0"),
                        ]
                    }
                ]
            },
            {
                "TimePeriod": period,
                "Granularity": "MONTHLY",
                "Metrics": ["UnblendedCost"],
                "GroupBy": [{"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"}],
            },
        )
        ce.add_response(
            "get_cost_and_usage",
            {
                "ResultsByTime": [
                    {
                        "Groups": [
                            group(["eu-west-1", "EC2: Data Transfer - Region to Region (Out)"], "10.5"),
                            group(["eu-west-1", "EC2: Running Hours"], "100"),
                        ]
                    }
                ]
            },
        )
        response = DataTransferOptimizationService().get_data_transfer_cost_breakdown(now=now)

    b = response.breakdown
    assert response.account_id == "current"
    assert response.time_period == {"start": "2026-11-01", "end": "2026-12-01"}
    assert (b.cross_region_cost, b.inter_az_cost, b.total) == (10.5, 4.0, 14.5)
    assert b.by_usage_type_group == {
        "EC2: Data Transfer - Region to Region (Out)": 10.5,
        "Inter-AZ transfer": 4.0,
    }
    assert b.by_region == {"eu-west-1": 10.5}
