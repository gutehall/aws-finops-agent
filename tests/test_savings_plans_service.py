import logging

import pytest
from botocore.stub import Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.savings_plans_service import (
    SavingsPlanCoverage,
    SavingsPlansService,
)

pytestmark = pytest.mark.usefixtures("aws_env")


def test_treats_access_denied_as_no_coverage_without_warning(caplog):
    ctx = ScanContext(region="eu-west-1")
    caplog.set_level(logging.INFO)
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_client_error(
            "describe_savings_plans",
            "AccessDeniedException",
            "User is not authorized to perform: savingsplans:DescribeSavingsPlans",
            expected_params={"states": ["active"]},
        )
        service = SavingsPlansService()
        coverage = service.get_coverage_for_instance("m5.large", "eu-west-1")
        # Cached: a second lookup makes no call.
        service.get_coverage_for_instance("m5.large", "eu-west-1")
        stub.assert_no_pending_responses()

    assert coverage == SavingsPlanCoverage(coverage_percent=0, covered_by="")
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_warns_on_other_errors_and_assumes_no_coverage(caplog):
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_client_error("describe_savings_plans", "ThrottlingException")
        coverage = SavingsPlansService().get_coverage_for_instance("m5.large", "eu-west-1")
    assert coverage == SavingsPlanCoverage(coverage_percent=0, covered_by="")
    assert [r.levelno for r in caplog.records] == [logging.WARNING]


def test_a_transient_error_does_not_empty_the_cache_for_later_lookups():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_client_error("describe_savings_plans", "ThrottlingException")
        stub.add_response("describe_savings_plans", {
            "savingsPlans": [{"savingsPlanId": "sp-1", "savingsPlanType": "Compute"}],
        })
        service = SavingsPlansService()
        first = service.get_coverage_for_instance("m5.large", "eu-west-1")
        second = service.get_coverage_for_instance("m5.large", "eu-west-1")
        stub.assert_no_pending_responses()
    assert first.coverage_percent == 0
    assert second == SavingsPlanCoverage(coverage_percent=100, covered_by="Compute SP (sp-1)")


def test_reports_coverage_from_a_matching_compute_plan():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_response(
            "describe_savings_plans",
            {"savingsPlans": [{"savingsPlanType": "Compute", "savingsPlanId": "sp-1"}]},
        )
        coverage = SavingsPlansService().get_coverage_for_instance("m5.large", "eu-west-1")
    assert coverage == SavingsPlanCoverage(coverage_percent=100, covered_by="Compute SP (sp-1)")


def test_ec2_instance_plan_covers_only_its_family_and_region():
    ctx = ScanContext(region="eu-west-1")
    plans = {
        "savingsPlans": [
            {
                "savingsPlanType": "EC2Instance",
                "savingsPlanId": "sp-2",
                "ec2InstanceFamily": "M5",
                "region": "eu-west-1",
            },
            {"savingsPlanType": "SageMaker", "savingsPlanId": "sp-3"},
        ]
    }
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_response("describe_savings_plans", plans)
        service = SavingsPlansService()
        covered = service.get_coverage_for_instance("m5.xlarge", "eu-west-1")
        other_region = service.get_coverage_for_instance("m5.xlarge", "eu-north-1")
        other_family = service.get_coverage_for_instance("c5.xlarge", "eu-west-1")
    assert covered == SavingsPlanCoverage(100, "EC2Instance SP M5 eu-west-1 (sp-2)")
    assert other_region == SavingsPlanCoverage(0, "")
    assert other_family == SavingsPlanCoverage(0, "")
