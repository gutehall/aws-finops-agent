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


# Changed on purpose: a failed lookup is "Savings Plan data unavailable" (None, so the EC2
# analyzer makes no RI recommendation), not "no coverage"; a plan is no longer "100%
# coverage", only a list of plans that may apply.


def test_access_denied_is_unavailable_with_one_warning_and_no_retry(caplog):
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.savings_plans()) as stub, scan_scope(ctx):
        stub.add_client_error(
            "describe_savings_plans",
            "AccessDeniedException",
            "User is not authorized to perform: savingsplans:DescribeSavingsPlans",
            expected_params={"states": ["active"]},
        )
        service = SavingsPlansService()
        coverage = service.get_coverage_for_instance("m5.large", "eu-west-1")
        # Remembered: a second lookup makes no call.
        assert service.get_coverage_for_instance("m5.large", "eu-west-1") is None
        stub.assert_no_pending_responses()

    assert coverage is None
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    assert "Savings Plan data unavailable (no access)" in warnings[0].getMessage()


def test_a_transient_error_is_unavailable_and_retried():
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
    assert first is None
    assert second == SavingsPlanCoverage(plans=("Compute SP (sp-1)",))


def test_ec2_instance_plan_applies_only_to_its_family_and_region():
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
    assert covered == SavingsPlanCoverage(plans=("EC2Instance SP M5 eu-west-1 (sp-2)",))
    assert covered.covered_by == "EC2Instance SP M5 eu-west-1 (sp-2)"
    assert other_region == SavingsPlanCoverage(plans=())
    assert other_family == SavingsPlanCoverage(plans=())
