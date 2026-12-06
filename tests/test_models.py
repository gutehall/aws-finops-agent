import pytest
from pydantic import ValidationError

from aws_finops_agent.models import (
    OptimizationRecommendation,
    ReportFinding,
    RightSizingRecommendation,
    WasteDetectionResult,
)


def test_accepts_camel_case_and_dumps_it_back():
    raw = {
        "resourceId": "vol-1", "resourceType": "EBS Volume", "wasteType": "orphaned",
        "severity": "medium", "estimatedMonthlyCost": 4, "description": "", "recommendation": "",
        "autoRemediable": False, "priceSource": "price-list",
    }
    waste = WasteDetectionResult.model_validate(raw)
    assert waste.waste_type == "orphaned" and waste.price_source == "price-list"
    assert waste.model_dump(by_alias=True, exclude_none=True) == raw


def test_rejects_values_outside_the_string_unions():
    with pytest.raises(ValidationError):
        WasteDetectionResult(
            resource_id="vol-1", resource_type="EBS Volume", waste_type="forgotten",
            severity="medium", estimated_monthly_cost=4, description="", recommendation="",
            auto_remediable=False,
        )


@pytest.mark.parametrize("grade", ["priced", "rate", "share", None])
def test_findings_accept_each_evidence_grade(grade):
    extra = {} if grade is None else {"evidence": grade}
    rec = OptimizationRecommendation(
        resource_id="r", resource_type="EC2", current_configuration={},
        recommended_configuration={}, estimated_monthly_savings=1, confidence="high",
        action_type="RESIZE", reasoning="", auto_executable=False, tags={}, **extra,
    )
    waste = WasteDetectionResult(
        resource_id="w", resource_type="x", waste_type="idle", severity="low",
        estimated_monthly_cost=1, description="", recommendation="", auto_remediable=False, **extra,
    )
    right = RightSizingRecommendation(
        resource_id="r", resource_type="x", current_configuration="",
        recommended_configuration="", estimated_monthly_savings=1, confidence="low",
        reasoning="", **extra,
    )
    finding = ReportFinding(
        id="f", kind="waste", commitment=False, priority="low", service_name="s",
        resource_id="r", resource_type="x", monthly_savings=1, reasoning="", **extra,
    )
    assert {rec.evidence, waste.evidence, right.evidence, finding.evidence} == {grade}
