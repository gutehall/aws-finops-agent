import pytest
from pydantic import ValidationError

from aws_finops_agent.models import WasteDetectionResult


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
