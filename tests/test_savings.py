from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.savings import SavingsTotals, summarize_savings


def rec(savings, commitment=None):
    return RightSizingRecommendation(
        resource_id="i-1", resource_type="EC2 Instance", current_configuration="m5.xlarge",
        recommended_configuration="m5.large", estimated_monthly_savings=savings, confidence="high",
        reasoning="", commitment=commitment,
    )


def waste(cost):
    return WasteDetectionResult(
        resource_id="vol-1", resource_type="EBS Volume", waste_type="orphaned", severity="medium",
        estimated_monthly_cost=cost, description="", recommendation="", auto_remediable=False,
    )


def result(recommendations, waste_detected):
    return ServiceAnalysisResult(
        service_name="EC2", analyzed=True, resource_count=1, total_monthly_cost=0,
        recommendations=recommendations, waste_detected=waste_detected, metrics=ServiceMetrics(),
        analysis_time=0,
    )


def test_keeps_commitment_savings_out_of_waste_and_right_sizing():
    assert summarize_savings(
        [result([rec(10), rec(40, True)], [waste(5)]), result([rec(2)], [waste(1)])]
    ) == SavingsTotals(waste=6, right_sizing=12, commitment=40)
