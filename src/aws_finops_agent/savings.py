"""Monthly savings totals by kind."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from aws_finops_agent.models import ServiceAnalysisResult


@dataclass
class SavingsTotals:
    # Monthly cost of idle, orphaned, and unused resources.
    waste: float = 0.0
    # Monthly savings from resizing or reconfiguring resources.
    right_sizing: float = 0.0
    # Monthly savings from reservations and Savings Plans. Never added to waste.
    commitment: float = 0.0


def summarize_savings(results: Iterable[ServiceAnalysisResult]) -> SavingsTotals:
    """Sum monthly savings by kind. Commitment purchases stay in their own total."""
    totals = SavingsTotals()
    for result in results:
        for waste in result.waste_detected:
            totals.waste += waste.estimated_monthly_cost
        for rec in result.recommendations:
            if rec.commitment:
                totals.commitment += rec.estimated_monthly_savings
            else:
                totals.right_sizing += rec.estimated_monthly_savings
    return totals
