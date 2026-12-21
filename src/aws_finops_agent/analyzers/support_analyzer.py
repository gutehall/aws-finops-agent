"""AWS Support Plan Analyzer.

Analyzes the AWS Support plan in use, calculates actual monthly spend via Cost Explorer,
simulates downgrade costs, checks utilization (cases opened, Trusted Advisor usage, severity
levels), and generates a concrete recommendation when a downgrade is viable.
"""

from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import global_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.services.data_transfer_optimization_service import last_month_time_period
from aws_finops_agent.utils.js_number import parse_float, to_fixed, to_locale_string

logger = logging.getLogger(__name__)

# Support API is a global service — must use us-east-1
support_client = global_client("support")
ce_client = global_client("ce")

SupportPlan = Literal[
    "ENTERPRISE", "ENTERPRISE_ON_RAMP", "BUSINESS", "DEVELOPER", "BASIC", "UNKNOWN"
]

# Cost Explorer service names for each support tier
SUPPORT_PLAN_CE_NAMES: dict[str, SupportPlan] = {
    "AWS Support (Enterprise)": "ENTERPRISE",
    "AWS Support (Enterprise On-Ramp)": "ENTERPRISE_ON_RAMP",
    "AWS Support (Business)": "BUSINESS",
    "AWS Support (Developer)": "DEVELOPER",
    "AWS Support (Basic)": "BASIC",
}

# Business plan tiered rates against total monthly AWS bill
BUSINESS_TIERS: list[dict[str, float]] = [
    {"threshold": 10_000, "rate": 0.10},
    {"threshold": 80_000, "rate": 0.07},
    {"threshold": 250_000, "rate": 0.05},
    {"threshold": math.inf, "rate": 0.03},
]
BUSINESS_MIN = 100
DEVELOPER_MIN = 29
DEVELOPER_RATE = 0.03
ENTERPRISE_ON_RAMP_MIN = 5_500
ENTERPRISE_MIN = 15_000

# Only generate recommendations when monthly support spend is material.
# The TypeScript threshold config has no override source, so its default always applies.
MIN_ACTIONABLE_COST = 100

_PLAN_RANKS: dict[SupportPlan, int] = {
    "ENTERPRISE": 4, "ENTERPRISE_ON_RAMP": 3, "BUSINESS": 2, "DEVELOPER": 1, "BASIC": 0,
    "UNKNOWN": -1,
}

# `toLocaleString('default', { month: 'long', year: 'numeric' })` in an English locale.
_MONTH_NAMES = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
]


@dataclass
class SupportCostData:
    plan: SupportPlan
    monthly_support_cost: float
    total_aws_bill: float
    period_label: str


@dataclass
class SupportUtilization:
    # None when that lookup failed: unknown, not zero.
    severity_level_count: int | None  # 3 = Developer, 5 = Business/Enterprise
    trusted_advisor_check_count: int | None  # ~7 = Basic, 115+ = Business/Enterprise
    cases_last_90_days: int
    high_severity_cases_last_90_days: int  # urgent or critical


def _calculate_business_cost(total_bill: float) -> float:
    """Calculate Business-tier cost for a given total AWS monthly bill."""
    cost: float = 0
    remaining = total_bill
    prev: float = 0
    for tier in BUSINESS_TIERS:
        band = min(remaining, tier["threshold"] - prev)
        if band <= 0:
            break
        cost += band * tier["rate"]
        remaining -= band
        prev = tier["threshold"]
        if remaining <= 0:
            break
    return max(BUSINESS_MIN, cost)


def _calculate_developer_cost(total_bill: float) -> float:
    """Calculate Developer-tier cost for a given total AWS monthly bill."""
    return max(DEVELOPER_MIN, total_bill * DEVELOPER_RATE)


def _last_month_range(now: datetime | None = None) -> tuple[str, str, str]:
    """Last full calendar month in UTC as (start, end, label); `end` is exclusive.

    Built from UTC dates: local midnights printed as UTC dates shifted the month by a day
    in any timezone ahead of UTC.
    """
    period = last_month_time_period(now)
    start = datetime.fromisoformat(period["start"])
    label = f"{_MONTH_NAMES[start.month - 1]} {start.year}"
    return period["start"], period["end"], label


def _amount(group: dict[str, Any]) -> float:
    amount = ((group.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount")
    return parse_float("0" if amount is None else amount)


def _get_support_cost_data() -> SupportCostData:
    """Query Cost Explorer for actual support spend and total AWS bill last month."""
    start, end, label = _last_month_range()
    # Query all support line items and total bill in one call using GROUP BY
    response = ce_client.get_cost_and_usage(
        TimePeriod={"Start": start, "End": end},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
    )
    results_by_time = response.get("ResultsByTime") or []
    results = (results_by_time[0].get("Groups") if results_by_time else None) or []

    monthly_support_cost: float = 0
    detected_plan: SupportPlan = "UNKNOWN"

    for group in results:
        keys = group.get("Keys") or []
        service_name = keys[0] if keys and keys[0] is not None else ""
        cost = _amount(group)
        plan = SUPPORT_PLAN_CE_NAMES.get(service_name)
        if plan and cost > 0:
            monthly_support_cost += cost
            # Use highest plan found (Enterprise > Enterprise On-Ramp > Business > Developer)
            if detected_plan == "UNKNOWN" or _PLAN_RANKS[plan] > _PLAN_RANKS[detected_plan]:
                detected_plan = plan

    # Sum all services for total bill
    total_aws_bill: float = 0
    for group in results:
        total_aws_bill += _amount(group)

    logger.info(
        "Support cost data retrieved %s",
        {
            "plan": detected_plan,
            "monthlySupportCost": to_fixed(monthly_support_cost, 2),
            "totalAWSBill": to_fixed(total_aws_bill, 2),
            "period": label,
        },
    )
    return SupportCostData(detected_plan, monthly_support_cost, total_aws_bill, label)


def _get_support_utilization() -> SupportUtilization | None:
    """Check Support API to assess plan utilization.

    Returns None when the cases cannot be read (Basic plan, no permission or an outage): the
    usage is then unknown, not zero.
    """

    severity_level_count: int | None = None
    try:
        severity = support_client.describe_severity_levels(language="en")
        severity_level_count = len(severity.get("severityLevels") or [])
    except Exception as error:
        logger.warning("Support severity levels lookup failed: %r", error)
    trusted_advisor_check_count: int | None = None
    try:
        checks = support_client.describe_trusted_advisor_checks(language="en")
        trusted_advisor_check_count = len(checks.get("checks") or [])
    except Exception as error:
        logger.warning("Support Trusted Advisor checks lookup failed: %r", error)

    # Fetch every case from the last 90 days
    ninety_days_ago = datetime.fromtimestamp(
        time.time() - 90 * 24 * 60 * 60, tz=timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    cases: list[dict[str, Any]] = []
    try:
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {
                "includeResolvedCases": True, "afterTime": ninety_days_ago, "maxResults": 100,
            }
            if next_token:
                params["nextToken"] = next_token
            response = support_client.describe_cases(**params)
            cases.extend(response.get("cases") or [])
            next_token = response.get("nextToken")
            if not next_token:
                break
    except Exception as error:
        logger.warning("Could not retrieve support cases %s", {"error": error})
        return None

    high_severity_codes = {"urgent", "critical"}
    high_severity_cases = len(
        [c for c in cases if (c.get("severityCode") or "").lower() in high_severity_codes]
    )

    logger.info(
        "Support utilization retrieved %s",
        {
            "severityLevelCount": severity_level_count,
            "trustedAdvisorCheckCount": trusted_advisor_check_count,
            "casesLast90Days": len(cases),
            "highSeverityCasesLast90Days": high_severity_cases,
        },
    )
    return SupportUtilization(
        severity_level_count=severity_level_count,
        trusted_advisor_check_count=trusted_advisor_check_count,
        cases_last_90_days=len(cases),
        high_severity_cases_last_90_days=high_severity_cases,
    )


def _is_plan_well_utilized(utilization: SupportUtilization, plan: SupportPlan) -> bool:
    """True if utilization justifies the current plan tier."""
    # Any urgent/critical cases in last 90 days = plan is justified
    if utilization.high_severity_cases_last_90_days > 0:
        return True
    # Business/Enterprise with active case volume = justified
    if utilization.cases_last_90_days >= 5:
        return True
    # Enterprise with moderate TA usage = give benefit of doubt
    return plan in ("ENTERPRISE", "ENTERPRISE_ON_RAMP") and utilization.cases_last_90_days >= 2


def analyze_support() -> list[OptimizationRecommendation]:
    logger.info("Starting Support plan analysis")
    cost_data = _get_support_cost_data()
    utilization = _get_support_utilization()

    plan = cost_data.plan
    if plan in ("UNKNOWN", "BASIC"):
        logger.info("No paid Support plan detected — no recommendations to generate")
        return []

    if cost_data.monthly_support_cost < MIN_ACTIONABLE_COST:
        logger.info(
            "Support spend below actionable threshold %s",
            {"monthlySupportCost": cost_data.monthly_support_cost},
        )
        return []

    recommendations: list[OptimizationRecommendation] = []

    if utilization is None:
        # Paid plans always have Support API access: None is a permission error or outage.
        logger.info("Support usage unknown — no downgrade recommendation")
        return []
    if _is_plan_well_utilized(utilization, plan):
        logger.info("Support plan appears well-utilized — no downgrade recommendation")
        return []

    # Generate downgrade recommendation based on current plan
    downgrade_rec = _build_downgrade_recommendation(
        plan,
        cost_data.monthly_support_cost,
        cost_data.total_aws_bill,
        cost_data.period_label,
        utilization,
    )
    if downgrade_rec:
        recommendations.append(downgrade_rec)

    logger.info("Support analysis complete %s", {"recommendations": len(recommendations)})
    return recommendations


def _build_downgrade_recommendation(
    plan: SupportPlan,
    current_cost: float,
    total_aws_bill: float,
    period_label: str,
    utilization: SupportUtilization | None,
) -> OptimizationRecommendation | None:
    ta_checks = utilization.trusted_advisor_check_count if utilization else None
    utilization_summary = (
        f"{utilization.cases_last_90_days} cases in last 90 days, "
        f"{utilization.high_severity_cases_last_90_days} high-severity, "
        + (
            f"{ta_checks} Trusted Advisor checks accessible"
            if ta_checks is not None
            else "Trusted Advisor checks unknown"
        )
        if utilization
        else "utilization data unavailable"
    )
    # Support is billed as a share of the other charges, so the support line is left out.
    bill_without_support = max(0.0, total_aws_bill - current_cost)
    cases: int | str = utilization.cases_last_90_days if utilization else "unknown"

    if plan in ("ENTERPRISE", "ENTERPRISE_ON_RAMP"):
        business_cost = _calculate_business_cost(bill_without_support)
        savings = current_cost - business_cost
        if savings <= 0:
            return None

        tier_label = "Enterprise" if plan == "ENTERPRISE" else "Enterprise On-Ramp"
        plan_min = ENTERPRISE_MIN if plan == "ENTERPRISE" else ENTERPRISE_ON_RAMP_MIN

        return OptimizationRecommendation(
            resource_id="AWS-Support-Plan",
            resource_type="SUPPORT",
            action_type="MODIFY",
            estimated_monthly_savings=savings,
            confidence="MEDIUM",
            reasoning=(
                f"{tier_label} Support is costing ~${to_fixed(current_cost, 0)}/month "
                f"(min ${to_locale_string(plan_min)}/month, period: {period_label}). "
                f"Business Support would cost ~${to_fixed(business_cost, 0)}/month based on "
                f"your ${to_fixed(bill_without_support, 0)} AWS bill without support — saving "
                f"~${to_fixed(savings, 0)}/month. "
                f"Utilization: {utilization_summary}. "
                "Downgrade if you do not require TAM/Concierge, <15-min critical response, "
                "or proactive review services. Contract minimums and commitments of an "
                "Enterprise agreement still apply until its term ends; a console downgrade does "
                "not cancel them."
            ),
            auto_executable=False,
            current_configuration={
                "plan": tier_label,
                "monthlyCost": to_fixed(current_cost, 2),
                "totalAWSBill": to_fixed(total_aws_bill, 2),
                "period": period_label,
                "casesLast90Days": cases,
                "highSeverityCases": (
                    utilization.high_severity_cases_last_90_days if utilization else "unknown"
                ),
            },
            recommended_configuration={
                "plan": "Business",
                "estimatedMonthlyCost": to_fixed(business_cost, 2),
                "action": "Downgrade to Business Support via AWS Console → Support → Support plans",
            },
            tags={},
        )

    if plan == "BUSINESS":
        developer_cost = _calculate_developer_cost(bill_without_support)
        savings = current_cost - developer_cost
        if savings <= 0:
            return None

        return OptimizationRecommendation(
            resource_id="AWS-Support-Plan",
            resource_type="SUPPORT",
            action_type="MODIFY",
            estimated_monthly_savings=savings,
            confidence="LOW",
            reasoning=(
                f"Business Support is costing ~${to_fixed(current_cost, 0)}/month "
                f"(period: {period_label}, AWS bill without support: "
                f"${to_fixed(bill_without_support, 0)}). "
                f"Developer Support would cost ~${to_fixed(developer_cost, 0)}/month — "
                f"saving ~${to_fixed(savings, 0)}/month. "
                f"Utilization: {utilization_summary}. "
                "Consider Developer if you have no production workloads requiring 24/7 support "
                "or full Trusted Advisor access."
            ),
            auto_executable=False,
            current_configuration={
                "plan": "Business",
                "monthlyCost": to_fixed(current_cost, 2),
                "totalAWSBill": to_fixed(total_aws_bill, 2),
                "period": period_label,
                "casesLast90Days": cases,
                "trustedAdvisorChecks": ta_checks if ta_checks is not None else "unknown",
            },
            recommended_configuration={
                "plan": "Developer",
                "estimatedMonthlyCost": to_fixed(developer_cost, 2),
                "action": "Downgrade to Developer Support via AWS Console → Support → Support plans",
                "caveat": (
                    "Developer plan limits response time to 12h (business hours) for system "
                    "impaired"
                ),
            },
            tags={},
        )

    return None
