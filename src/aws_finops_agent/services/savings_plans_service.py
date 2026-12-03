"""Savings Plans Service.

Fetches the active AWS Savings Plans and works out coverage for EC2 instances. The EC2
analyzer uses it to avoid recommending Reserved Instances for workloads a Savings Plan
already covers.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from aws_finops_agent.aws.scan_scope import global_client

logger = logging.getLogger(__name__)

_ACCESS_DENIED_CODES = frozenset({"AccessDeniedException", "AccessDenied", "UnauthorizedOperation"})


@dataclass(frozen=True)
class SavingsPlanCoverage:
    # 0-100: percent of on-demand cost covered by active Savings Plans.
    coverage_percent: float
    # Description of the covering plan(s); empty when uncovered.
    covered_by: str


class SavingsPlansService:
    def __init__(self) -> None:
        # Savings Plans is a global service served from us-east-1.
        self._client = global_client("savingsplans")
        # Loaded lazily; None means not fetched yet.
        self._cached_plans: list[dict[str, Any]] | None = None
        self._lock = threading.Lock()

    def get_coverage_for_instance(self, instance_type: str, region: str) -> SavingsPlanCoverage:
        """Coverage for an instance type in a region.

        - Compute SP: covers all EC2 regardless of family or region: 100%.
        - EC2Instance SP: covers instances of the matching family AND region: 100%.
        - No matching plan: 0%.

        A conservative estimate from plan existence; partial commitment utilisation is not
        modelled.
        """
        plans = self._get_active_plans()
        instance_family = instance_type.split(".")[0]  # e.g. 'm5' from 'm5.xlarge'
        covering_plans: list[str] = []

        for plan in plans:
            plan_type = plan.get("savingsPlanType")
            plan_id = plan.get("savingsPlanId")
            plan_id = "unknown" if plan_id is None else plan_id
            if plan_type == "Compute":
                # Compute SP covers all EC2 (and Fargate/Lambda) unconditionally.
                covering_plans.append(f"Compute SP ({plan_id})")
            elif plan_type == "EC2Instance":
                # EC2Instance SP covers one family in one region.
                plan_family = plan.get("ec2InstanceFamily")
                plan_family = "" if plan_family is None else plan_family
                plan_region = plan.get("region")
                plan_region = "" if plan_region is None else plan_region
                if plan_family.lower() == instance_family.lower() and plan_region == region:
                    covering_plans.append(f"EC2Instance SP {plan_family} {plan_region} ({plan_id})")
            # SageMaker SP does not cover EC2: skip.

        if not covering_plans:
            return SavingsPlanCoverage(coverage_percent=0, covered_by="")
        return SavingsPlanCoverage(coverage_percent=100, covered_by=", ".join(covering_plans))

    def _get_active_plans(self) -> list[dict[str, Any]]:
        with self._lock:
            if self._cached_plans is not None:
                return self._cached_plans
            try:
                plans: list[dict[str, Any]] = []
                next_token: str | None = None
                while True:
                    params: dict[str, Any] = {"states": ["active"]}
                    if next_token:
                        params["nextToken"] = next_token
                    response = self._client.describe_savings_plans(**params)
                    plans.extend(response.get("savingsPlans") or [])
                    next_token = response.get("nextToken")
                    if not next_token:
                        break
                self._cached_plans = plans
                logger.info(
                    "[SavingsPlansService] Found %d active Savings Plan(s)",
                    len(self._cached_plans),
                )
            except Exception as error:
                # Without savingsplans:DescribeSavingsPlans the account simply shows no coverage.
                if _is_access_denied(error):
                    logger.info(
                        "[SavingsPlansService] No access to Savings Plans — assuming no coverage"
                    )
                    self._cached_plans = []
                    return self._cached_plans
                # Any other failure may be transient: assume no coverage for this call only,
                # and leave the cache empty so the next call tries again.
                logger.warning(
                    "[SavingsPlansService] Could not fetch Savings Plans — assuming no "
                    "coverage: %r",
                    error,
                )
                return []
            return self._cached_plans


def _is_access_denied(error: BaseException) -> bool:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code")
    else:
        code = getattr(error, "name", None)
    return code in _ACCESS_DENIED_CODES
