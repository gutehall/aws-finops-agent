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
    """Active Savings Plans that can apply to an instance.

    DescribeSavingsPlans gives no utilization or coverage, so how much of the instance a plan
    covers is unknown: any applicable plan means an RI could double the commitment.
    """

    # Descriptions of the plans that can apply; empty when none can.
    plans: tuple[str, ...]

    @property
    def covered_by(self) -> str:
        return ", ".join(self.plans)


class SavingsPlansService:
    def __init__(self) -> None:
        # Savings Plans is a global service served from us-east-1.
        self._client = global_client("savingsplans")
        # Loaded lazily; None means not fetched yet, or the last fetch failed.
        self._cached_plans: list[dict[str, Any]] | None = None
        # Set on AccessDenied: a permanent failure, not retried for every instance.
        self._denied = False
        self._lock = threading.Lock()

    def get_coverage_for_instance(
        self, instance_type: str, region: str
    ) -> SavingsPlanCoverage | None:
        """The active plans that can apply to an instance type in a region, or None when the
        Savings Plans could not be read (unknown, not "no plans").

        - Compute SP: can apply to any EC2 instance (and to Fargate and Lambda).
        - EC2Instance SP: applies to its instance family in its region.
        - SageMaker SP: never applies to EC2.
        """
        plans = self._get_active_plans()
        if plans is None:
            return None
        instance_family = instance_type.split(".")[0]  # e.g. 'm5' from 'm5.xlarge'
        covering_plans: list[str] = []

        for plan in plans:
            plan_type = plan.get("savingsPlanType")
            plan_id = plan.get("savingsPlanId")
            plan_id = "unknown" if plan_id is None else plan_id
            if plan_type == "Compute":
                covering_plans.append(f"Compute SP ({plan_id})")
            elif plan_type == "EC2Instance":
                plan_family = plan.get("ec2InstanceFamily")
                plan_family = "" if plan_family is None else plan_family
                plan_region = plan.get("region")
                plan_region = "" if plan_region is None else plan_region
                if plan_family.lower() == instance_family.lower() and plan_region == region:
                    covering_plans.append(f"EC2Instance SP {plan_family} {plan_region} ({plan_id})")

        return SavingsPlanCoverage(plans=tuple(covering_plans))

    def _get_active_plans(self) -> list[dict[str, Any]] | None:
        with self._lock:
            if self._cached_plans is not None or self._denied:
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
                # Unknown plans are not "no plans": callers make no RI recommendation. Access
                # denied is remembered; any other failure is retried on the next lookup.
                self._denied = _is_access_denied(error)
                logger.warning(
                    "[SavingsPlansService] Savings Plan data unavailable%s: %r",
                    " (no access)" if _is_access_denied(error) else "",
                    error,
                )
                return None
            return self._cached_plans


def _is_access_denied(error: BaseException) -> bool:
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code")
    else:
        code = getattr(error, "name", None)
    return code in _ACCESS_DENIED_CODES
