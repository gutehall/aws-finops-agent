"""Security Hub Analyzer.

Security Hub (CSPM) bills each security check, per account and region. A standard that a
newer version of the same standard supersedes (CIS 1.2.0 next to CIS 3.0.0) runs checks the
newer one already covers: disabling it saves the checks only it runs. Member associations
that are no longer active are listed for cleanup.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from botocore.exceptions import ClientError

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

securityhub_client = regional_client("securityhub")

# First pricing tier: $0.0010 per security check (first 100,000 checks per account, region
# and month). https://aws.amazon.com/security-hub/pricing/
PRICE_PER_CHECK = 0.0010
# An active control finding is one control on one resource. Periodic controls are evaluated
# about once a day; change-triggered ones less often. Assume daily checks.
CHECKS_PER_FINDING_PER_MONTH = 30
# Count at most this many findings per standard (100 per page).
MAX_FINDING_PAGES = 50
# Member statuses whose association no longer does anything.
INACTIVE_MEMBER_STATUSES = ("Removed", "Resigned", "Deleted", "AccountSuspended")
# Error codes meaning Security Hub is not enabled in the region.
NOT_ENABLED_CODES = ("InvalidAccessException", "ResourceNotFoundException")

# "standards/cis-aws-foundations-benchmark/v/1.4.0" or "ruleset/cis-aws-foundations-benchmark/v/1.2.0"
_STANDARD = re.compile(r"(?:standards|ruleset)/(?P<name>[^/]+)/v/(?P<version>[\d.]+)$")


def analyze_securityhub() -> list[OptimizationRecommendation]:
    logger.info("Starting Security Hub analysis...")
    try:
        securityhub_client.describe_hub()
    except ClientError as error:
        if (error.response.get("Error") or {}).get("Code") in NOT_ENABLED_CODES:
            logger.info("Security Hub is not enabled in this region")
            return []
        raise

    subscriptions = _get_enabled_standards()
    recommendations = _superseded_standards(subscriptions)
    recommendations.extend(_inactive_members())
    logger.info("Generated %d Security Hub recommendations", len(recommendations))
    return recommendations


def _get_enabled_standards() -> list[dict[str, Any]]:
    subscriptions: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = securityhub_client.get_enabled_standards(**params)
        subscriptions.extend(response.get("StandardsSubscriptions") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return [s for s in subscriptions if s.get("StandardsStatus") in ("READY", "PENDING")]


def standard_id(standards_arn: str) -> str:
    """The resource part of a standard's ARN: what findings carry as its StandardsId."""
    return standards_arn.split(":", 5)[-1]


def _version(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


def _superseded_standards(subscriptions: list[dict[str, Any]]) -> list[OptimizationRecommendation]:
    # Standard name -> (version, standard id) of every enabled version.
    by_name: dict[str, list[tuple[tuple[int, ...], str]]] = {}
    for subscription in subscriptions:
        sid = standard_id(subscription.get("StandardsArn") or "")
        match = _STANDARD.search(sid)
        if match:
            by_name.setdefault(match["name"], []).append((_version(match["version"]), sid))

    enabled_ids = {standard_id(s.get("StandardsArn") or "") for s in subscriptions}
    recommendations: list[OptimizationRecommendation] = []
    for versions in by_name.values():
        if len(versions) < 2:
            continue
        versions.sort()
        newest = versions[-1][1]
        for _, old in versions[:-1]:
            only_here = _findings_only_in(old, enabled_ids - {old})
            checks = only_here * CHECKS_PER_FINDING_PER_MONTH
            savings = checks * PRICE_PER_CHECK
            recommendations.append(OptimizationRecommendation(
                resource_id=old,
                resource_type="SECURITY_HUB",
                current_configuration={"standard": old, "supersededBy": newest},
                recommended_configuration={"standard": newest},
                estimated_monthly_savings=savings,
                confidence="MEDIUM",
                action_type="TERMINATE",
                reasoning=(
                    f"Standard {old} is enabled next to the newer {newest}. "
                    f"{js_str(only_here)} active control finding(s) come only from {old} "
                    f"(~{js_str(checks)} security checks/month at ${to_fixed(PRICE_PER_CHECK, 4)} "
                    f"each, assuming one check per finding per day). Disable the older version."
                ),
                auto_executable=False,
                tags={},
                evidence="share",
            ))
    return recommendations


def _findings_only_in(sid: str, other_ids: set[str]) -> int:
    """Active findings of the standard that no other enabled standard is associated with."""
    count = 0
    next_token: str | None = None
    for _ in range(MAX_FINDING_PAGES):
        params: dict[str, Any] = {
            "Filters": {
                "ComplianceAssociatedStandardsId": [{"Value": sid, "Comparison": "EQUALS"}],
                "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            },
            "MaxResults": 100,
        }
        if next_token:
            params["NextToken"] = next_token
        response = securityhub_client.get_findings(**params)
        for finding in response.get("Findings") or []:
            associated = {
                s.get("StandardsId")
                for s in (finding.get("Compliance") or {}).get("AssociatedStandards") or []
            }
            if not associated & other_ids:
                count += 1
        next_token = response.get("NextToken")
        if not next_token:
            break
    return count


def _inactive_members() -> list[OptimizationRecommendation]:
    members: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"OnlyAssociated": False, "MaxResults": 50}
        if next_token:
            params["NextToken"] = next_token
        response = securityhub_client.list_members(**params)
        members.extend(response.get("Members") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break

    return [
        OptimizationRecommendation(
            resource_id=member.get("AccountId") or "",
            resource_type="SECURITY_HUB",
            current_configuration={"memberStatus": member.get("MemberStatus")},
            recommended_configuration={"action": "disassociate and delete the member"},
            estimated_monthly_savings=0,
            confidence="HIGH",
            action_type="TERMINATE",
            reasoning=(
                f"Member account {member.get('AccountId')} is {member.get('MemberStatus')} and "
                "no longer sends findings. Remove the member association."
            ),
            auto_executable=False,
            tags={},
        )
        for member in members
        if member.get("MemberStatus") in INACTIVE_MEMBER_STATUSES
    ]
