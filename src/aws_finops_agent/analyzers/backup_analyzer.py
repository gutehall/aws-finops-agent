"""AWS Backup Analyzer.

Analyzes AWS Backup vaults and recovery points for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

backup_client = regional_client("backup")
cloudwatch_client = regional_client("cloudwatch")

_DAY_SECONDS = 60 * 60 * 24
_GB = 1024 * 1024 * 1024
# AWS Backup storage per GB-month (warm and cold), and an assumed price per point whose size
# is not reported. Which old points the owner can delete is a retention choice, so the
# savings below are graded share.
_WARM_GB_MONTH = 0.05
_COLD_GB_MONTH = 0.01
_ASSUMED_POINT_MONTH = 0.10
_OLD_POINT_DAYS = 90
_PLAN_DELETE_AFTER_DAYS = 35


def _point_monthly_cost(point: dict[str, Any]) -> float:
    """Warm rate, or the cold rate once the lifecycle has moved the point to cold storage."""
    size = point.get("BackupSizeInBytes")
    if not size:
        return _ASSUMED_POINT_MONTH
    cold_at = (point.get("CalculatedLifecycle") or {}).get("MoveToColdStorageAt")
    is_cold = cold_at is not None and cold_at <= datetime.now(timezone.utc)
    rate = _COLD_GB_MONTH if is_cold else _WARM_GB_MONTH
    return float(size) / _GB * rate


def _deletable_after(point: dict[str, Any], vault: dict[str, Any], now: datetime, days: int) -> bool:
    """Older than `days`, not already scheduled for deletion by its lifecycle, and past the
    vault lock's minimum retention (a locked vault refuses earlier deletes).
    """
    created = point.get("CreationDate")
    if not created or _age_in_days(now, created) <= days:
        return False
    if (point.get("CalculatedLifecycle") or {}).get("DeleteAt"):
        return False
    min_retention = vault.get("MinRetentionDays") if vault.get("Locked") else None
    return not (min_retention and _age_in_days(now, created) < min_retention)


@dataclass
class BackupMetrics:
    storage_bytes: float
    number_of_recovery_points: float


def analyze_backup_services() -> list[OptimizationRecommendation]:
    logger.info("Starting AWS Backup analysis...")
    vaults = _get_all_backup_vaults()
    logger.info("Found %d backup vaults", len(vaults))

    recommendations: list[OptimizationRecommendation] = []
    points_by_vault: dict[str, list[dict[str, Any]]] = {}
    vaults_by_name = {v["BackupVaultName"]: v for v in vaults if v.get("BackupVaultName")}
    for vault in vaults:
        name = vault.get("BackupVaultName")
        if not name:
            continue
        try:
            recovery_points = _get_recovery_points(name)
            points_by_vault[name] = recovery_points
            metrics = _get_backup_metrics(name)
            recommendations.extend(_analyze_backup_vault(vault, recovery_points, metrics))
        except Exception as error:
            skip_failed_resource("Backup", name, error)

    for plan in _get_backup_plans():
        try:
            rec = _analyze_backup_plan(plan, points_by_vault, vaults_by_name)
            if rec:
                recommendations.append(rec)
        except Exception as error:
            skip_failed_resource("Backup", plan.get("BackupPlanId"), error)

    logger.info("Generated %d AWS Backup recommendations", len(recommendations))
    return recommendations


def _get_all_backup_vaults() -> list[dict[str, Any]]:
    vaults: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = backup_client.list_backup_vaults(**params)
        vaults.extend(response.get("BackupVaultList") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return vaults


def _get_backup_plans() -> list[dict[str, Any]]:
    """Every backup plan with its id, name and rules (`GetBackupPlan` per listed plan)."""
    plans: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = backup_client.list_backup_plans(**params)
        for summary in response.get("BackupPlansList") or []:
            plan_id = summary.get("BackupPlanId")
            if not plan_id:
                continue
            try:
                detail = backup_client.get_backup_plan(BackupPlanId=plan_id)
            except Exception as error:
                skip_failed_resource("Backup", plan_id, error)
                continue
            plans.append(
                {
                    "BackupPlanId": plan_id,
                    "BackupPlanName": summary.get("BackupPlanName") or plan_id,
                    "Rules": (detail.get("BackupPlan") or {}).get("Rules") or [],
                }
            )
        next_token = response.get("NextToken")
        if not next_token:
            break
    return plans


def _get_recovery_points(vault_name: str) -> list[dict[str, Any]]:
    recovery_points: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"BackupVaultName": vault_name, "MaxResults": 100}
        if next_token:
            params["NextToken"] = next_token
        response = backup_client.list_recovery_points_by_backup_vault(**params)
        recovery_points.extend(response.get("RecoveryPoints") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return recovery_points


def _get_backup_metrics(vault_name: str) -> BackupMetrics:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/Backup",
        MetricName="NumberOfRecoveryPoints",
        Dimensions=[{"Name": "BackupVaultName", "Value": vault_name}],
        StartTime=start_time,
        EndTime=end_time,
        Period=86400,
        Statistics=["Average"],
    )
    datapoints = sorted(
        response.get("Datapoints") or [],
        key=lambda dp: dp.get("Timestamp") or datetime.min.replace(tzinfo=timezone.utc),
    )
    last = (datapoints[-1].get("Average") or 0) if datapoints else 0
    # Storage size would need additional API calls
    return BackupMetrics(storage_bytes=0, number_of_recovery_points=last)


def _age_in_days(now: datetime, created: datetime) -> float:
    return (now - created).total_seconds() / _DAY_SECONDS


def _analyze_backup_vault(
    vault: dict[str, Any], recovery_points: list[dict[str, Any]], metrics: BackupMetrics
) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    name = vault.get("BackupVaultName")
    if not name:
        return recommendations

    now = datetime.now(timezone.utc)

    # Check for vaults with many old recovery points that nothing will delete
    old_points = [
        rp for rp in recovery_points if _deletable_after(rp, vault, now, _OLD_POINT_DAYS)
    ]
    if len(old_points) > 10:
        estimated_monthly_cost = sum(_point_monthly_cost(rp) for rp in old_points)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="BACKUP",
                action_type="MODIFY",
                # Whether these points may go is the owner's retention choice.
                estimated_monthly_savings=estimated_monthly_cost,
                evidence="share",
                confidence="MEDIUM",
                reasoning=(
                    f"Backup vault has {len(old_points)} recovery points older than 90 days. "
                    "Consider implementing a lifecycle policy to automatically delete old "
                    "recovery points."
                ),
                auto_executable=False,
                current_configuration={
                    "recoveryPointsCount": len(recovery_points),
                    "oldRecoveryPointsCount": len(old_points),
                },
                recommended_configuration={"enableLifecyclePolicy": True, "retentionDays": 90},
                tags={},
            )
        )

    # Check for vaults with no recent backups
    recent_points = [
        rp
        for rp in recovery_points
        if rp.get("CreationDate") and _age_in_days(now, rp["CreationDate"]) < 30
    ]
    if recovery_points and not recent_points:
        creation_dates = [
            rp["CreationDate"] for rp in recovery_points if rp.get("CreationDate") is not None
        ]
        latest_created = max(creation_dates) if creation_dates else None
        last_backup_days = (
            math.floor(_age_in_days(now, latest_created)) if latest_created else 0
        )
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="BACKUP",
                action_type="MODIFY",
                estimated_monthly_savings=0,  # No direct savings, but optimization opportunity
                confidence="LOW",
                reasoning=(
                    "Backup vault has no recent recovery points (last backup older than 30 "
                    "days). Verify backup plans are running correctly."
                ),
                auto_executable=False,
                current_configuration={"lastBackupDays": last_backup_days},
                recommended_configuration={"verifyBackupPlans": True},
                tags={},
            )
        )

    return recommendations


def _analyze_backup_plan(
    plan: dict[str, Any],
    points_by_vault: dict[str, list[dict[str, Any]]],
    vaults_by_name: dict[str, dict[str, Any]] | None = None,
) -> OptimizationRecommendation | None:
    """One finding per plan whose rules never delete recovery points (no delete-after)."""
    plan_id = plan["BackupPlanId"]
    never = [
        rule
        for rule in plan.get("Rules") or []
        if not (rule.get("Lifecycle") or {}).get("DeleteAfterDays")
    ]
    if not never:
        return None

    # Recovery points the never-expiring rules created, from their target vaults.
    points = [
        rp
        for rule in never
        for rp in points_by_vault.get(rule.get("TargetBackupVaultName") or "", [])
        if (rp.get("CreatedBy") or {}).get("BackupPlanId") == plan_id
        and (rp.get("CreatedBy") or {}).get("BackupRuleId") == rule.get("RuleId")
    ]
    # The saving is what the recommended delete-after would remove now: points older than
    # 35 days. Points older than 90 days belong to the vault check, so only the 35-90 day
    # ones are priced here and the two findings do not count the same storage twice.
    now = datetime.now(timezone.utc)
    vaults = vaults_by_name or {}

    def removable(rp: dict[str, Any]) -> bool:
        vault = vaults.get(rp.get("BackupVaultName") or "", {})
        return _deletable_after(rp, vault, now, _PLAN_DELETE_AFTER_DAYS) and not (
            _age_in_days(now, rp["CreationDate"]) > _OLD_POINT_DAYS
        )

    estimated_monthly_cost = sum(_point_monthly_cost(rp) for rp in points if removable(rp))
    rule_names = [str(rule.get("RuleName") or rule.get("RuleId") or "?") for rule in never]
    return OptimizationRecommendation(
        resource_id=plan_id,
        resource_type="BACKUP",
        action_type="MODIFY",
        # Points the recommended delete-after would remove; the retention is a choice.
        estimated_monthly_savings=estimated_monthly_cost,
        evidence="share",
        confidence="MEDIUM",
        reasoning=(
            f"Backup plan {plan['BackupPlanName']} has rules that never delete recovery points "
            f"({', '.join(rule_names)}). {len(points)} recovery points from these rules are "
            "stored and vault storage keeps growing. Set a delete-after lifecycle on each rule."
        ),
        auto_executable=False,
        current_configuration={
            "backupPlanName": plan["BackupPlanName"],
            "rulesWithoutDeleteAfter": rule_names,
            "recoveryPointsCount": len(points),
        },
        recommended_configuration={"deleteAfterDays": _PLAN_DELETE_AFTER_DAYS},
        tags={},
    )
