"""AWS Backup Analyzer.

Analyzes AWS Backup vaults and recovery points for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

backup_client = regional_client("backup")
cloudwatch_client = regional_client("cloudwatch")

_DAY_SECONDS = 60 * 60 * 24


@dataclass
class BackupMetrics:
    storage_bytes: float
    number_of_recovery_points: float


def analyze_backup_services() -> list[OptimizationRecommendation]:
    logger.info("Starting AWS Backup analysis...")
    try:
        vaults = _get_all_backup_vaults()
        logger.info("Found %d backup vaults", len(vaults))

        recommendations: list[OptimizationRecommendation] = []
        points_by_vault: dict[str, list[dict[str, Any]]] = {}
        for vault in vaults:
            name = vault.get("BackupVaultName")
            if not name:
                continue
            try:
                recovery_points = _get_recovery_points(name)
                points_by_vault[name] = recovery_points
                metrics = _get_backup_metrics(name)
                recommendations.extend(_analyze_backup_vault(vault, recovery_points, metrics))
            except Exception:
                logger.exception("Error analyzing backup vault %s", name)

        try:
            for plan in _get_backup_plans():
                rec = _analyze_backup_plan(plan, points_by_vault)
                if rec:
                    recommendations.append(rec)
        except Exception:
            logger.exception("Error analyzing backup plans")

        logger.info("Generated %d AWS Backup recommendations", len(recommendations))
        return recommendations
    except Exception:
        logger.exception("AWS Backup analysis failed")
        return []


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
            detail = backup_client.get_backup_plan(BackupPlanId=plan_id)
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
    try:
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
    except Exception:
        logger.warning("Could not fetch Backup metrics for %s", vault_name)
        return BackupMetrics(0, 0)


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

    # Check for vaults with many old recovery points
    old_points = [
        rp
        for rp in recovery_points
        if rp.get("CreationDate") and _age_in_days(now, rp["CreationDate"]) > 90
    ]
    if len(old_points) > 10:
        # AWS Backup warm storage is ~$0.05/GB-month; fall back to $0.10/point if sizes absent.
        old_bytes = sum(rp.get("BackupSizeInBytes") or 0 for rp in old_points)
        if old_bytes > 0:
            estimated_monthly_cost = (old_bytes / (1024 * 1024 * 1024)) * 0.05
        else:
            estimated_monthly_cost = len(old_points) * 0.10
        recommendations.append(
            OptimizationRecommendation(
                resource_id=name,
                resource_type="BACKUP",
                action_type="MODIFY",
                # Assume 30% savings from cleanup
                estimated_monthly_savings=estimated_monthly_cost * 0.3,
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
    plan: dict[str, Any], points_by_vault: dict[str, list[dict[str, Any]]]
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
    # Points older than 90 days belong to the vault check's estimate; price only the newer
    # ones so the two findings do not count the same storage twice. Same rates as the vault
    # check: ~$0.05/GB-month warm storage, else $0.10 per point without a size.
    now = datetime.now(timezone.utc)
    recent = [
        rp
        for rp in points
        if not (rp.get("CreationDate") and _age_in_days(now, rp["CreationDate"]) > 90)
    ]
    estimated_monthly_cost = sum(
        (size / (1024 * 1024 * 1024)) * 0.05 if (size := rp.get("BackupSizeInBytes")) else 0.10
        for rp in recent
    )
    rule_names = [str(rule.get("RuleName") or rule.get("RuleId") or "?") for rule in never]
    return OptimizationRecommendation(
        resource_id=plan_id,
        resource_type="BACKUP",
        action_type="MODIFY",
        # Assume 30% savings once old recovery points expire, as for the vault check
        estimated_monthly_savings=estimated_monthly_cost * 0.3,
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
        recommended_configuration={"deleteAfterDays": 35},
        tags={},
    )
