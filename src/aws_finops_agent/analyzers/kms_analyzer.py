"""AWS KMS Analyzer.

Analyzes KMS keys for rotation and unused keys.
"""

from __future__ import annotations

import logging
from typing import Any

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation

logger = logging.getLogger(__name__)

client = regional_client("kms")

ALIAS_PREFIXES_TO_SKIP = ["alias/aws/"]


def _get_all_keys() -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    next_token: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"Limit": 100}
            if next_token:
                params["Marker"] = next_token
            response = client.list_keys(**params)
            for k in response.get("Keys") or []:
                if not k.get("KeyId"):
                    continue
                try:
                    metadata = client.describe_key(KeyId=k["KeyId"]).get("KeyMetadata")
                    if metadata and metadata.get("KeyState") not in ("PendingDeletion", "Disabled"):
                        keys.append(metadata)
                except Exception:
                    pass  # Best effort: ignore this failure.
            next_token = response.get("NextMarker")
            if not next_token:
                break
    except Exception:
        logger.exception("KMS ListKeys failed")
        raise
    return keys


def analyze_kms() -> list[OptimizationRecommendation]:
    logger.info("Starting KMS analysis")
    try:
        keys = _get_all_keys()
        recommendations: list[OptimizationRecommendation] = []
        alias_next_token: str | None = None
        key_aliases: dict[str, list[str]] = {}

        while True:
            params: dict[str, Any] = {"Limit": 100}
            if alias_next_token:
                params["Marker"] = alias_next_token
            alias_res = client.list_aliases(**params)
            for a in alias_res.get("Aliases") or []:
                target, name = a.get("TargetKeyId"), a.get("AliasName")
                if target and name and not any(name.startswith(p) for p in ALIAS_PREFIXES_TO_SKIP):
                    key_aliases.setdefault(target, []).append(name)
            alias_next_token = alias_res.get("NextMarker")
            if not alias_next_token:
                break

        for key in keys:
            if not key.get("KeyId") or not key.get("Arn"):
                continue
            recs: list[OptimizationRecommendation] = []
            if key.get("KeyManager") == "AWS":
                continue

            key_rotation_enabled: bool | None = None
            if key.get("KeyUsage") == "ENCRYPT_DECRYPT":
                try:
                    rot = client.get_key_rotation_status(KeyId=key["KeyId"])
                    key_rotation_enabled = bool(rot.get("KeyRotationEnabled"))
                except Exception:
                    logger.warning("Could not fetch key rotation status for %s", key["KeyId"])
            if key_rotation_enabled is False and key.get("KeyUsage") == "ENCRYPT_DECRYPT":
                recs.append(
                    OptimizationRecommendation(
                        resource_id=key["Arn"],
                        resource_type="KMS",
                        action_type="MODIFY",
                        estimated_monthly_savings=0,
                        confidence="MEDIUM",
                        reasoning=(
                            f"Customer-managed KMS key {key['KeyId']} has automatic key rotation "
                            "disabled. Enable rotation for security compliance."
                        ),
                        auto_executable=False,
                        current_configuration={"keyRotationEnabled": False},
                        recommended_configuration={"keyRotationEnabled": True},
                        tags={},
                    )
                )

            aliases = key_aliases.get(key["KeyId"]) or []
            if len(aliases) == 0 and key.get("KeyManager") == "CUSTOMER":
                recs.append(
                    OptimizationRecommendation(
                        resource_id=key["Arn"],
                        resource_type="KMS",
                        action_type="MODIFY",
                        estimated_monthly_savings=0,
                        confidence="LOW",
                        reasoning=(
                            f"KMS key {key['KeyId']} has no aliases. Verify via CloudTrail "
                            "whether it is still in use (unused CMKs cost $1/month)."
                        ),
                        auto_executable=False,
                        current_configuration={"aliasCount": 0},
                        recommended_configuration={
                            "action": "Verify usage or schedule for deletion"
                        },
                        tags={},
                    )
                )

            recommendations.extend(recs)

        logger.info("KMS analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        logger.exception("KMS analysis failed")
        return []
