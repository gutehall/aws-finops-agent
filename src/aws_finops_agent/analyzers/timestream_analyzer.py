"""Amazon Timestream Analyzer.

Analyzes Timestream databases and tables for retention and magnetic store optimization.
"""

from __future__ import annotations

import logging

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str

logger = logging.getLogger(__name__)

client = regional_client("timestream-write")

# The TypeScript threshold config has no override source, so its defaults always apply.
MAGNETIC_RETENTION_DAYS_THRESHOLD = 730
MEMORY_RETENTION_HOURS_THRESHOLD = 8766


def _get_all_databases() -> list[str]:
    db_ids: list[str] = []
    next_token: str | None = None
    try:
        while True:
            response = (
                client.list_databases(NextToken=next_token) if next_token else client.list_databases()
            )
            for db in response.get("Databases") or []:
                if db.get("DatabaseName"):
                    db_ids.append(db["DatabaseName"])
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception:
        logger.exception("Timestream ListDatabases failed")
        raise
    return db_ids


def _get_tables_for_db(database_name: str) -> list[str]:
    tables: list[str] = []
    next_token: str | None = None
    try:
        while True:
            params = {"DatabaseName": database_name}
            if next_token:
                params["NextToken"] = next_token
            response = client.list_tables(**params)
            for table in response.get("Tables") or []:
                if table.get("TableName"):
                    tables.append(table["TableName"])
            next_token = response.get("NextToken")
            if not next_token:
                break
    except Exception as error:
        logger.warning("Timestream ListTables failed %s", {"databaseName": database_name, "error": error})
    return tables


def analyze_timestream() -> list[OptimizationRecommendation]:
    logger.info("Starting Timestream analysis")
    try:
        databases = _get_all_databases()
        recommendations: list[OptimizationRecommendation] = []

        for db_name in databases:
            try:
                client.describe_database(DatabaseName=db_name)
                tables = _get_tables_for_db(db_name)

                for table_name in tables:
                    try:
                        table = client.describe_table(
                            DatabaseName=db_name, TableName=table_name
                        ).get("Table")
                        if not table:
                            continue
                        retention = table.get("RetentionProperties")
                        if not retention:
                            continue

                        magnetic = retention.get("MagneticStoreRetentionPeriodInDays")
                        magnetic = 0 if magnetic is None else magnetic
                        memory = retention.get("MemoryStoreRetentionPeriodInHours")
                        memory = 0 if memory is None else memory
                        resource_id = table.get("Arn") or f"{db_name}/{table_name}"

                        if magnetic > MAGNETIC_RETENTION_DAYS_THRESHOLD:
                            recommendations.append(
                                OptimizationRecommendation(
                                    resource_id=resource_id,
                                    resource_type="TIMESTREAM",
                                    action_type="MODIFY",
                                    estimated_monthly_savings=min(magnetic * 0.01, 50),
                                    confidence="MEDIUM",
                                    reasoning=(
                                        f"Timestream table {table_name} has magnetic store "
                                        f"retention of {js_str(magnetic)} days. Consider reducing "
                                        f"to {MAGNETIC_RETENTION_DAYS_THRESHOLD} days if long-term "
                                        "storage is not required."
                                    ),
                                    auto_executable=False,
                                    current_configuration={"magneticStoreRetentionDays": magnetic},
                                    recommended_configuration={
                                        "magneticStoreRetentionDays": MAGNETIC_RETENTION_DAYS_THRESHOLD
                                    },
                                    tags={},
                                )
                            )

                        if memory > MEMORY_RETENTION_HOURS_THRESHOLD:
                            recommendations.append(
                                OptimizationRecommendation(
                                    resource_id=resource_id,
                                    resource_type="TIMESTREAM",
                                    action_type="MODIFY",
                                    estimated_monthly_savings=10,
                                    confidence="LOW",
                                    reasoning=(
                                        f"Timestream table {table_name} has memory store "
                                        f"retention of {js_str(memory)} hours. Hot storage is "
                                        "expensive; consider shorter retention for non-critical "
                                        "data."
                                    ),
                                    auto_executable=False,
                                    current_configuration={"memoryStoreRetentionHours": memory},
                                    recommended_configuration={"memoryStoreRetentionHours": 24},
                                    tags={},
                                )
                            )
                    except Exception:
                        pass  # Best effort: ignore this failure.
            except Exception:
                logger.warning("Timestream DescribeDatabase failed %s", {"databaseName": db_name})

        logger.info("Timestream analysis complete %s", {"recommendations": len(recommendations)})
        return recommendations
    except Exception:
        # The TypeScript analyzer swallows a failed listing and reports no findings.
        logger.exception("Timestream analysis failed")
        return []
