"""Route53 Analyzer.

Analyzes Route 53 for cost optimization opportunities including:
- Hosted zones (empty, unused, duplicate)
- Health checks (orphaned, redundant)
- Query costs and patterns
- Record set optimization (CNAME vs Alias)
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from aws_finops_agent.aws.scan_scope import global_client
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_round, js_str, to_fixed

logger = logging.getLogger(__name__)

route53_client = global_client("route53")  # Route 53 is global
cloudwatch_client = global_client("cloudwatch")  # Route53 metrics in us-east-1

# Route53 Pricing (US-based, consistent globally)
ROUTE53_PRICING: dict[str, Any] = {
    "HOSTED_ZONE_MONTHLY": 0.50,  # $0.50 per hosted zone per month
    "HEALTH_CHECK_BASIC_MONTHLY": 0.50,  # $0.50 per health check (AWS endpoint)
    "HEALTH_CHECK_HTTPS_MONTHLY": 0.75,  # $0.75 per health check with HTTPS
    "HEALTH_CHECK_CALCULATED_MONTHLY": 2.00,  # $2.00 per calculated health check
    "QUERIES_PER_MILLION": {
        "FIRST_BILLION": 0.40,  # $0.40 per million for first 1 billion queries/month
        "OVER_BILLION": 0.20,  # $0.20 per million for over 1 billion queries/month
    },
    "TRAFFIC_FLOW_POLICY_MONTHLY": 50.00,  # $50.00 per policy record per month
    "ALIAS_RECORD_COST": 0,  # Alias records are free for AWS resources
    "GEOPROXIMITY_BIAS_COST": 0.70,  # $0.70 per million queries for geoproximity routing with bias
}

# Optimization thresholds
OPTIMIZATION_THRESHOLDS: dict[str, int] = {
    "MIN_RECORDS_FOR_ACTIVE_ZONE": 3,  # Zones with <= 2 records (NS + SOA) are considered empty
    "HIGH_QUERY_VOLUME_MILLION": 100,  # Consider CloudFront if > 100M queries/month
    "ZERO_QUERIES_DAYS": 30,  # Flag zone if no queries for 30 days
    "HIGH_HEALTH_CHECK_COUNT": 20,  # Review if more than 20 health checks
    "STALE_RECORD_DAYS": 90,  # Consider record stale if not queried in 90 days
}

_MIN_RECORDS = OPTIMIZATION_THRESHOLDS["MIN_RECORDS_FOR_ACTIVE_ZONE"]
_ZERO_DAYS = OPTIMIZATION_THRESHOLDS["ZERO_QUERIES_DAYS"]
_HIGH_QUERY = OPTIMIZATION_THRESHOLDS["HIGH_QUERY_VOLUME_MILLION"]
_HOSTED_ZONE = ROUTE53_PRICING["HOSTED_ZONE_MONTHLY"]

# Domains of AWS resources that support Alias records.
_AWS_SERVICE_DOMAINS = (
    ".cloudfront.net",
    ".elb.amazonaws.com",
    ".elasticbeanstalk.com",
    ".s3-website",
    ".execute-api.amazonaws.com",
    ".cloudfront.com",
)


class _Zones:
    """The hosted zones of one run, with record sets and query counts fetched once per zone.

    `records` is None for a zone whose record listing failed; `query_count` is None when
    the count is unknown (private zone, no datapoints, or a failed query).
    """

    def __init__(self) -> None:
        self.zones = _get_all_hosted_zones()
        self._records: dict[str, list[dict[str, Any]] | None] = {}
        self._queries: dict[str, float | None] = {}

    def records(self, zone_id: str) -> list[dict[str, Any]] | None:
        if zone_id not in self._records:
            self._records[zone_id] = _get_record_sets_for_zone(zone_id)
        return self._records[zone_id]

    def query_count(self, zone: dict[str, Any]) -> float | None:
        zone_id: str = zone["Id"]
        if zone_id not in self._queries:
            # DNSQueries exists only for public hosted zones.
            private = (zone.get("Config") or {}).get("PrivateZone")
            self._queries[zone_id] = None if private else _get_zone_query_count(zone_id, _ZERO_DAYS)
        return self._queries[zone_id]


def analyze_route53() -> list[OptimizationRecommendation]:
    logger.info("Starting Route 53 analysis...")
    zones = _Zones()
    recommendations = [
        *_analyze_hosted_zones(zones),
        *_analyze_health_checks(zones),
        *_analyze_query_costs(zones),
        *_analyze_record_sets(zones),
    ]
    logger.info("Generated %d Route 53 optimization recommendations", len(recommendations))
    return recommendations


def _analyze_hosted_zones(cache: _Zones) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    zones = cache.zones
    logger.info("Found %d Route 53 hosted zones", len(zones))

    # Track zone names to detect duplicates
    zone_name_map: dict[str, list[dict[str, Any]]] = {}

    for zone in zones:
        zone_id = zone.get("Id")
        name = zone.get("Name")
        if not zone_id or not name:
            continue
        zone_name_map.setdefault(name.lower(), []).append(zone)

        try:
            records = cache.records(zone_id)
            if records is None:
                continue  # unknown records: no usage-based finding
            query_count = cache.query_count(zone)
            if query_count is None:
                continue  # unknown queries (private zone or no data): no usage-based finding
            record_count = len(records)
            zone_tags = {"zoneId": zone_id, "zoneName": name}

            # Check for empty or minimal zones
            if record_count < _MIN_RECORDS:
                if query_count == 0:
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=zone_id,
                            resource_type="ROUTE53",
                            action_type="TERMINATE",
                            estimated_monthly_savings=_HOSTED_ZONE,
                            confidence="high",
                            reasoning=(
                                f'Hosted zone "{name}" has only {record_count} records '
                                "(likely just NS and SOA) with zero queries in "
                                f"{_ZERO_DAYS} days. Consider deleting if no longer needed."
                            ),
                            auto_executable=False,
                            current_configuration={
                                "zoneName": name,
                                "recordCount": record_count,
                                "queryCount": query_count,
                                "privateZone": (zone.get("Config") or {}).get("PrivateZone")
                                or False,
                            },
                            recommended_configuration={"action": "Delete hosted zone"},
                            tags=zone_tags,
                        )
                    )
                elif query_count < 100:
                    # Low usage zone
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=zone_id,
                            resource_type="ROUTE53",
                            action_type="MODIFY",
                            estimated_monthly_savings=_HOSTED_ZONE,
                            confidence="medium",
                            reasoning=(
                                f'Hosted zone "{name}" has minimal records ({record_count}) '
                                f"and low query volume ({js_str(query_count)} queries in 30 "
                                "days). Review if zone is still needed."
                            ),
                            auto_executable=False,
                            current_configuration={
                                "zoneName": name,
                                "recordCount": record_count,
                                "queryCount": query_count,
                            },
                            recommended_configuration={
                                "action": "Review and consider consolidation or deletion",
                            },
                            tags=zone_tags,
                        )
                    )

            # Check for zones with no queries despite having records
            if record_count >= _MIN_RECORDS:
                if query_count == 0:
                    recommendations.append(
                        OptimizationRecommendation(
                            resource_id=zone_id,
                            resource_type="ROUTE53",
                            action_type="MODIFY",
                            estimated_monthly_savings=_HOSTED_ZONE,
                            confidence="medium",
                            reasoning=(
                                f'Hosted zone "{name}" has {record_count} DNS records but '
                                f"received zero queries in {_ZERO_DAYS} days. Verify if "
                                "zone is actively used."
                            ),
                            auto_executable=False,
                            current_configuration={
                                "zoneName": name,
                                "recordCount": record_count,
                                "queryCount": 0,
                            },
                            recommended_configuration={
                                "action": "Investigate and potentially delete if unused",
                            },
                            tags=zone_tags,
                        )
                    )
        except Exception:
            logger.exception("Error analyzing hosted zone %s", zone_id)

    # Check for duplicate zones
    for zone_name, duplicate_zones in zone_name_map.items():
        if len(duplicate_zones) <= 1:
            continue
        public_zones = [
            z for z in duplicate_zones if not (z.get("Config") or {}).get("PrivateZone")
        ]
        # Flag if there are multiple public zones with the same name
        if len(public_zones) > 1:
            zone_ids = [z.get("Id") for z in public_zones]
            recommendations.append(
                OptimizationRecommendation(
                    resource_id=public_zones[0]["Id"],
                    resource_type="ROUTE53",
                    action_type="MODIFY",
                    estimated_monthly_savings=_HOSTED_ZONE * (len(public_zones) - 1),
                    confidence="low",
                    reasoning=(
                        f'Multiple public hosted zones found for domain "{zone_name}" '
                        f"({len(public_zones)} zones). This may indicate duplicate zones "
                        "that can be consolidated. Zone IDs: "
                        f"{', '.join(str(i) for i in zone_ids)}"
                    ),
                    auto_executable=False,
                    current_configuration={
                        "zoneName": zone_name,
                        "duplicateCount": len(public_zones),
                        "zoneIds": zone_ids,
                    },
                    recommended_configuration={
                        "action": "Review and consolidate duplicate zones",
                    },
                    tags={"zoneName": zone_name, "duplicateZones": "true"},
                )
            )
    return recommendations


def _analyze_health_checks(cache: _Zones) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    health_checks = _get_all_health_checks()
    logger.info("Found %d Route 53 health checks", len(health_checks))
    if not health_checks:
        return recommendations

    referenced = _referenced_health_check_ids(cache, health_checks)
    if referenced is None:
        # Orphan findings need every reference source; if one is unknown, none are made.
        logger.warning("Health check references unknown; skipping orphaned health checks")
        referenced_ids: set[str] = set()
        health_checks_to_check: list[dict[str, Any]] = []
    else:
        referenced_ids, health_checks_to_check = referenced, health_checks

    # Analyze each health check
    for health_check in health_checks_to_check:
        hc_id = health_check.get("Id")
        if not hc_id:
            continue
        try:
            if hc_id not in referenced_ids:
                config = health_check.get("HealthCheckConfig") or {}
                hc_type = config.get("Type")
                # Calculate cost based on health check type
                monthly_cost = ROUTE53_PRICING["HEALTH_CHECK_BASIC_MONTHLY"]
                if hc_type == "CALCULATED":
                    monthly_cost = ROUTE53_PRICING["HEALTH_CHECK_CALCULATED_MONTHLY"]
                elif hc_type in ("HTTPS", "HTTPS_STR_MATCH"):
                    monthly_cost = ROUTE53_PRICING["HEALTH_CHECK_HTTPS_MONTHLY"]

                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=hc_id,
                        resource_type="ROUTE53",
                        action_type="TERMINATE",
                        estimated_monthly_savings=monthly_cost,
                        # Traffic policies and other tools can use a health check unseen.
                        confidence="medium",
                        reasoning=(
                            "Health check is not used by any DNS record, calculated health "
                            "check or CloudWatch alarm. It may be orphaned and can be deleted "
                            "to save costs."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "healthCheckId": hc_id,
                            "type": hc_type or "unknown",
                            "resourcePath": config.get("ResourcePath"),
                            "fullyQualifiedDomainName": config.get("FullyQualifiedDomainName"),
                        },
                        recommended_configuration={"action": "Delete orphaned health check"},
                        tags={"healthCheckId": hc_id, "orphaned": "true"},
                    )
                )
        except Exception:
            logger.exception("Error analyzing health check %s", hc_id)

    # Flag if there are too many health checks
    if len(health_checks) > OPTIMIZATION_THRESHOLDS["HIGH_HEALTH_CHECK_COUNT"]:
        total_cost = len(health_checks) * ROUTE53_PRICING["HEALTH_CHECK_BASIC_MONTHLY"]
        recommendations.append(
            OptimizationRecommendation(
                resource_id="route53-health-checks",
                resource_type="ROUTE53",
                action_type="MODIFY",
                estimated_monthly_savings=total_cost * 0.2,  # Assume 20% can be consolidated
                evidence="share",
                confidence="low",
                reasoning=(
                    f"Account has {len(health_checks)} health checks, which may indicate "
                    "opportunities for consolidation. Review for redundant or unnecessary "
                    "health checks."
                ),
                auto_executable=False,
                current_configuration={
                    "totalHealthChecks": len(health_checks),
                    "estimatedMonthlyCost": total_cost,
                },
                recommended_configuration={
                    "action": "Review and consolidate health checks where possible",
                },
                tags={"healthCheckCount": str(len(health_checks))},
            )
        )
    return recommendations


def _referenced_health_check_ids(
    cache: _Zones, health_checks: list[dict[str, Any]]
) -> set[str] | None:
    """Ids used by a DNS record, a calculated parent check or a CloudWatch alarm; None when
    a zone's records or the alarms could not be listed."""
    referenced: set[str] = set()
    for zone in cache.zones:
        if not zone.get("Id"):
            continue
        records = cache.records(zone["Id"])
        if records is None:
            return None
        referenced.update(r["HealthCheckId"] for r in records if r.get("HealthCheckId"))
    for health_check in health_checks:
        config = health_check.get("HealthCheckConfig") or {}
        referenced.update(config.get("ChildHealthChecks") or [])
    alarmed = _get_alarmed_health_check_ids()
    if alarmed is None:
        return None
    return referenced | alarmed


def _analyze_query_costs(cache: _Zones) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    for zone in cache.zones:
        zone_id = zone.get("Id")
        name = zone.get("Name")
        if not zone_id or not name:
            continue
        try:
            # Query count for the last 30 days
            query_count = cache.query_count(zone)
            if query_count is None or query_count <= 0:
                continue
            millions = query_count / 1_000_000
            per_million = ROUTE53_PRICING["QUERIES_PER_MILLION"]

            # Calculate query costs
            if millions <= 1000:  # First 1 billion
                query_cost = millions * per_million["FIRST_BILLION"]
            else:  # Over 1 billion
                query_cost = (1000 * per_million["FIRST_BILLION"]) + (
                    (millions - 1000) * per_million["OVER_BILLION"]
                )

            # Recommend CloudFront for high-traffic domains
            if millions > _HIGH_QUERY:
                potential_savings = query_cost * 0.4  # Assume 40% query reduction
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=zone_id,
                        resource_type="ROUTE53",
                        action_type="MODIFY",
                        estimated_monthly_savings=potential_savings,
                        evidence="share",
                        confidence="medium",
                        reasoning=(
                            f'Domain "{name}" receives high query volume '
                            f"({to_fixed(millions, 1)}M queries/month, costing "
                            f"~${to_fixed(query_cost, 2)}/month). Consider using CloudFront "
                            "distribution to cache content and reduce Route 53 query costs."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "zoneName": name,
                            "monthlyQueries": query_count,
                            "queryCountMillions": float(to_fixed(millions, 2)),
                            "estimatedMonthlyCost": float(to_fixed(query_cost, 2)),
                        },
                        recommended_configuration={
                            "action": "Implement CloudFront distribution",
                            "expectedQueryReduction": "40%",
                            "expectedSavings": potential_savings,
                        },
                        tags={"zoneId": zone_id, "zoneName": name, "highTraffic": "true"},
                    )
                )

            # Recommend query logging for cost analysis if queries are moderate-high
            if 10 < millions <= _HIGH_QUERY:
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=zone_id,
                        resource_type="ROUTE53",
                        action_type="MODIFY",
                        # Potential 10% savings from optimization
                        estimated_monthly_savings=query_cost * 0.1,
                        evidence="share",
                        confidence="low",
                        reasoning=(
                            f'Domain "{name}" has moderate query volume '
                            f"({to_fixed(millions, 1)}M queries/month). Enable Route 53 "
                            "query logging to CloudWatch to analyze query patterns and "
                            "optimize DNS configuration."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "zoneName": name,
                            "monthlyQueries": query_count,
                            "queryCountMillions": float(to_fixed(millions, 2)),
                        },
                        recommended_configuration={
                            "action": "Enable query logging for analysis",
                        },
                        tags={"zoneId": zone_id, "zoneName": name},
                    )
                )
        except Exception:
            logger.exception("Error analyzing query costs for zone %s", zone_id)
    return recommendations


def _analyze_record_sets(cache: _Zones) -> list[OptimizationRecommendation]:
    recommendations: list[OptimizationRecommendation] = []
    for zone in cache.zones:
        zone_id = zone.get("Id")
        name = zone.get("Name")
        if not zone_id or not name:
            continue
        try:
            record_sets = cache.records(zone_id) or []

            # Track CNAME records that could potentially be Alias records
            for cname in (r for r in record_sets if r.get("Type") == "CNAME"):
                records = cname.get("ResourceRecords")
                if not cname.get("Name") or not records:
                    continue
                target = records[0].get("Value")
                # Check if CNAME points to AWS resources that support Alias records
                if target is None or not any(
                    domain in target.lower() for domain in _AWS_SERVICE_DOMAINS
                ):
                    continue
                # Alias records are free for AWS resources, CNAME records incur query
                # charges. Fixed guess, not measured per record.
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=f"{zone_id}/{cname['Name']}",
                        resource_type="ROUTE53",
                        action_type="MODIFY",
                        estimated_monthly_savings=0.10,
                        evidence="share",
                        confidence="medium",
                        reasoning=(
                            f'CNAME record "{cname["Name"]}" points to AWS service '
                            f'"{target}". Convert to Alias record to eliminate query '
                            "charges for this record."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "zoneName": name,
                            "recordName": cname["Name"],
                            "recordType": "CNAME",
                            "target": target,
                        },
                        recommended_configuration={
                            "recordType": "A (Alias)",
                            "action": "Convert CNAME to Alias record",
                            "benefit": "No query charges for Alias records to AWS services",
                        },
                        tags={"zoneId": zone_id, "zoneName": name, "recordName": cname["Name"]},
                    )
                )

            # Check for excessively long TTLs (> 24 hours for non-NS/SOA records)
            for record in record_sets:
                ttl = record.get("TTL")
                record_type = record.get("Type")
                if not ttl or ttl <= 86400 or record_type in ("NS", "SOA"):
                    continue
                recommendations.append(
                    OptimizationRecommendation(
                        resource_id=f"{zone_id}/{js_str(record.get('Name', 'undefined'))}",
                        resource_type="ROUTE53",
                        action_type="MODIFY",
                        # No direct cost savings, but operational improvement
                        estimated_monthly_savings=0,
                        confidence="low",
                        reasoning=(
                            f'Record "{record.get("Name", "undefined")}" '
                            f"({record_type}) has a very long TTL ({js_str(ttl)} seconds / "
                            f"{to_fixed(ttl / 3600, 1)} hours). This may delay DNS changes. "
                            "Consider reducing to 3600-14400 seconds for better flexibility."
                        ),
                        auto_executable=False,
                        current_configuration={
                            "zoneName": name,
                            "recordName": record.get("Name") or "",
                            "recordType": record_type,
                            "ttl": ttl,
                        },
                        recommended_configuration={
                            "ttl": 3600,
                            "action": "Reduce TTL for operational flexibility",
                        },
                        tags={
                            "zoneId": zone_id,
                            "zoneName": name,
                            "recordName": record.get("Name") or "",
                        },
                    )
                )
        except Exception:
            logger.exception("Error analyzing record sets for zone %s", zone_id)
    return recommendations


# ==================== Helper Functions ====================


def _get_all_hosted_zones() -> list[dict[str, Any]]:
    zones: list[dict[str, Any]] = []
    marker: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"MaxItems": "100"}
            if marker:
                params["Marker"] = marker
            response = route53_client.list_hosted_zones(**params)
            zones.extend(response.get("HostedZones") or [])
            marker = response.get("NextMarker")
            if not marker:
                break
    except Exception:
        logger.exception("Error listing hosted zones")
        raise
    return zones


def _get_all_health_checks() -> list[dict[str, Any]]:
    health_checks: list[dict[str, Any]] = []
    marker: str | None = None
    while True:
        params: dict[str, Any] = {"MaxItems": "100"}
        if marker:
            params["Marker"] = marker
        response = route53_client.list_health_checks(**params)
        health_checks.extend(response.get("HealthChecks") or [])
        marker = response.get("NextMarker")
        if not marker:
            break
    return health_checks


def _get_record_sets_for_zone(hosted_zone_id: str) -> list[dict[str, Any]] | None:
    """All record sets of a zone; None when the listing fails (do not assume none)."""
    record_sets: list[dict[str, Any]] = []
    next_name: str | None = None
    next_type: str | None = None
    next_identifier: str | None = None
    try:
        while True:
            params: dict[str, Any] = {"HostedZoneId": hosted_zone_id, "MaxItems": "100"}
            if next_name:
                params["StartRecordName"] = next_name
            if next_type:
                params["StartRecordType"] = next_type
            if next_identifier:
                params["StartRecordIdentifier"] = next_identifier
            response = route53_client.list_resource_record_sets(**params)
            record_sets.extend(response.get("ResourceRecordSets") or [])
            if not response.get("IsTruncated"):
                break
            next_name = response.get("NextRecordName")
            next_type = response.get("NextRecordType")
            next_identifier = response.get("NextRecordIdentifier")
            if not (next_name and next_type):
                break
    except Exception:
        logger.warning("Could not get record sets for zone %s", hosted_zone_id)
        return None
    return record_sets


def _get_alarmed_health_check_ids() -> set[str] | None:
    """Health check ids used by a CloudWatch alarm in us-east-1; None when the lookup fails."""
    ids: set[str] = set()
    try:
        for page in cloudwatch_client.get_paginator("describe_alarms").paginate():
            for alarm in page.get("MetricAlarms") or []:
                dimension_lists = [alarm.get("Dimensions") or []] + [
                    ((m.get("MetricStat") or {}).get("Metric") or {}).get("Dimensions") or []
                    for m in alarm.get("Metrics") or []
                ]
                for dimensions in dimension_lists:
                    ids.update(
                        d["Value"] for d in dimensions
                        if d.get("Name") == "HealthCheckId" and d.get("Value")
                    )
    except Exception:
        logger.warning("Could not list CloudWatch alarms for Route 53 health checks")
        return None
    return ids


def _get_zone_query_count(hosted_zone_id: str, days: int) -> float | None:
    """DNSQueries sum from CloudWatch (us-east-1, public zones); None when there are no
    datapoints or the query fails (do not assume zero)."""
    try:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=days)
        # Clean up hosted zone ID (remove /hostedzone/ prefix if present)
        clean_zone_id = hosted_zone_id.replace("/hostedzone/", "", 1)
        response = cloudwatch_client.get_metric_statistics(
            Namespace="AWS/Route53",
            MetricName="DNSQueries",
            Dimensions=[{"Name": "HostedZoneId", "Value": clean_zone_id}],
            StartTime=start_time,
            EndTime=end_time,
            Period=86400,  # Daily
            Statistics=["Sum"],
        )
        datapoints = response.get("Datapoints") or []
        if not datapoints:
            return None
        return js_round(sum(dp.get("Sum") or 0 for dp in datapoints))
    except Exception:
        # CloudWatch metrics might not be available for all zones
        logger.warning("Could not get query metrics for zone %s", hosted_zone_id)
        return None
