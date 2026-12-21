"""ElastiCache Analyzer.

Analyzes ElastiCache clusters and replication groups for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.analyzers.partial_failures import (
    collect_partial_warnings,
    skip_failed_resource,
)
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

elasticache_client = regional_client("elasticache")
cloudwatch_client = regional_client("cloudwatch")

# Fallback monthly pricing by node family (eu-west-1 on-demand)
NODE_FAMILY_PRICING: dict[str, float] = {
    "cache.t3": 15,
    "cache.t4g": 13,
    "cache.m5": 50,
    "cache.m6g": 45,
    "cache.r5": 80,
    "cache.r6g": 72,
    "cache.r7g": 68,
}

# AWS lists Valkey node-based pricing at 20% less than Redis OSS (serverless ~33%)
REDIS_TO_VALKEY_SAVINGS_PCT = 0.20

# NetworkBytesIn threshold for idle detection: < 1000 bytes/hour average = effectively zero traffic
IDLE_NETWORK_BYTES_THRESHOLD = 1000

# Estimated savings from downsizing one node tier (conservative estimate)
DOWNSIZE_SAVINGS_ESTIMATE = 0.4

_DAY = timedelta(days=1)


def _node_family(node_type: str) -> str:
    return ".".join(node_type.split(".")[:2])


def _get_node_price(node_type: str, region: str, num_nodes: int) -> PriceQuote:
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            quote = get_pricing_service().quote_on_demand_price(
                "AmazonElastiCache", node_type, region
            )
            return PriceQuote(quote.price * num_nodes, quote.source)
        except Exception:
            pass  # fall through to legacy
    family = _node_family(node_type)
    return legacy_price(NODE_FAMILY_PRICING.get(family, 50) * num_nodes)


def _get_tag_map(tag_list: list[dict[str, Any]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for t in tag_list or []:
        if t.get("Key") and t.get("Value"):
            out[t["Key"]] = t["Value"]
    return out


def _get_metric(
    cluster_id: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/ElastiCache",
        MetricName=metric_name,
        Dimensions=[{"Name": "CacheClusterId", "Value": cluster_id}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,
        Statistics=["Average", "Sum"],
    )
    return list(response.get("Datapoints") or [])


def _avg(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(d.get("Average") or 0 for d in datapoints) / len(datapoints)


def _sum(datapoints: list[dict[str, Any]]) -> float:
    return float(sum(d.get("Sum") or 0 for d in datapoints))


class ElastiCacheAnalyzer:
    def __init__(self) -> None:
        self.service_name = "ElastiCache"
        self.version = "2.0.0"
        self.enabled = True
        self.priority = 5

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing ElastiCache clusters...")
        start = time.monotonic()
        clusters = self._get_all_clusters()
        groups = self._get_all_replication_groups()

        waste: list[WasteDetectionResult] = []
        recommendations: list[RightSizingRecommendation] = []
        total_cost = 0.0

        with collect_partial_warnings() as partial:
            for cluster in clusters:
                cluster_id = cluster.get("CacheClusterId")
                if not cluster_id:
                    continue
                try:
                    tags = _get_tag_map(cluster.get("TagList"))
                    # DescribeCacheClusters has no TagList; when absent the tags stay unknown for the
                    # join fallback.
                    record_identity(id=cluster_id, tags=cluster.get("TagList"))
                    if is_excluded(tags):
                        continue

                    region = scan_region()
                    node_type = cluster.get("CacheNodeType") or "cache.r6g.large"
                    num_nodes = cluster.get("NumCacheNodes")
                    if num_nodes is None:
                        num_nodes = 1
                    cost_quote = _get_node_price(node_type, region, num_nodes)
                    cost = cost_quote.price
                    total_cost += cost

                    end_time = datetime.now(timezone.utc)
                    window_start = end_time - 14 * _DAY

                    cpu = _get_metric(cluster_id, "CPUUtilization", window_start, end_time)
                    memory = _get_metric(cluster_id, "DatabaseMemoryUsagePercentage", window_start, end_time)
                    connections = _get_metric(cluster_id, "CurrConnections", window_start, end_time)
                    network_in = _get_metric(cluster_id, "NetworkBytesIn", window_start, end_time)
                    evictions = _get_metric(cluster_id, "Evictions", window_start, end_time)

                    avg_cpu = _avg(cpu)
                    avg_mem = _avg(memory)
                    avg_conn = _avg(connections)
                    total_evictions = _sum(evictions)
                    avg_net_in = _avg(network_in)

                    # No datapoints (new cluster, or a memcached cluster without the
                    # memory metric) is no evidence of low use: no idle or downsize finding.
                    has_usage = bool(cpu) and bool(memory)

                    # 1. Idle detection. Missing NetworkBytesIn is unknown traffic, not zero.
                    if (
                        has_usage
                        and bool(connections)
                        and bool(network_in)
                        and avg_cpu < 5
                        and avg_mem < 5
                        and avg_conn < 1
                        and avg_net_in < IDLE_NETWORK_BYTES_THRESHOLD
                    ):
                        waste.append(
                            WasteDetectionResult(
                                resource_id=cluster_id,
                                resource_type="ElastiCache Cluster",
                                waste_type="idle",
                                severity="high",
                                estimated_monthly_cost=cost,
                                price_source=cost_quote.source,
                                description=(
                                    f"Idle ElastiCache cluster: CPU {to_fixed(avg_cpu, 1)}%, "
                                    f"memory {to_fixed(avg_mem, 1)}%, connections {to_fixed(avg_conn, 0)}"
                                ),
                                recommendation="Terminate cluster if no longer needed.",
                                auto_remediable=False,
                            )
                        )
                        continue  # no point right-sizing an idle cluster

                    # 2. Right-size down
                    if has_usage and avg_cpu < 20 and avg_mem < 30:
                        node_family = _node_family(node_type)
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=cluster_id,
                                resource_type="ElastiCache Cluster",
                                current_configuration=node_type,
                                recommended_configuration=f"Smaller node in {node_family} family",
                                estimated_monthly_savings=cost * DOWNSIZE_SAVINGS_ESTIMATE,
                                evidence="share",  # assumed fraction: the smaller node is not priced
                                price_source=cost_quote.source,
                                confidence="medium",
                                reasoning=(
                                    f"Low utilization: CPU {to_fixed(avg_cpu, 1)}%, memory "
                                    f"{to_fixed(avg_mem, 1)}%. Downsize to next smaller node type."
                                ),
                            )
                        )

                    # 3. Right-size up (eviction pressure)
                    if total_evictions > 1000 * 14 and avg_mem > 75:
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=cluster_id,
                                resource_type="ElastiCache Cluster",
                                current_configuration=node_type,
                                recommended_configuration="Larger node in same family",
                                estimated_monthly_savings=0,  # Capacity upgrade (cost increase)
                                price_source=cost_quote.source,
                                confidence="medium",
                                reasoning=(
                                    f"High eviction rate ({to_fixed(total_evictions, 0)} total) with "
                                    f"{to_fixed(avg_mem, 1)}% memory. Upgrade to larger node type."
                                ),
                            )
                        )

                    # 4. Valkey migration (Redis OSS 7.x+ clusters only: Valkey requires Redis 7.0+
                    # compatibility)
                    engine_version: str = cluster.get("EngineVersion") or ""
                    if cluster.get("Engine") == "redis" and engine_version.startswith("7."):
                        recommendations.append(
                            RightSizingRecommendation(
                                resource_id=cluster_id,
                                resource_type="ElastiCache Cluster",
                                current_configuration=f"Redis {engine_version} {node_type}",
                                recommended_configuration=(
                                    f"Valkey {node_type} (same spec, ~20% lower cost)"
                                ),
                                estimated_monthly_savings=cost * REDIS_TO_VALKEY_SAVINGS_PCT,
                                evidence="share",  # a fraction of the Redis price, not a Valkey quote
                                price_source=cost_quote.source,
                                confidence="medium",
                                reasoning=(
                                    f"Redis {engine_version} cluster on {node_type}. Migrating to Valkey "
                                    "(same node type) reduces cost ~20%. Validate application "
                                    "compatibility before migrating."
                                ),
                            )
                        )

                    # 5. On-demand -> reserved
                    launch_time = cluster.get("CacheClusterCreateTime")
                    if launch_time:
                        age = datetime.now(timezone.utc) - launch_time
                        if age > 30 * _DAY:
                            recommendations.append(
                                RightSizingRecommendation(
                                    resource_id=cluster_id,
                                    resource_type="ElastiCache Cluster",
                                    current_configuration=f"On-demand {node_type}",
                                    recommended_configuration=f"1-year Reserved Node {node_type}",
                                    estimated_monthly_savings=cost * 0.30,
                                    evidence="share",
                                    price_source=cost_quote.source,
                                    commitment=True,
                                    confidence="medium",
                                    reasoning=(
                                        "Cluster has been running on-demand for > 30 days. "
                                        "Reserved nodes save ~30%."
                                    ),
                                )
                            )

                except Exception as error:
                    skip_failed_resource("ElastiCache", cluster_id, error)

            # 6. Replication overhead check
            for group in groups:
                group_id = group.get("ReplicationGroupId")
                if not group_id:
                    continue
                if len(group.get("MemberClusters") or []) == 1:
                    recommendations.append(
                        RightSizingRecommendation(
                            resource_id=group_id,
                            resource_type="ElastiCache Replication Group",
                            current_configuration="1 member cluster with replication enabled",
                            recommended_configuration="Regular cache cluster (no replication)",
                            estimated_monthly_savings=0,
                            confidence="low",
                            reasoning=(
                                "Replication group has only 1 member cluster. If replication is "
                                "not required, use a regular cache cluster."
                            ),
                        )
                    )

            return ServiceAnalysisResult(
                service_name=self.service_name,
                analyzed=True,
                resource_count=len(clusters),
                total_monthly_cost=total_cost,
                recommendations=recommendations,
                waste_detected=waste,
                metrics=ServiceMetrics(
                    idle_resources=sum(1 for w in waste if w.waste_type == "idle")
                ),
                analysis_time=(time.monotonic() - start) * 1000,
                warnings=list(partial),
            )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return self.analyze().waste_detected

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return self.analyze().recommendations

    def _get_all_clusters(self) -> list[dict[str, Any]]:
        clusters: list[dict[str, Any]] = []
        paginator = elasticache_client.get_paginator("describe_cache_clusters")
        for page in paginator.paginate(
            ShowCacheNodeInfo=True, PaginationConfig={"PageSize": 100}
        ):
            clusters.extend(page.get("CacheClusters") or [])
        return clusters

    def _get_all_replication_groups(self) -> list[dict[str, Any]]:
        groups: list[dict[str, Any]] = []
        paginator = elasticache_client.get_paginator("describe_replication_groups")
        for page in paginator.paginate(PaginationConfig={"PageSize": 100}):
            groups.extend(page.get("ReplicationGroups") or [])
        return groups
