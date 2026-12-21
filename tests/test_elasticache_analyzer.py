import json
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from aws_finops_agent.analyzers.elasticache_analyzer import ElastiCacheAnalyzer
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.models import ActiveService
from aws_finops_agent.services.analyzer_registry import BUILT_IN_ANALYZERS, AnalyzerRegistry
from aws_finops_agent.services.aws_pricing_service import clear_price_cache

pytestmark = pytest.mark.usefixtures("aws_env")

METRICS = ["CPUUtilization", "DatabaseMemoryUsagePercentage", "CurrConnections",
           "NetworkBytesIn", "Evictions"]


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_price_cache()
    yield
    clear_price_cache()


def stub_account(stack: ExitStack, ctx: ScanContext, cluster: dict, price=None, datapoints=None):
    """One cluster, no replication groups, and the given metric datapoints per metric name."""
    cache = stack.enter_context(Stubber(ctx.regional_client("elasticache")))
    cache.add_response("describe_cache_clusters", {"CacheClusters": [cluster]})
    cache.add_response("describe_replication_groups", {"ReplicationGroups": []})
    pricing = stack.enter_context(Stubber(ctx.pricing()))
    if price is None:
        pricing.add_client_error("get_products", "AccessDeniedException", "AccessDenied")
    else:
        pricing.add_response("get_products", {"PriceList": [price]})
    cloudwatch = stack.enter_context(Stubber(ctx.regional_client("cloudwatch")))
    for name in METRICS:
        cloudwatch.add_response(
            "get_metric_statistics",
            {"Datapoints": (datapoints or {}).get(name, [])},
            {"Namespace": "AWS/ElastiCache", "MetricName": name, "Dimensions": ANY,
             "StartTime": ANY, "EndTime": ANY, "Period": 3600, "Statistics": ["Average", "Sum"]},
        )


IDLE_REDIS = {"CacheClusterId": "c1", "CacheNodeType": "cache.r6g.large", "NumCacheNodes": 1,
              "Engine": "redis", "EngineVersion": "6.2"}
# Measured zero use: one datapoint of 0 for every metric.
IDLE = {name: [{"Average": 0.0, "Sum": 0.0}] for name in METRICS}


def scan(ctx: ScanContext):
    registry = AnalyzerRegistry(catalog=BUILT_IN_ANALYZERS)
    registry.register_analyzers_for_services(["Amazon ElastiCache"])
    return registry.analyze_service(
        ctx,
        ActiveService(service_name="Amazon ElastiCache", aws_service_code="", monthly_cost=100,
                      usage_quantity=0, currency="USD", has_analyzer=True),
    )


class TestPricingSource:
    def test_marks_a_price_list_price_as_price_list(self):
        price = json.dumps(
            {"terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": "0.2"}}}}}}}
        )
        ctx = ScanContext(region="eu-west-1")
        with ExitStack() as stack:
            stub_account(stack, ctx, IDLE_REDIS, price=price, datapoints=IDLE)
            result = scan(ctx)
        assert [(w.resource_id, w.estimated_monthly_cost, w.price_source)
                for w in result.waste_detected] == [("c1", 0.2 * 730, "price-list")]

    def test_falls_back_to_the_embedded_table_as_legacy_table_when_the_price_list_fails(self):
        ctx = ScanContext(region="eu-west-1")
        with ExitStack() as stack:
            stub_account(stack, ctx, IDLE_REDIS, datapoints=IDLE)
            result = scan(ctx)
        assert [(w.resource_id, w.estimated_monthly_cost, w.price_source)
                for w in result.waste_detected] == [("c1", 72, "legacy-table")]
        assert result.waste_detected[0].description == (
            "Idle ElastiCache cluster: CPU 0.0%, memory 0.0%, connections 0"
        )


class TestFindings:
    def test_busy_old_redis_7_cluster_gets_valkey_and_reserved_node_recommendations(self):
        ctx = ScanContext(region="eu-west-1")
        cluster = {**IDLE_REDIS, "EngineVersion": "7.1",
                   "CacheClusterCreateTime": datetime.now(timezone.utc) - timedelta(days=60)}
        busy = {"CPUUtilization": [{"Average": 50.0}], "CurrConnections": [{"Average": 10.0}]}
        with ExitStack() as stack:
            stub_account(stack, ctx, cluster, datapoints=busy)
            with scan_scope(ctx):
                result = ElastiCacheAnalyzer().analyze()
        assert [(r.recommended_configuration, r.estimated_monthly_savings, r.commitment)
                for r in result.recommendations] == [
            ("Valkey cache.r6g.large (same spec, ~20% lower cost)", pytest.approx(72 * 0.20), None),
            ("1-year Reserved Node cache.r6g.large", 72 * 0.30, True),
        ]
        # The Valkey saving is a fraction of the Redis price, not a Valkey quote.
        assert [r.evidence for r in result.recommendations] == ["share", "share"]

    def test_no_datapoints_is_not_idle(self):
        ctx = ScanContext(region="eu-west-1")
        with ExitStack() as stack:
            stub_account(stack, ctx, IDLE_REDIS)
            with scan_scope(ctx):
                result = ElastiCacheAnalyzer().analyze()
        assert result.waste_detected == []
        assert result.recommendations == []

    def test_missing_network_bytes_is_not_idle(self):
        ctx = ScanContext(region="eu-west-1")
        datapoints = {**IDLE, "NetworkBytesIn": []}
        with ExitStack() as stack:
            stub_account(stack, ctx, IDLE_REDIS, datapoints=datapoints)
            with scan_scope(ctx):
                result = ElastiCacheAnalyzer().analyze()
        assert result.waste_detected == []

    def test_a_denied_describe_call_raises_for_the_registry(self):
        ctx = ScanContext(region="eu-west-1")
        with Stubber(ctx.regional_client("elasticache")) as cache, scan_scope(ctx):
            cache.add_client_error("describe_cache_clusters", "AccessDenied", "denied")
            with pytest.raises(ClientError):
                ElastiCacheAnalyzer().analyze()
