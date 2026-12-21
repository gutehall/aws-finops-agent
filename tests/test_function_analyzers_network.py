"""Stubber-driven smoke tests: one finding path per network, messaging and storage analyzer."""

import logging
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY, Stubber

from aws_finops_agent.analyzers import vpc_analyzer
from aws_finops_agent.analyzers.apigateway_analyzer import analyze_api_gateways
from aws_finops_agent.analyzers.backup_analyzer import analyze_backup_services
from aws_finops_agent.analyzers.function_adapter import FunctionBasedAnalyzerAdapter
from aws_finops_agent.analyzers.directconnect_analyzer import analyze_direct_connect
from aws_finops_agent.analyzers.ecr_analyzer import analyze_ecr_repositories
from aws_finops_agent.analyzers.elb_analyzer import analyze_load_balancers
from aws_finops_agent.analyzers import messaging_analyzer
from aws_finops_agent.analyzers.messaging_analyzer import (
    METRIC_WINDOW_DAYS,
    analyze_messaging_services,
    clear_sqs_price_cache,
)
from aws_finops_agent.analyzers.mq_analyzer import analyze_mq_brokers
from aws_finops_agent.analyzers.msk_analyzer import analyze_msk_clusters
from aws_finops_agent.analyzers.networking_analyzer import analyze_networking_services
from aws_finops_agent.analyzers.route53_analyzer import analyze_route53
from aws_finops_agent.analyzers.storage_analyzer import analyze_storage_services
from aws_finops_agent.analyzers.workflow_analyzer import (
    StepFunctionMetrics,
    _should_optimize_state_machine_type,
    analyze_workflow_services,
)
from aws_finops_agent.utils.js_number import to_fixed
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.analyzer_registry import BUILT_IN_ANALYZERS, assemble_findings
from aws_finops_agent.services.aws_pricing_service import clear_price_cache

pytestmark = pytest.mark.usefixtures("aws_env")

NOW = datetime.now(timezone.utc)


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_price_cache()
    clear_sqs_price_cache()
    yield
    clear_price_cache()
    clear_sqs_price_cache()


@pytest.fixture
def ctx():
    return ScanContext(region="eu-west-1")


def _default(shape):
    kind = shape.type_name
    if kind == "structure":
        return _fill(shape, {})
    if kind == "list" and shape.metadata.get("min"):
        return [_default(shape.member) for _ in range(shape.metadata["min"])]
    return {
        "list": [], "map": {}, "string": "x", "integer": 0, "long": 0, "boolean": False,
        "double": 0.0, "float": 0.0, "blob": b"", "timestamp": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }[kind]


def _fill(shape, value):
    """`value` with every required member the output shape asks for filled with a dummy."""
    kind = shape.type_name
    if kind == "structure":
        out = dict(value)
        for name in shape.required_members:
            if name not in out:
                out[name] = _default(shape.members[name])
        return {k: _fill(shape.members[k], v) if k in shape.members else v for k, v in out.items()}
    if kind == "list":
        return [_fill(shape.member, v) for v in value]
    if kind == "map":
        return {k: _fill(shape.value, v) for k, v in value.items()}
    return value


class Stubs:
    """Stubbers for the clients a scan context hands out; responses get required fields filled."""

    def __init__(self, stack: ExitStack):
        self._stack = stack
        self._stubs = {}

    def client(self, client):
        key = id(client)
        if key not in self._stubs:
            self._stubs[key] = (client, self._stack.enter_context(Stubber(client)))
        return self._stubs[key]

    def ok(self, client, operation, response=None, params=None):
        client, stub = self.client(client)
        op = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[operation])
        stub.add_response(operation, _fill(op.output_shape, response or {}), params)

    def error(self, client, operation, code="AccessDenied"):
        self.client(client)[1].add_client_error(operation, code, "denied")

    def assert_done(self):
        for _, stub in self._stubs.values():
            stub.assert_no_pending_responses()


@pytest.fixture
def stubs():
    with ExitStack() as stack:
        yield Stubs(stack)


def datapoints(stubs, cloudwatch, *values, key="Average"):
    stubs.ok(cloudwatch, "get_metric_statistics", {"Datapoints": [{key: v} for v in values]})


def empty_metrics(stubs, cloudwatch, count):
    for _ in range(count):
        datapoints(stubs, cloudwatch)


# ---------------------------------------------------------------- API Gateway


def test_apigateway_reports_an_unused_cached_stage_with_legacy_pricing(ctx, stubs):
    apigw, cw, pricing = (
        ctx.regional_client("apigateway"), ctx.regional_client("cloudwatch"), ctx.pricing()
    )
    stubs.ok(apigw, "get_rest_apis", {"items": [{"id": "a1", "name": "api"}]})
    stubs.ok(apigw, "get_stages", {"item": [
        {"stageName": "prod", "cacheClusterEnabled": True, "tags": {"team": "a"}},
    ]})
    stubs.ok(ctx.regional_client("apigatewayv2"), "get_apis", {"Items": []})
    datapoints(stubs, cw, 0, key="Sum")  # Count: measured zero
    empty_metrics(stubs, cw, 7)
    stubs.error(pricing, "get_products")  # REST request price -> legacy table
    stubs.error(pricing, "get_products")  # cache price -> legacy table

    with scan_scope(ctx):
        [rec] = analyze_api_gateways()

    stubs.assert_done()
    cost = 0.02 * 730
    # Changed on purpose: needs a measured zero Count, and is MEDIUM (was HIGH).
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("a1/prod", "TERMINATE", "MEDIUM")
    assert rec.estimated_monthly_savings == pytest.approx(cost)
    assert rec.price_source == "legacy-table"
    assert rec.tags == {"team": "a"}
    assert rec.recommended_configuration["estimatedSavings"] == "$14.60/month"
    assert rec.reasoning == (
        "API stage has received 0 requests in the last 7 days. Consider removing if no "
        "longer needed."
    )


def test_apigateway_reports_an_unused_http_api_stage(ctx, stubs):
    apigw, v2, cw = (
        ctx.regional_client("apigateway"),
        ctx.regional_client("apigatewayv2"),
        ctx.regional_client("cloudwatch"),
    )
    stubs.ok(apigw, "get_rest_apis", {"items": []})
    stubs.ok(v2, "get_apis", {"Items": [{"ApiId": "h1", "ProtocolType": "HTTP"}]})
    stubs.ok(v2, "get_stages", {"Items": [{"StageName": "prod"}]}, {"ApiId": "h1"})
    datapoints(stubs, cw, 0, key="Sum")  # Count: measured zero

    with scan_scope(ctx):
        [rec] = analyze_api_gateways()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("h1/prod", "TERMINATE", "MEDIUM")
    assert rec.estimated_monthly_savings == 0
    assert "HTTP API stage" in rec.reasoning


def test_apigateway_http_api_without_count_datapoints_is_not_unused(ctx, stubs):
    apigw, v2, cw = (
        ctx.regional_client("apigateway"),
        ctx.regional_client("apigatewayv2"),
        ctx.regional_client("cloudwatch"),
    )
    stubs.ok(apigw, "get_rest_apis", {"items": []})
    stubs.ok(v2, "get_apis", {"Items": [{"ApiId": "h1", "ProtocolType": "HTTP"}]})
    stubs.ok(v2, "get_stages", {"Items": [{"StageName": "prod"}]}, {"ApiId": "h1"})
    datapoints(stubs, cw)  # no Count datapoints

    with scan_scope(ctx):
        recs = analyze_api_gateways()

    stubs.assert_done()
    assert recs == []


# ---------------------------------------------------------------- VPC


def test_vpc_reports_a_pending_peering_without_duplicating_nat(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    stubs.ok(ec2, "describe_vpc_peering_connections", {"VpcPeeringConnections": [{
        "VpcPeeringConnectionId": "pcx-1",
        "Status": {"Code": "pending-acceptance"},
        "RequesterVpcInfo": {"VpcId": "vpc-a"},
        "AccepterVpcInfo": {"VpcId": "vpc-b"},
    }]})
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": []})  # no multi-AZ VPC: no data transfer check

    with scan_scope(ctx):
        [peering] = vpc_analyzer.analyze_vpc()

    stubs.assert_done()
    assert (peering.resource_id, peering.resource_type, peering.action_type) == (
        "pcx-1", "VPC_PEERING", "TERMINATE",
    )
    assert peering.current_configuration == {
        "status": "pending-acceptance", "requesterVpc": "vpc-a", "accepterVpc": "vpc-b",
    }


def _active_peering(requester, accepter):
    return {"VpcPeeringConnections": [{
        "VpcPeeringConnectionId": "pcx-1",
        "Status": {"Code": "active"},
        "RequesterVpcInfo": {"VpcId": "vpc-a", **requester},
        "AccepterVpcInfo": {"VpcId": "vpc-b", **accepter},
    }]}


def test_vpc_peering_to_another_account_is_not_orphaned(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    # The peer's route tables are not visible here: no orphan finding, no route lookup.
    stubs.ok(ec2, "describe_vpc_peering_connections", _active_peering(
        {"OwnerId": "111111111111", "Region": "eu-west-1"},
        {"OwnerId": "222222222222", "Region": "eu-west-1"},
    ))
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": []})

    with scan_scope(ctx):
        assert vpc_analyzer.analyze_vpc() == []
    stubs.assert_done()


def test_vpc_peering_route_lookup_failure_raises(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    local = {"OwnerId": "111111111111", "Region": "eu-west-1"}
    stubs.ok(ec2, "describe_vpc_peering_connections", _active_peering(local, local))
    stubs.error(ec2, "describe_route_tables")

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        vpc_analyzer.analyze_vpc()


def test_vpc_peering_route_lookup_failure_warns_through_the_adapter(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    local = {"OwnerId": "111111111111", "Region": "eu-west-1"}
    stubs.ok(ec2, "describe_vpc_peering_connections", {"VpcPeeringConnections": [
        {
            "VpcPeeringConnectionId": "pcx-pending",
            "Status": {"Code": "pending-acceptance"},
            "RequesterVpcInfo": {"VpcId": "vpc-a"},
            "AccepterVpcInfo": {"VpcId": "vpc-b"},
        },
        {
            "VpcPeeringConnectionId": "pcx-active",
            "Status": {"Code": "active"},
            "RequesterVpcInfo": {"VpcId": "vpc-a", **local},
            "AccepterVpcInfo": {"VpcId": "vpc-b", **local},
        },
    ]})
    stubs.error(ec2, "describe_route_tables")
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": []})

    with scan_scope(ctx):
        result = FunctionBasedAnalyzerAdapter("VPC", vpc_analyzer.analyze_vpc).analyze()

    stubs.assert_done()
    assert result.analyzed is True
    assert [w.resource_id for w in result.waste_detected] == ["pcx-pending"]
    assert any("skipped pcx-active" in warning for warning in result.warnings)


# ---------------------------------------------------------------- ELB


def _web_alb(stubs, elb, target_state="healthy"):
    stubs.ok(elb, "describe_load_balancers", {"LoadBalancers": [{
        "LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/web/123",
        "LoadBalancerName": "web",
        "Type": "application",
    }]})
    stubs.ok(elb, "describe_target_groups", {"TargetGroups": [{"TargetGroupArn": "arn:tg"}]})
    if target_state is None:
        stubs.error(elb, "describe_target_health")
    else:
        stubs.ok(elb, "describe_target_health", {"TargetHealthDescriptions": [
            {"TargetHealth": {"State": target_state}},
        ]})


def test_elb_reports_no_healthy_targets_once(ctx, stubs):
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    _web_alb(stubs, elb, "unhealthy")
    datapoints(stubs, cw, 0)
    datapoints(stubs, cw, 0, key="Sum")

    with scan_scope(ctx):
        [unhealthy] = analyze_load_balancers()  # no second TERMINATE for idle use

    stubs.assert_done()
    assert (unhealthy.action_type, unhealthy.confidence) == ("TERMINATE", "HIGH")
    assert unhealthy.estimated_monthly_savings == pytest.approx(0.0225 * 730)


def test_elb_reports_measured_idle_usage(ctx, stubs):
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    _web_alb(stubs, elb)
    datapoints(stubs, cw, 0)
    datapoints(stubs, cw, 0, key="Sum")

    with scan_scope(ctx):
        [idle] = analyze_load_balancers()

    assert (idle.action_type, idle.confidence) == ("TERMINATE", "MEDIUM")
    assert idle.current_configuration["processedBytes"] == "0.00 MB"
    assert idle.reasoning == (
        "Load balancer has very low usage (0.00 avg connections, 0.00 MB processed in 7 days). "
        "Consider removing if not needed."
    )


def test_elb_without_datapoints_is_not_idle(ctx, stubs):
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    _web_alb(stubs, elb)
    empty_metrics(stubs, cw, 1)
    stubs.error(cw, "get_metric_statistics")

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_load_balancers()
    stubs.assert_done()


def test_elb_raises_when_target_health_cannot_be_read(ctx, stubs):
    _web_alb(stubs, ctx.regional_client("elbv2"), target_state=None)
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_load_balancers()


def test_elb_estimates_lcu_cost_from_average_gb_per_hour(ctx, stubs):
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    stubs.ok(elb, "describe_load_balancers", {"LoadBalancers": [{
        "LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/web/123",
        "LoadBalancerName": "web",
        "Type": "application",
    }]})
    stubs.ok(elb, "describe_target_groups", {"TargetGroups": [{"TargetGroupArn": "arn:tg"}]})
    stubs.ok(elb, "describe_target_health", {"TargetHealthDescriptions": [
        {"TargetHealth": {"State": "unhealthy"}},
    ]})
    datapoints(stubs, cw, 50)  # ActiveConnectionCount
    datapoints(stubs, cw, 168 * 1024**3, key="Sum")  # ProcessedBytes: 1 GB/hour for 7 days

    with scan_scope(ctx):
        unhealthy = analyze_load_balancers()[0]

    stubs.assert_done()
    assert unhealthy.action_type == "TERMINATE"
    assert unhealthy.estimated_monthly_savings == pytest.approx(0.0225 * 730 + 0.008 * 730)


def test_elb_raises_when_load_balancers_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("elbv2"), "describe_load_balancers")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_load_balancers()


def test_elb_one_balancer_failure_warns_through_the_adapter(ctx, stubs):
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    stubs.ok(elb, "describe_load_balancers", {"LoadBalancers": [
        {
            "LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/web/123",
            "LoadBalancerName": "web",
            "Type": "application",
        },
        {
            "LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/api/456",
            "LoadBalancerName": "api",
            "Type": "application",
        },
    ]})
    stubs.ok(elb, "describe_target_groups", {"TargetGroups": [{"TargetGroupArn": "arn:tg"}]})
    stubs.ok(elb, "describe_target_health", {"TargetHealthDescriptions": [
        {"TargetHealth": {"State": "unhealthy"}},
    ]})
    datapoints(stubs, cw, 0)
    datapoints(stubs, cw, 0, key="Sum")
    stubs.error(elb, "describe_target_groups")

    with scan_scope(ctx):
        result = FunctionBasedAnalyzerAdapter("ELB", analyze_load_balancers).analyze()

    stubs.assert_done()
    assert result.analyzed is True
    assert [w.resource_id for w in result.waste_detected] == ["web"]
    assert any("skipped api" in warning for warning in result.warnings)


# ---------------------------------------------------------------- Route 53


_R53_ZONES = {"HostedZones": [
    {"Id": "/hostedzone/Z1", "Name": "example.com.", "CallerReference": "c"},
]}
_R53_NS_SOA = {"ResourceRecordSets": [
    {"Name": "example.com.", "Type": "NS", "TTL": 172800},
    {"Name": "example.com.", "Type": "SOA", "TTL": 900},
]}


def _dns_queries(stubs, cw, response):
    stubs.ok(cw, "get_metric_statistics", response, params={
        "Namespace": "AWS/Route53", "MetricName": "DNSQueries",
        "Dimensions": [{"Name": "HostedZoneId", "Value": "Z1"}],
        "StartTime": ANY, "EndTime": ANY,
        "Period": 86400, "Statistics": ["Sum"],
    })


def test_route53_uses_global_clients_and_reports_an_empty_unqueried_zone(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    # Zones, record sets and DNSQueries are each fetched once per run.
    stubs.ok(r53, "list_hosted_zones", _R53_ZONES)
    stubs.ok(r53, "list_resource_record_sets", _R53_NS_SOA)
    _dns_queries(stubs, cw, {"Datapoints": [{"Sum": 0.0}]})  # measured zero queries
    stubs.ok(r53, "list_health_checks", {"HealthChecks": []})

    with scan_scope(ctx):
        [rec] = analyze_route53()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence) == (
        "/hostedzone/Z1", "TERMINATE", "high",
    )
    assert rec.estimated_monthly_savings == 0.5
    assert rec.tags == {"zoneId": "/hostedzone/Z1", "zoneName": "example.com."}
    assert rec.reasoning == (
        'Hosted zone "example.com." has only 2 records (likely just NS and SOA) with zero '
        "queries in 30 days. Consider deleting if no longer needed."
    )


def test_route53_zone_without_dns_query_datapoints_is_not_unused(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    stubs.ok(r53, "list_hosted_zones", _R53_ZONES)
    stubs.ok(r53, "list_resource_record_sets", _R53_NS_SOA)
    _dns_queries(stubs, cw, {"Datapoints": []})
    stubs.ok(r53, "list_health_checks", {"HealthChecks": []})

    with scan_scope(ctx):
        assert analyze_route53() == []
    stubs.assert_done()


def test_route53_private_zone_gets_no_query_based_finding(ctx, stubs):
    r53 = ctx.global_client("route53")
    stubs.ok(r53, "list_hosted_zones", {"HostedZones": [{
        "Id": "/hostedzone/Z1", "Name": "example.com.", "CallerReference": "c",
        "Config": {"PrivateZone": True},
    }]})
    stubs.ok(r53, "list_resource_record_sets", _R53_NS_SOA)
    stubs.ok(r53, "list_health_checks", {"HealthChecks": []})

    with scan_scope(ctx):
        assert analyze_route53() == []  # no CloudWatch call at all
    stubs.assert_done()


def _health_check(hc_id, **config):
    return {"Id": hc_id, "CallerReference": hc_id, "HealthCheckVersion": 1,
            "HealthCheckConfig": {"Type": "HTTPS", **config}}


def test_route53_record_listing_failure_gives_no_zone_or_orphan_finding(ctx, stubs):
    r53 = ctx.global_client("route53")
    stubs.ok(r53, "list_hosted_zones", _R53_ZONES)
    stubs.error(r53, "list_resource_record_sets")

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_route53()
    stubs.assert_done()


def test_route53_health_check_used_by_alarm_or_parent_is_not_orphaned(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    stubs.ok(r53, "list_hosted_zones", {"HostedZones": []})
    stubs.ok(r53, "list_health_checks", {"HealthChecks": [
        _health_check("alarmed"),
        _health_check("child"),
        _health_check("parent", Type="CALCULATED", ChildHealthChecks=["child"]),
        _health_check("orphan"),
    ]})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": [
        {"AlarmName": "a", "Dimensions": [{"Name": "HealthCheckId", "Value": "alarmed"}]},
        {"AlarmName": "p", "Dimensions": [{"Name": "HealthCheckId", "Value": "parent"}]},
    ]})

    with scan_scope(ctx):
        [rec] = analyze_route53()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence, rec.estimated_monthly_savings) == (
        "orphan", "TERMINATE", "medium", 0.75,
    )


def test_route53_no_orphaned_health_checks_when_alarms_cannot_be_listed(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    stubs.ok(r53, "list_hosted_zones", {"HostedZones": []})
    stubs.ok(r53, "list_health_checks", {"HealthChecks": [_health_check("hc1")]})
    stubs.error(cw, "describe_alarms")

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_route53()
    stubs.assert_done()


def test_route53_alarm_lookup_failure_warns_through_the_adapter(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    stubs.ok(r53, "list_hosted_zones", {"HostedZones": []})
    stubs.ok(r53, "list_health_checks", {"HealthChecks": [_health_check("hc1")]})
    stubs.error(cw, "describe_alarms")

    with scan_scope(ctx):
        result = FunctionBasedAnalyzerAdapter("Route 53", analyze_route53).analyze()

    stubs.assert_done()
    assert result.analyzed is True
    assert result.waste_detected == []
    assert result.warnings
    assert any("skipped" in warning for warning in result.warnings)


def test_route53_cname_to_alias_saving_is_graded_share(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    stubs.ok(r53, "list_hosted_zones", _R53_ZONES)
    stubs.ok(r53, "list_resource_record_sets", {"ResourceRecordSets": [
        *_R53_NS_SOA["ResourceRecordSets"],
        {"Name": "www.example.com.", "Type": "CNAME", "TTL": 300,
         "ResourceRecords": [{"Value": "d1.cloudfront.net"}]},
    ]})
    _dns_queries(stubs, cw, {"Datapoints": [{"Sum": 5000.0}]})
    stubs.ok(r53, "list_health_checks", {"HealthChecks": []})

    with scan_scope(ctx):
        [rec] = analyze_route53()

    assert (rec.resource_id, rec.evidence, rec.confidence) == (
        "/hostedzone/Z1/www.example.com.", "share", "medium",
    )


# ---------------------------------------------------------------- Direct Connect


def test_directconnect_reports_low_utilization_vpn_and_redundancy(ctx, stubs):
    dx, cw = ctx.regional_client("directconnect"), ctx.regional_client("cloudwatch")
    stubs.ok(dx, "describe_connections", {"connections": [{
        "connectionId": "dxcon-1", "connectionName": "dx", "bandwidth": "1Gbps",
        "connectionState": "available", "location": "EqDC2",
        "tags": [{"key": "team", "value": "net"}],
    }]})
    datapoints(stubs, cw, 1e6)  # egress: 0.10% of 1 Gbps
    datapoints(stubs, cw)  # ingress
    datapoints(stubs, cw, key="Sum")  # errors
    stubs.ok(dx, "describe_virtual_interfaces", {"virtualInterfaces": []})

    with scan_scope(ctx):
        terminate, vpn, redundancy = analyze_direct_connect()

    stubs.assert_done()
    assert (terminate.action_type, terminate.estimated_monthly_savings) == ("TERMINATE", 219)
    # Changed on purpose: a backup or failover connection is idle by design, so MEDIUM.
    assert terminate.confidence == "MEDIUM"
    assert terminate.reasoning == (
        "Connection has very low utilization (0.10% average) over the last 30 days. "
        "Consider terminating if not needed, unless it is a backup or failover connection."
    )
    assert terminate.tags == {"team": "net"}
    monthly_gb = (1e6 * 3600 / (8 * 1024**3)) / 30 * 30.4
    assert vpn.estimated_monthly_savings == pytest.approx(
        219 + monthly_gb * 0.02 - (36.5 + monthly_gb * 0.05)
    )
    assert (redundancy.resource_id, redundancy.confidence) == ("dx", "LOW")
    assert redundancy.recommended_configuration["additionalMonthlyCost"] == 219


def test_directconnect_bills_only_egress_and_skips_vpn_advice_without_data(ctx, stubs):
    dx, cw = ctx.regional_client("directconnect"), ctx.regional_client("cloudwatch")
    conn = {"connectionId": "dxcon-1", "connectionName": "dx", "bandwidth": "1Gbps",
            "connectionState": "available", "location": "EqDC2"}
    stubs.ok(dx, "describe_connections", {"connections": [conn]})
    datapoints(stubs, cw, 1e6)  # egress
    datapoints(stubs, cw, 5e8)  # ingress: free inbound, not data transfer out
    datapoints(stubs, cw, key="Sum")  # errors
    stubs.ok(dx, "describe_virtual_interfaces", {"virtualInterfaces": []})
    stubs.ok(dx, "describe_connections", {"connections": [conn]})
    empty_metrics(stubs, cw, 3)  # no datapoints: volume unknown
    stubs.ok(dx, "describe_virtual_interfaces", {"virtualInterfaces": []})

    with scan_scope(ctx):
        measured = analyze_direct_connect()
        unknown = analyze_direct_connect()

    stubs.assert_done()
    [vpn] = [r for r in measured if r.recommended_configuration.get("solution")]
    monthly_gb = (1e6 * 3600 / (8 * 1024**3)) / 30 * 30.4
    assert vpn.current_configuration["monthlyDataTransferGB"] == to_fixed(monthly_gb, 2)
    assert [r.action_type for r in unknown if r.action_type != "MODIFY"] == []
    assert not [r for r in unknown if r.recommended_configuration.get("solution")]


def test_directconnect_wraps_a_failed_listing(ctx, stubs):
    stubs.error(ctx.regional_client("directconnect"), "describe_connections")
    with scan_scope(ctx), pytest.raises(RuntimeError, match="^DirectConnect analysis failed: denied$"):
        analyze_direct_connect()


# ---------------------------------------------------------------- Transit Gateway


def test_networking_reports_a_transit_gateway_without_attachments(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    stubs.ok(ec2, "describe_transit_gateways", {"TransitGateways": [
        {"TransitGatewayId": "tgw-1", "State": "available", "Tags": [{"Key": "env", "Value": "p"}]},
        {"TransitGatewayId": "tgw-2", "State": "deleted"},
    ]})
    stubs.ok(ec2, "describe_transit_gateway_attachments", {"TransitGatewayAttachments": []})

    with scan_scope(ctx):
        [rec] = analyze_networking_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type) == (
        "tgw-1", "TRANSIT_GATEWAY", "TERMINATE",
    )
    assert rec.estimated_monthly_savings == 0
    assert rec.tags == {"env": "p"}
    assert rec.reasoning == (
        "Transit Gateway has no attachments. While an unattached Transit Gateway "
        "incurs no hourly charge, consider deleting it to keep network topology clean."
    )


def _tgw_with(stubs, ec2, *attachments):
    stubs.ok(ec2, "describe_transit_gateways", {"TransitGateways": [
        {"TransitGatewayId": "tgw-1", "State": "available"},
    ]})
    stubs.ok(ec2, "describe_transit_gateway_attachments", {"TransitGatewayAttachments": [
        {"TransitGatewayAttachmentId": a, "ResourceId": f"r-{a}", "ResourceType": kind,
         "State": "available"}
        for a, kind in attachments
    ]})


def test_networking_flags_only_measured_idle_vpc_attachments_at_medium(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _tgw_with(stubs, ec2, ("a-vpc", "vpc"), ("a-out", "vpc"), ("a-peer", "peering"),
              ("a-fail", "vpc"))
    datapoints(stubs, cw, 1e12, key="Sum")  # gateway BytesIn: high volume
    datapoints(stubs, cw, key="Sum")  # gateway BytesOut
    datapoints(stubs, cw, 0, key="Sum")  # a-vpc BytesIn: measured zero
    datapoints(stubs, cw, 0, key="Sum")  # a-vpc BytesOut: measured zero
    datapoints(stubs, cw, key="Sum")  # a-out BytesIn: none
    datapoints(stubs, cw, 1e9, key="Sum")  # a-out BytesOut: sends only
    datapoints(stubs, cw, 0, key="Sum")  # a-peer BytesIn
    datapoints(stubs, cw, 0, key="Sum")  # a-peer BytesOut
    stubs.error(cw, "get_metric_statistics")  # a-fail: AWS error, not idle

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_networking_services()
    stubs.assert_done()


def test_networking_gives_no_volume_advice_when_gateway_traffic_is_unknown(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _tgw_with(stubs, ec2, ("a-1", "vpc"))
    empty_metrics(stubs, cw, 2)  # gateway: no datapoints
    datapoints(stubs, cw, 5, key="Sum")  # a-1 BytesIn
    datapoints(stubs, cw, key="Sum")  # a-1 BytesOut

    with scan_scope(ctx):
        assert analyze_networking_services() == []  # no VPC peering comparison on 0 GB
    stubs.assert_done()


def test_networking_skips_a_gateway_whose_attachments_cannot_be_listed(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    stubs.ok(ec2, "describe_transit_gateways", {"TransitGateways": [
        {"TransitGatewayId": "tgw-1", "State": "available"},
    ]})
    stubs.error(ec2, "describe_transit_gateway_attachments")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_networking_services()
    stubs.assert_done()


# ---------------------------------------------------------------- SQS


def measured_zero_metrics(stubs, cw):
    """Sent, received, deleted and empty receives measured at zero; sizes without data."""
    for _ in range(4):
        datapoints(stubs, cw, 0, key="Sum")
    empty_metrics(stubs, cw, 2)


def test_messaging_reports_an_unused_queue_with_legacy_pricing(ctx, stubs):
    sqs, cw = ctx.regional_client("sqs"), ctx.regional_client("cloudwatch")
    url = "https://sqs.eu-west-1.amazonaws.com/1/jobs"
    stubs.ok(sqs, "list_queues", {"QueueUrls": [url]})
    stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "3"}})
    measured_zero_metrics(stubs, cw)
    stubs.error(ctx.pricing(), "get_products")  # no embedded SQS price -> legacy table

    with scan_scope(ctx):
        [rec] = analyze_messaging_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type) == ("jobs", "SQS", "TERMINATE")
    # Changed on purpose: an idle queue makes no billed requests ($0 waste), and a quiet
    # queue is a weak signal (MEDIUM, was HIGH with the ~$0 request cost).
    assert (rec.estimated_monthly_savings, rec.confidence) == (0, "MEDIUM")
    assert rec.current_configuration == {
        "queueType": "Standard", "messagesInQueue": 3, "monthlyCost": 0,
    }
    assert rec.price_source == "legacy-table"
    assert rec.reasoning == (
        "Queue has processed 0 messages in the last 7 days and has 3 messages waiting. "
        "Consider removing if no longer needed."
    )


def test_messaging_looks_up_the_sqs_price_once_per_queue_type_and_region(
    ctx, stubs, monkeypatch, caplog
):
    sqs, cw = ctx.regional_client("sqs"), ctx.regional_client("cloudwatch")
    base = "https://sqs.eu-west-1.amazonaws.com/1/"
    urls = [base + "a", base + "b", base + "c.fifo", base + "d.fifo"]
    stubs.ok(sqs, "list_queues", {"QueueUrls": urls})
    for _ in urls:
        stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "1"}})
        measured_zero_metrics(stubs, cw)
    fetch = []
    real = messaging_analyzer._fetch_sqs_pricing
    monkeypatch.setattr(
        messaging_analyzer, "_fetch_sqs_pricing",
        lambda queue_type, region: fetch.append((queue_type, region)) or real(queue_type, region),
    )
    # One failed Price List call per queue type: each falls back once and is not repeated.
    stubs.error(ctx.pricing(), "get_products")
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        recs = analyze_messaging_services()

    stubs.assert_done()
    assert len(recs) == 4
    assert fetch == [("standard", "eu-west-1"), ("fifo", "eu-west-1")]
    # The embedded SQS rate is used without a messaging warning.
    assert not [
        r for r in caplog.records
        if r.name.endswith("messaging_analyzer") and r.levelno >= logging.WARNING
    ]


def test_messaging_retries_a_price_lookup_that_raised(monkeypatch):
    calls = []

    def fetch(queue_type, region):
        calls.append(queue_type)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return real(queue_type, region)

    real = messaging_analyzer._fetch_sqs_pricing
    monkeypatch.setattr(messaging_analyzer, "_fetch_sqs_pricing", fetch)
    monkeypatch.setattr(messaging_analyzer, "get_config", lambda name: None)
    with pytest.raises(RuntimeError):
        messaging_analyzer._get_sqs_pricing("standard", "eu-west-1")
    first = messaging_analyzer._get_sqs_pricing("standard", "eu-west-1")
    assert messaging_analyzer._get_sqs_pricing("standard", "eu-west-1") is first
    assert calls == ["standard", "standard"]


def test_messaging_extrapolates_the_metric_window_to_30_days(ctx, stubs, monkeypatch):
    sqs, cw = ctx.regional_client("sqs"), ctx.regional_client("cloudwatch")
    url = "https://sqs.eu-west-1.amazonaws.com/1/jobs"
    stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "0"}})
    sums = {"NumberOfMessagesSent": 700, "NumberOfMessagesReceived": 0}
    for metric in (
        "NumberOfMessagesSent", "NumberOfMessagesReceived", "NumberOfMessagesDeleted",
        "NumberOfEmptyReceives", "SentMessageSize", "SizeOfMessagesReceived",
    ):
        points = [{"Sum": sums[metric], "Timestamp": NOW}] if metric in sums else []
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": points})
    monkeypatch.setattr(messaging_analyzer, "get_config", lambda name: None)

    with scan_scope(ctx):
        metrics = messaging_analyzer._get_sqs_queue_metrics(url)

    stubs.assert_done()
    assert METRIC_WINDOW_DAYS == 7
    # 700 requests in 7 days at the legacy $0.40 per million -> 3000 requests in 30 days.
    assert metrics.monthly_cost == pytest.approx(3000 * 0.0000004)


def test_messaging_keeps_polled_and_unmeasured_queues_and_bills_empty_receives(ctx, stubs):
    sqs, cw = ctx.regional_client("sqs"), ctx.regional_client("cloudwatch")
    base = "https://sqs.eu-west-1.amazonaws.com/1/"
    stubs.ok(sqs, "list_queues", {"QueueUrls": [base + "polled", base + "unknown"]})
    stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "0"}})
    for value in (0, 0, 0, 7_000_000):  # sent, received, deleted, empty receives
        datapoints(stubs, cw, value, key="Sum")
    empty_metrics(stubs, cw, 2)
    stubs.error(ctx.pricing(), "get_products")
    stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "0"}})
    empty_metrics(stubs, cw, 6)  # no datapoints at all: usage unknown, not zero

    with scan_scope(ctx):
        [rec] = analyze_messaging_services()

    stubs.assert_done()
    # The polled queue is not dead; its empty receives are billed requests.
    assert (rec.resource_id, rec.action_type) == ("polled", "MODIFY")
    assert rec.current_configuration["monthlyCost"] == pytest.approx(
        30_000_000 * 0.0000004
    )


# ---------------------------------------------------------------- Step Functions / EventBridge


def test_workflow_reports_a_failing_state_machine_and_an_unused_rule(ctx, stubs):
    sfn, events, cw = (
        ctx.regional_client("stepfunctions"), ctx.regional_client("events"),
        ctx.regional_client("cloudwatch"),
    )
    arn = "arn:aws:states:eu-west-1:1:stateMachine:flow"
    stubs.ok(sfn, "list_state_machines", {"stateMachines": [
        {"stateMachineArn": arn, "name": "flow", "type": "STANDARD", "creationDate": NOW},
    ]})
    stubs.ok(sfn, "describe_state_machine", {"stateMachineArn": arn, "type": "STANDARD"})
    datapoints(stubs, cw, 1000, key="Sum")  # ExecutionsStarted
    datapoints(stubs, cw)  # ExecutionsSucceeded
    datapoints(stubs, cw, 200, key="Sum")  # ExecutionsFailed
    empty_metrics(stubs, cw, 3)  # Aborted, TimedOut, ExecutionTime
    stubs.ok(events, "list_event_buses", {"EventBuses": [{"Name": "default"}]}, {"Limit": 100})
    stubs.ok(events, "list_rules", {"Rules": [{"Name": "nightly", "Arn": "arn:rule"}]},
             {"EventBusName": "default", "Limit": 50})
    stubs.ok(events, "describe_rule", {"State": "ENABLED"})
    datapoints(stubs, cw)  # Invocations
    datapoints(stubs, cw, 0, key="Sum")  # MatchedEvents: measured zero
    datapoints(stubs, cw)  # FailedInvocations
    stubs.ok(events, "list_archives", {"Archives": []}, {"Limit": 100})

    with scan_scope(ctx):
        flow, rule = analyze_workflow_services()

    stubs.assert_done()
    assert (flow.resource_type, flow.action_type) == ("STEP_FUNCTIONS", "MODIFY")
    assert flow.current_configuration["executionFailureRate"] == "20.0%"
    assert flow.reasoning.startswith("State machine has 20.0% execution failure rate.")
    assert (rule.resource_id, rule.resource_type, rule.action_type) == (
        "nightly", "EVENTBRIDGE", "TERMINATE",
    )
    # Changed on purpose: the window is 7 days (the text said 14); rules are not billed, so
    # $0 and MEDIUM; no faked target count.
    assert rule.reasoning == (
        "EventBridge rule has matched 0 events in the last 7 days and is currently ENABLED. "
        "Consider removing if no longer needed."
    )
    assert (rule.estimated_monthly_savings, rule.confidence) == (0, "MEDIUM")
    assert rule.current_configuration == {
        "state": "ENABLED", "eventBusName": "default", "matchedEvents": 0,
    }


def test_step_functions_type_change_needs_measured_duration():
    unknown = StepFunctionMetrics(
        state_machine_arn="arn", state_machine_name="flow", state_machine_type="STANDARD",
        executions_started=1000, executions_succeeded=1000, executions_failed=0,
        executions_aborted=0, executions_timed_out=0, average_execution_time=0,
        state_transitions=5000, tags={}, monthly_cost=10, analysis_date="",
        measured=True, duration_measured=False,
    )
    assert not _should_optimize_state_machine_type(unknown)
    measured = StepFunctionMetrics(
        state_machine_arn="arn", state_machine_name="flow", state_machine_type="STANDARD",
        executions_started=1000, executions_succeeded=1000, executions_failed=0,
        executions_aborted=0, executions_timed_out=0, average_execution_time=100,
        state_transitions=5000, tags={}, monthly_cost=10, analysis_date="",
        measured=True, duration_measured=True,
    )
    assert _should_optimize_state_machine_type(measured)


def test_workflow_reads_custom_bus_rules_and_skips_unmeasured_ones(ctx, stubs):
    sfn, events, cw = (
        ctx.regional_client("stepfunctions"), ctx.regional_client("events"),
        ctx.regional_client("cloudwatch"),
    )
    stubs.ok(sfn, "list_state_machines", {"stateMachines": []})
    stubs.ok(events, "list_event_buses", {"EventBuses": [{"Name": "default"}, {"Name": "orders"}]},
             {"Limit": 100})
    stubs.ok(events, "list_rules", {"Rules": []}, {"EventBusName": "default", "Limit": 50})
    stubs.ok(events, "list_rules", {"Rules": [{"Name": "paid", "Arn": "arn:paid",
                                               "EventBusName": "orders"}]},
             {"EventBusName": "orders", "Limit": 50})
    stubs.ok(events, "describe_rule", {"State": "ENABLED"})
    for metric in ("Invocations", "MatchedEvents", "FailedInvocations"):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
            "Namespace": "AWS/Events", "MetricName": metric, "StartTime": ANY, "EndTime": ANY,
            "Period": 3600, "Statistics": ["Sum", "Average"],
            "Dimensions": [{"Name": "EventBusName", "Value": "orders"},
                           {"Name": "RuleName", "Value": "paid"}],
        })
    stubs.ok(events, "list_archives", {"Archives": []}, {"Limit": 100})

    with scan_scope(ctx):
        assert analyze_workflow_services() == []  # no MatchedEvents datapoints: unknown
    stubs.assert_done()


def test_workflow_type_switch_is_a_monthly_share_without_the_old_factor_2():
    from aws_finops_agent.analyzers import workflow_analyzer as wf

    metrics = wf.StepFunctionMetrics(
        state_machine_arn="arn", state_machine_name="flow", state_machine_type="STANDARD",
        executions_started=700_000, executions_succeeded=700_000, executions_failed=0,
        executions_aborted=0, executions_timed_out=0, average_execution_time=1000,
        state_transitions=3_500_000, tags={}, monthly_cost=0, analysis_date="",
    )
    rec = wf._analyze_step_function(metrics)
    standard = 3_000_000 * 5 * 0.000025  # 3M executions a month x 5 transitions
    express = 3_000_000 * (0.000001 + 1.0 * (64 / 1024) * 0.00001667)
    assert rec.estimated_monthly_savings == pytest.approx(standard - express)
    assert (rec.evidence, rec.recommended_configuration) == (
        "share", {"stateMachineType": "EXPRESS"},
    )


def test_workflow_flags_eventbridge_archives_with_no_retention(ctx, stubs):
    sfn, events = ctx.regional_client("stepfunctions"), ctx.regional_client("events")
    stubs.ok(sfn, "list_state_machines", {"stateMachines": []})
    stubs.ok(events, "list_event_buses", {"EventBuses": []})
    stubs.ok(events, "list_rules", {"Rules": []}, {"EventBusName": "default", "Limit": 50})
    stubs.ok(events, "list_archives", {"Archives": [
        {"ArchiveName": "forever", "RetentionDays": 0, "SizeBytes": 4 * 1024**3, "EventCount": 12},
        {"ArchiveName": "unset", "SizeBytes": 1024**3},
        {"ArchiveName": "finite", "RetentionDays": 30, "SizeBytes": 8 * 1024**3},
    ]}, {"Limit": 100})

    with scan_scope(ctx):
        forever, unset = analyze_workflow_services()

    stubs.assert_done()
    assert (forever.resource_id, forever.resource_type, forever.action_type) == (
        "forever", "EVENTBRIDGE", "MODIFY",
    )
    assert forever.estimated_monthly_savings == pytest.approx(4 * 0.10 * 0.5)
    assert forever.reasoning == (
        "EventBridge archive has no retention and keeps events forever (4.00 GB, 12 events "
        "stored). Set a retention period (e.g., 30 days) so old events are deleted."
    )
    assert unset.resource_id == "unset"
    assert unset.current_configuration == {"retentionDays": "Never", "sizeGB": 1.0}


# ---------------------------------------------------------------- MSK


MSK_ARN = "arn:aws:kafka:eu-west-1:1:cluster/events/uuid-1"


def _msk_cluster(stubs, kafka, cw, brokers=6, zones=3):
    stubs.ok(kafka, "list_clusters", {"ClusterInfoList": [{"ClusterArn": MSK_ARN}]})
    stubs.ok(kafka, "describe_cluster", {"ClusterInfo": {
        "ClusterArn": MSK_ARN, "ClusterName": "events", "NumberOfBrokerNodes": brokers,
        "BrokerNodeGroupInfo": {"InstanceType": "kafka.m5.large",
                                "ClientSubnets": [f"subnet-{i}" for i in range(zones)]},
    }})
    cluster = {"Name": "Cluster Name", "Value": "events"}
    stubs.ok(cw, "list_metrics", {"Metrics": [
        {"Namespace": "AWS/Kafka", "MetricName": "BytesInPerSec",
         "Dimensions": [cluster, {"Name": "Broker ID", "Value": "1"}]},
        {"Namespace": "AWS/Kafka", "MetricName": "BytesInPerSec",  # topic level: ignored
         "Dimensions": [cluster, {"Name": "Broker ID", "Value": "1"},
                        {"Name": "Topic", "Value": "t"}]},
    ]}, {"Namespace": "AWS/Kafka", "MetricName": "BytesInPerSec", "Dimensions": [cluster]})


def test_msk_reports_an_idle_cluster_from_per_broker_metrics(ctx, stubs):
    kafka, cw = ctx.regional_client("kafka"), ctx.regional_client("cloudwatch")
    _msk_cluster(stubs, kafka, cw)
    for _ in range(3):  # BytesIn, BytesOut, MessagesIn for broker 1: measured zero
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 0.0}]}, {
            "Namespace": "AWS/Kafka", "MetricName": ANY, "StartTime": ANY, "EndTime": ANY,
            "Period": 3600, "Statistics": ["Average"],
            "Dimensions": [{"Name": "Cluster Name", "Value": "events"},
                           {"Name": "Broker ID", "Value": "1"}],
        })

    with scan_scope(ctx):
        idle, resize, review = analyze_msk_clusters()

    stubs.assert_done()
    # Changed on purpose: per-broker dimensions; the assumed $100/broker is share and an
    # idle cluster (maybe standby or DR) is MEDIUM; brokers stay a multiple of the 3 zones.
    assert (idle.action_type, idle.estimated_monthly_savings) == ("TERMINATE", 600)
    assert (idle.evidence, idle.confidence) == ("share", "MEDIUM")
    assert (resize.action_type, resize.estimated_monthly_savings) == ("RESIZE", 300)
    assert resize.evidence == "share"
    assert resize.reasoning == (
        "MSK cluster has low throughput (0.00 MB/s) with 6 brokers. Consider reducing to 3 "
        "broker(s)."
    )
    assert (review.action_type, review.estimated_monthly_savings) == ("MODIFY", 0)


def test_msk_without_broker_data_gives_no_finding(ctx, stubs):
    kafka, cw = ctx.regional_client("kafka"), ctx.regional_client("cloudwatch")
    _msk_cluster(stubs, kafka, cw)
    empty_metrics(stubs, cw, 3)  # broker listed, but no datapoints
    _msk_cluster(stubs, kafka, cw)
    stubs.error(cw, "get_metric_statistics")

    with scan_scope(ctx):
        assert analyze_msk_clusters() == []
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_msk_clusters()
    stubs.assert_done()


# ---------------------------------------------------------------- MQ


def _mq_broker(stubs, mq, **details):
    stubs.ok(mq, "list_brokers", {"BrokerSummaries": [{"BrokerId": "b-1"}]})
    stubs.ok(mq, "describe_broker", {"BrokerId": "b-1", "BrokerName": "orders",
                                     "HostInstanceType": "mq.m5.large", **details})


def _connections(stubs, cw, broker, *values, metric="CurrentConnectionsCount"):
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Maximum": v} for v in values]}, {
        "Namespace": "AWS/AmazonMQ", "MetricName": metric, "StartTime": ANY, "EndTime": ANY,
        "Period": 3600, "Statistics": ["Maximum"],
        "Dimensions": [{"Name": "Broker", "Value": broker}],
    })


def test_mq_reports_an_idle_broker_only_from_measured_connections(ctx, stubs):
    mq, cw = ctx.regional_client("mq"), ctx.regional_client("cloudwatch")
    # Active/standby ActiveMQ publishes per instance; neither had a connection.
    _mq_broker(stubs, mq, EngineType="ACTIVEMQ", DeploymentMode="ACTIVE_STANDBY_MULTI_AZ")
    _connections(stubs, cw, "orders-1", 0)
    _connections(stubs, cw, "orders-2", 0)
    # RabbitMQ with a client connected: in use.
    _mq_broker(stubs, mq, EngineType="RABBITMQ", DeploymentMode="SINGLE_INSTANCE")
    _connections(stubs, cw, "orders", 0, 3, metric="ConnectionCount")
    # No datapoints: usage unknown.
    _mq_broker(stubs, mq, EngineType="ActiveMQ", DeploymentMode="SINGLE_INSTANCE")
    _connections(stubs, cw, "orders")

    with scan_scope(ctx):
        [idle] = analyze_mq_brokers()
        assert analyze_mq_brokers() == []
        assert analyze_mq_brokers() == []

    stubs.assert_done()
    # Changed on purpose (was a fixed-$30 RESIZE built on MessagesIn, which Amazon MQ does
    # not publish): idle needs measured zero connections; the assumed $50 is share, MEDIUM.
    assert (idle.resource_id, idle.action_type, idle.estimated_monthly_savings) == (
        "b-1", "TERMINATE", 50,
    )
    assert (idle.evidence, idle.confidence) == ("share", "MEDIUM")


# ---------------------------------------------------------------- ECR


ECR_ARN = "arn:aws:ecr:eu-west-1:1:repository/app"


def _ecr_repo(stubs, ecr, *images):
    stubs.ok(ecr, "describe_repositories", {"repositories": [
        {"repositoryName": "app", "repositoryArn": ECR_ARN},
    ]})
    stubs.ok(ecr, "describe_images", {"imageDetails": list(images)})


def test_ecr_reports_a_stale_repository(ctx, stubs):
    ecr = ctx.regional_client("ecr")
    _ecr_repo(stubs, ecr,
              {"imagePushedAt": NOW - timedelta(days=200), "imageSizeInBytes": 1024**3},
              {"imagePushedAt": NOW - timedelta(days=100), "imageSizeInBytes": 1024**3,
               "lastRecordedPullTime": NOW - timedelta(days=95)})

    with scan_scope(ctx):
        [rec] = analyze_ecr_repositories()

    stubs.assert_done()
    # Changed on purpose: the size is the sum of imageSizeInBytes (no CloudWatch metric),
    # 2 GB at $0.10/GB. Shared layers make the sum an upper bound, so it is graded share.
    assert (rec.resource_id, rec.action_type, rec.estimated_monthly_savings) == (
        ECR_ARN, "TERMINATE", pytest.approx(0.2),
    )
    adapted = FunctionBasedAnalyzerAdapter("ECR", lambda: [rec]).analyze()
    [waste] = assemble_findings(adapted, BUILT_IN_ANALYZERS.analyzers["ecr"].pricing).waste_detected
    assert (waste.price_source, waste.evidence) == ("legacy-table", "share")
    assert rec.current_configuration == {
        "repositoryName": "app", "imageCount": 2, "lastImagePushedDaysAgo": 100,
        "oldestImagePushedDaysAgo": 200, "lastImagePulledDaysAgo": 95, "sizeGB": 2,
    }
    assert rec.reasoning == (
        'ECR repository "app" has no new images in 100 days (last pulled 95 days ago) and 2 '
        "total images. Consider deleting or cleaning up to reduce storage and scanning costs."
    )


def test_ecr_keeps_an_old_repository_that_is_still_pulled(ctx, stubs):
    ecr = ctx.regional_client("ecr")
    _ecr_repo(stubs, ecr, {"imagePushedAt": NOW - timedelta(days=300), "imageSizeInBytes": 1024**3,
                           "lastRecordedPullTime": NOW - timedelta(days=1)})
    with scan_scope(ctx):
        assert analyze_ecr_repositories() == []  # one image, in use: nothing stale
    stubs.assert_done()


def test_ecr_suggests_a_lifecycle_policy_only_without_one(ctx, stubs):
    ecr = ctx.regional_client("ecr")
    images = (
        {"imagePushedAt": NOW - timedelta(days=5), "imageSizeInBytes": 4 * 1024**3},
        {"imagePushedAt": NOW - timedelta(days=200), "imageSizeInBytes": 1024**3},
        {"imagePushedAt": NOW - timedelta(days=200), "imageSizeInBytes": 1024**3,
         "lastRecordedPullTime": NOW - timedelta(days=2)},  # old but still pulled
    )
    _ecr_repo(stubs, ecr, *images)
    stubs.error(ecr, "get_lifecycle_policy", "LifecyclePolicyNotFoundException")
    _ecr_repo(stubs, ecr, *images)
    stubs.ok(ecr, "get_lifecycle_policy", {"repositoryName": "app"}, {"repositoryName": "app"})
    _ecr_repo(stubs, ecr, *images)
    stubs.error(ecr, "get_lifecycle_policy", "AccessDeniedException")  # denied is not success

    with scan_scope(ctx):
        [rec] = analyze_ecr_repositories()
        assert analyze_ecr_repositories() == []
    with scan_scope(ctx), pytest.raises(Exception, match="AccessDenied"):
        analyze_ecr_repositories()

    stubs.assert_done()
    # Only the stale 1 GB image, not the whole 6 GB repository.
    assert (rec.action_type, rec.evidence) == ("MODIFY", "share")
    assert rec.estimated_monthly_savings == pytest.approx(0.1)
    assert rec.current_configuration["staleImageCount"] == 1


# ---------------------------------------------------------------- Storage


def _storage_calls(ctx, stubs, efs_systems=()):
    efs, fsx, s3 = (ctx.regional_client(s) for s in ("efs", "fsx", "s3"))
    stubs.ok(efs, "describe_file_systems", {"FileSystems": list(efs_systems)})
    return efs, fsx, s3


def test_storage_reports_a_measured_unused_efs_file_system(ctx, stubs):
    efs, fsx, s3 = _storage_calls(ctx, stubs, [{"FileSystemId": "fs-1"}])
    cw = ctx.regional_client("cloudwatch")
    for _ in range(3):  # StorageBytes, ClientConnections, PercentIOLimit: measured 0
        datapoints(stubs, cw, 0)
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": []})
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx):
        [rec] = analyze_storage_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type, rec.confidence) == (
        "fs-1", "EFS", "TERMINATE", "MEDIUM",
    )
    assert rec.price_source == "legacy-table"
    assert rec.reasoning == "EFS file system appears unused (no client connections, 0.00 GB)"


def test_storage_efs_without_metrics_is_not_unused(ctx, stubs):
    # Changed on purpose: no datapoints used to give a TERMINATE.
    efs, fsx, s3 = _storage_calls(ctx, stubs, [{"FileSystemId": "fs-1"}])
    empty_metrics(stubs, ctx.regional_client("cloudwatch"), 3)
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": []})
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx):
        assert analyze_storage_services() == []
    stubs.assert_done()


@pytest.mark.parametrize(("lifecycle", "expect_rec"), [
    ({"LifecyclePolicies": [{"TransitionToIA": "AFTER_30_DAYS"}]}, False),
    ({"LifecyclePolicies": []}, True),
])
def test_storage_efs_ia_advice_reads_the_lifecycle_policy(ctx, stubs, lifecycle, expect_rec):
    efs, fsx, s3 = _storage_calls(ctx, stubs, [
        {"FileSystemId": "fs-1", "LifeCycleState": "available"},
    ])
    cw = ctx.regional_client("cloudwatch")
    datapoints(stubs, cw, 500 * 1024**3)  # StorageBytes: 500 GB
    datapoints(stubs, cw, 3)  # ClientConnections
    datapoints(stubs, cw, 10)  # PercentIOLimit
    stubs.ok(efs, "describe_lifecycle_configuration", lifecycle)
    if expect_rec:
        stubs.error(ctx.pricing(), "get_products")
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": []})
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx):
        recs = analyze_storage_services()

    assert [r.resource_id for r in recs] == (["fs-1"] if expect_rec else [])


def test_storage_efs_denied_lifecycle_is_not_a_missing_policy(ctx, stubs):
    efs, fsx, s3 = _storage_calls(ctx, stubs, [
        {"FileSystemId": "fs-1", "LifeCycleState": "available"},
    ])
    cw = ctx.regional_client("cloudwatch")
    datapoints(stubs, cw, 500 * 1024**3)
    datapoints(stubs, cw, 3)
    datapoints(stubs, cw, 10)
    stubs.error(efs, "describe_lifecycle_configuration")
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": []})
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_storage_services()


def test_storage_fsx_writes_count_as_use_and_lustre_resize_is_share(ctx, stubs):
    efs, fsx, s3 = _storage_calls(ctx, stubs)
    cw = ctx.regional_client("cloudwatch")
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": [
        {"FileSystemId": "fs-0000small", "FileSystemType": "WINDOWS"},
        {"FileSystemId": "fs-000000big", "FileSystemType": "LUSTRE"},
    ]})
    datapoints(stubs, cw, 0)  # fs-0000small StorageBytes
    datapoints(stubs, cw, key="Sum")  # no reads
    datapoints(stubs, cw, 10 * 1024**2, key="Sum")  # 10 MB written: in use
    datapoints(stubs, cw, 2000 * 1024**3)  # fs-000000big: 2000 GB
    datapoints(stubs, cw, 0, key="Sum")
    datapoints(stubs, cw, 0, key="Sum")
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx):
        [rec] = analyze_storage_services()

    assert (rec.resource_id, rec.action_type, rec.evidence) == ("fs-000000big", "RESIZE", "share")


# ---------------------------------------------------------------- Backup


def test_backup_reports_old_recovery_points_and_no_recent_backup(ctx, stubs):
    backup, cw = ctx.regional_client("backup"), ctx.regional_client("cloudwatch")
    stubs.ok(backup, "list_backup_vaults", {"BackupVaultList": [{"BackupVaultName": "vault"}]})
    stubs.ok(backup, "list_recovery_points_by_backup_vault", {"RecoveryPoints": [
        {"RecoveryPointArn": f"arn:rp:{i}", "CreationDate": NOW - timedelta(days=100 + i)}
        for i in range(10)
    ] + [
        # Cold storage is priced at the cold rate.
        {"RecoveryPointArn": "arn:rp:cold", "CreationDate": NOW - timedelta(days=200),
         "BackupSizeInBytes": 10 * 1024**3,
         "CalculatedLifecycle": {"MoveToColdStorageAt": NOW - timedelta(days=100)}},
        # Already scheduled for deletion by its lifecycle: not counted.
        {"RecoveryPointArn": "arn:rp:expiring", "CreationDate": NOW - timedelta(days=150),
         "CalculatedLifecycle": {"DeleteAt": NOW + timedelta(days=5)}},
    ]})
    datapoints(stubs, cw)
    stubs.ok(backup, "list_backup_plans", {"BackupPlansList": []}, {"MaxResults": 100})

    with scan_scope(ctx):
        old, stale = analyze_backup_services()

    stubs.assert_done()
    assert (old.resource_id, old.action_type) == ("vault", "MODIFY")
    # Changed on purpose: $0.10 per sizeless point, cold storage at $0.01/GB, points with a
    # scheduled deletion left out; which points may go is a retention choice, so share.
    assert old.estimated_monthly_savings == pytest.approx(10 * 0.10 + 10 * 0.01)
    assert old.evidence == "share"
    assert old.current_configuration == {"recoveryPointsCount": 12, "oldRecoveryPointsCount": 11}
    assert stale.current_configuration == {"lastBackupDays": 100}
    assert stale.confidence == "LOW"


def test_backup_flags_plan_rules_that_never_delete_recovery_points(ctx, stubs):
    backup, cw = ctx.regional_client("backup"), ctx.regional_client("cloudwatch")
    stubs.ok(backup, "list_backup_vaults", {"BackupVaultList": [{"BackupVaultName": "vault"}]})
    stubs.ok(backup, "list_recovery_points_by_backup_vault", {"RecoveryPoints": [
        {"RecoveryPointArn": f"arn:rp:{i}", "CreationDate": NOW - timedelta(days=40 + i),
         "BackupSizeInBytes": 10 * 1024**3, "BackupVaultName": "vault",
         "CreatedBy": {"BackupPlanId": "forever", "BackupRuleId": "r-daily"}}
        for i in range(3)
    ] + [
        # Newer than the recommended 35-day delete-after: kept, not a saving.
        {"RecoveryPointArn": "arn:rp:new", "CreationDate": NOW - timedelta(days=2),
         "BackupSizeInBytes": 10 * 1024**3, "BackupVaultName": "vault",
         "CreatedBy": {"BackupPlanId": "forever", "BackupRuleId": "r-daily"}},
        # No size: $0.10 per point. Older than 90 days: left to the vault check.
        {"RecoveryPointArn": "arn:rp:nosize", "CreationDate": NOW - timedelta(days=50),
         "BackupVaultName": "vault",
         "CreatedBy": {"BackupPlanId": "forever", "BackupRuleId": "r-daily"}},
        {"RecoveryPointArn": "arn:rp:old", "CreationDate": NOW - timedelta(days=120),
         "BackupSizeInBytes": 100 * 1024**3,
         "CreatedBy": {"BackupPlanId": "forever", "BackupRuleId": "r-daily"}},
    ]})
    datapoints(stubs, cw)
    stubs.ok(backup, "list_backup_plans", {"BackupPlansList": [
        {"BackupPlanId": "forever", "BackupPlanName": "keep-all"},
        {"BackupPlanId": "finite", "BackupPlanName": "monthly"},
    ]}, {"MaxResults": 100})
    stubs.ok(backup, "get_backup_plan", {"BackupPlan": {"BackupPlanName": "keep-all", "Rules": [
        {"RuleName": "daily", "RuleId": "r-daily", "TargetBackupVaultName": "vault"},
        {"RuleName": "weekly", "RuleId": "r-weekly", "TargetBackupVaultName": "vault",
         "Lifecycle": {"MoveToColdStorageAfterDays": 30}},
    ]}}, {"BackupPlanId": "forever"})
    stubs.ok(backup, "get_backup_plan", {"BackupPlan": {"BackupPlanName": "monthly", "Rules": [
        {"RuleName": "m", "RuleId": "r-m", "TargetBackupVaultName": "vault",
         "Lifecycle": {"DeleteAfterDays": 35}},
    ]}}, {"BackupPlanId": "finite"})

    with scan_scope(ctx):
        [rec] = analyze_backup_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type) == ("forever", "BACKUP", "MODIFY")
    assert rec.confidence == "MEDIUM"
    # Changed on purpose: only points the 35-day delete-after would remove (35-90 days old),
    # not the recent ones; graded share.
    assert rec.estimated_monthly_savings == pytest.approx(30 * 0.05 + 0.10)
    assert rec.evidence == "share"
    assert rec.current_configuration == {
        "backupPlanName": "keep-all",
        "rulesWithoutDeleteAfter": ["daily", "weekly"],
        "recoveryPointsCount": 6,
    }


def test_backup_plan_lookup_failure_keeps_vault_findings_through_the_adapter(ctx, stubs):
    backup, cw = ctx.regional_client("backup"), ctx.regional_client("cloudwatch")
    stubs.ok(backup, "list_backup_vaults", {"BackupVaultList": [{"BackupVaultName": "vault"}]})
    stubs.ok(backup, "list_recovery_points_by_backup_vault", {"RecoveryPoints": [
        {"RecoveryPointArn": f"arn:rp:{i}", "CreationDate": NOW - timedelta(days=100 + i)}
        for i in range(10)
    ]})
    datapoints(stubs, cw)
    stubs.ok(backup, "list_backup_plans", {"BackupPlansList": [
        {"BackupPlanId": "forever", "BackupPlanName": "keep-all"},
    ]}, {"MaxResults": 100})
    stubs.error(backup, "get_backup_plan")

    with scan_scope(ctx):
        result = FunctionBasedAnalyzerAdapter("Backup", analyze_backup_services).analyze()

    stubs.assert_done()
    assert result.analyzed is True
    assert result.recommendations or result.waste_detected
    assert any("skipped forever" in warning for warning in result.warnings)


def test_backup_respects_a_locked_vault_minimum_retention():
    from aws_finops_agent.analyzers.backup_analyzer import _deletable_after

    point = {"CreationDate": NOW - timedelta(days=200)}
    locked = {"Locked": True, "MinRetentionDays": 365}
    assert _deletable_after(point, {}, NOW, 90)
    assert not _deletable_after(point, locked, NOW, 90)
    assert _deletable_after(point, {**locked, "Locked": False}, NOW, 90)


def test_apigateway_never_recommends_enabling_a_cache():
    # Changed on purpose (was test_apigateway_cache_savings_extrapolate_the_7_day_request_count):
    # cached responses are still billed requests, so enabling a cache saves nothing here.
    from aws_finops_agent.analyzers import apigateway_analyzer as gw

    metrics = _gw_metrics(request_count=7_000_000)
    assert not gw._should_optimize_cache(metrics, {"cacheClusterEnabled": False})
    unknown = _gw_metrics(request_count=0, measured=False)
    assert not gw._is_dead_api(unknown)  # no Count datapoints: traffic unknown


def _gw_metrics(**overrides):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw

    values = dict(
        api_id="a1", api_name="api", api_type="REST", stage="prod", request_count=0,
        cache_hit_count=0, cache_miss_count=0, integration_latency=0, latency=0, error_count=0,
        client_error_count=0, server_error_count=0, data_processed=0, tags={},
        monthly_cost=0, price_source="legacy-table", analysis_date="",
    )
    values.update(overrides)
    return gw.ApiGatewayMetrics(**values)


def _rest_api_method(stubs, apigw, method, usage_plans=()):
    stubs.ok(apigw, "get_resources", {"items": [{"id": "r1", "path": "/a",
                                                 "resourceMethods": {"GET": {}}}],
                                      "position": "p2"}, {"restApiId": "a1", "limit": 500})
    stubs.ok(apigw, "get_resources", {"items": [{"id": "r2", "path": "/b",
                                                 "resourceMethods": {"POST": {}}}]},
             {"restApiId": "a1", "limit": 500, "position": "p2"})
    stubs.ok(apigw, "get_method", {"httpMethod": "GET", **method},
             {"restApiId": "a1", "resourceId": "r1", "httpMethod": "GET"})
    stubs.ok(apigw, "get_method", {"httpMethod": "POST"},
             {"restApiId": "a1", "resourceId": "r2", "httpMethod": "POST"})
    stubs.ok(apigw, "get_usage_plans", {"items": list(usage_plans)}, {"limit": 500})


@pytest.mark.parametrize(("method", "plans", "compatible", "notes"), [
    # Declared method parameters alone are no blocker (pages of resources are all read).
    ({"requestParameters": {"method.request.path.id": True}}, (), True,
     "The API is compatible with HTTP APIs. 2 methods can be migrated."),
    ({}, ({"id": "u1", "apiStages": [{"apiId": "a1", "stage": "prod"}]},), False,
     "Not compatible: API keys or usage plans are used (HTTP APIs support neither)."),
    ({"requestValidatorId": "v1"}, (), False,
     "Not compatible: request validation is used (HTTP APIs do not validate requests)."),
    ({"methodIntegration": {"type": "AWS", "requestTemplates": {"application/json": "$input"}}},
     (), False, "Not compatible: mapping templates are used (HTTP APIs do not support them)."),
    ({"methodIntegration": {"type": "HTTP",
                            "requestParameters": {"integration.request.header.x": "'a'"}}},
     (), True, "Compatible with caveats: parameter mappings must be rewritten for HTTP APIs. "
     "Review the integrations before migrating."),
])
def test_apigateway_http_api_compatibility(ctx, stubs, method, plans, compatible, notes):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw

    _rest_api_method(stubs, ctx.regional_client("apigateway"), method, plans)
    with scan_scope(ctx):
        result = gw._is_http_api_compatible("a1")
    stubs.assert_done()
    assert (result["compatible"], result["notes"]) == (compatible, notes)


def _request_prices(monkeypatch):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw
    from aws_finops_agent.services.aws_pricing_service import legacy_price

    monkeypatch.setattr(gw, "_get_api_gateway_pricing", lambda kind, region: legacy_price(
        {"restApiRequests": 3.5e-6, "httpApiRequests": 1e-6}[kind]))


def test_apigateway_unknown_compatibility_gives_no_migration(ctx, stubs, monkeypatch):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw

    stubs.error(ctx.regional_client("apigateway"), "get_resources")
    _request_prices(monkeypatch)
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        gw._check_http_api_migration(
            {"id": "a1"}, _gw_metrics(request_count=70_000_000), "eu-west-1"
        )
    stubs.assert_done()


def test_apigateway_migration_text_is_english(monkeypatch):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw

    monkeypatch.setattr(gw, "_is_http_api_compatible", lambda api_id: {
        "compatible": True, "confidence": "HIGH", "notes": "The API is compatible."})
    _request_prices(monkeypatch)
    rec = gw._check_http_api_migration(
        {"id": "a1"}, _gw_metrics(request_count=7_000_000), "eu-west-1"
    )
    assert rec.reasoning == (
        "Migrate to an HTTP API to save 71.4% ($75.00/month). HTTP API requests cost less "
        "than REST API requests. The API is compatible."
    )
