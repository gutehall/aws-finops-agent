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
from aws_finops_agent.analyzers.workflow_analyzer import analyze_workflow_services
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
    empty_metrics(stubs, cw, 8)
    stubs.error(pricing, "get_products")  # REST request price -> legacy table
    stubs.error(pricing, "get_products")  # cache price -> legacy table

    with scan_scope(ctx):
        [rec] = analyze_api_gateways()

    stubs.assert_done()
    cost = 0.02 * 730
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("a1/prod", "TERMINATE", "HIGH")
    assert rec.estimated_monthly_savings == pytest.approx(cost)
    assert rec.price_source == "legacy-table"
    assert rec.tags == {"team": "a"}
    assert rec.recommended_configuration["estimatedSavings"] == "$14.60/month"
    assert rec.reasoning == (
        "API stage has received 0 requests in the last 7 days. Consider removing if no "
        "longer needed."
    )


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


# ---------------------------------------------------------------- ELB


def test_elb_reports_no_healthy_targets_and_idle_usage(ctx, stubs):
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
    empty_metrics(stubs, cw, 2)

    with scan_scope(ctx):
        unhealthy, idle = analyze_load_balancers()

    stubs.assert_done()
    assert (unhealthy.action_type, unhealthy.confidence) == ("TERMINATE", "HIGH")
    assert unhealthy.estimated_monthly_savings == pytest.approx(0.0225 * 730)
    assert idle.current_configuration["processedBytes"] == "0.00 MB"
    assert idle.reasoning == (
        "Load balancer has very low usage (0.00 avg connections, 0.00 MB processed in 7 days). "
        "Consider removing if not needed."
    )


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


# ---------------------------------------------------------------- Route 53


def test_route53_uses_global_clients_and_reports_an_empty_unqueried_zone(ctx, stubs):
    r53, cw = ctx.global_client("route53"), ctx.global_client("cloudwatch")
    zones = {"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com.", "CallerReference": "c"}]}
    records = {"ResourceRecordSets": [
        {"Name": "example.com.", "Type": "NS", "TTL": 172800},
        {"Name": "example.com.", "Type": "SOA", "TTL": 900},
    ]}
    stubs.ok(r53, "list_hosted_zones", zones)  # hosted zones
    stubs.ok(r53, "list_resource_record_sets", records)
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, params={
        "Namespace": "AWS/Route53", "MetricName": "QueryCount",
        "Dimensions": [{"Name": "HostedZoneId", "Value": "Z1"}],
        "StartTime": ANY, "EndTime": ANY,
        "Period": 86400, "Statistics": ["Sum"],
    })
    stubs.ok(r53, "list_health_checks", {"HealthChecks": []})  # health checks
    stubs.ok(r53, "list_hosted_zones", zones)  # query costs
    datapoints(stubs, cw)
    stubs.ok(r53, "list_hosted_zones", zones)  # record sets (NS/SOA TTLs are skipped)
    stubs.ok(r53, "list_resource_record_sets", records)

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
    assert terminate.reasoning == (
        "Connection has very low utilization (0.10% average) over the last 30 days. "
        "Consider terminating if not needed."
    )
    assert terminate.tags == {"team": "net"}
    monthly_gb = (1e6 * 3600 / (8 * 1024**3)) / 30 * 30.4
    assert vpn.estimated_monthly_savings == pytest.approx(
        219 + monthly_gb * 0.02 - (36.5 + monthly_gb * 0.05)
    )
    assert (redundancy.resource_id, redundancy.confidence) == ("dx", "LOW")
    assert redundancy.recommended_configuration["additionalMonthlyCost"] == 219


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


# ---------------------------------------------------------------- SQS


def test_messaging_reports_an_unused_queue_with_legacy_pricing(ctx, stubs):
    sqs, cw = ctx.regional_client("sqs"), ctx.regional_client("cloudwatch")
    url = "https://sqs.eu-west-1.amazonaws.com/1/jobs"
    stubs.ok(sqs, "list_queues", {"QueueUrls": [url]})
    stubs.ok(sqs, "get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "3"}})
    empty_metrics(stubs, cw, 6)
    stubs.error(ctx.pricing(), "get_products")  # no embedded SQS price -> legacy table

    with scan_scope(ctx):
        [rec] = analyze_messaging_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type) == ("jobs", "SQS", "TERMINATE")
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
        empty_metrics(stubs, cw, 6)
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
    stubs.ok(events, "list_rules", {"Rules": [{"Name": "nightly", "Arn": "arn:rule"}]})
    stubs.ok(events, "describe_rule", {"State": "ENABLED"})
    empty_metrics(stubs, cw, 3)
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
    assert rule.reasoning == (
        "EventBridge rule has matched 0 events in the last 14 days and is currently ENABLED. "
        "Consider removing if no longer needed."
    )


def test_workflow_flags_eventbridge_archives_with_no_retention(ctx, stubs):
    sfn, events = ctx.regional_client("stepfunctions"), ctx.regional_client("events")
    stubs.ok(sfn, "list_state_machines", {"stateMachines": []})
    stubs.ok(events, "list_rules", {"Rules": []})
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


def test_msk_reports_an_idle_cluster_three_ways(ctx, stubs):
    kafka, cw = ctx.regional_client("kafka"), ctx.regional_client("cloudwatch")
    arn = "arn:aws:kafka:eu-west-1:1:cluster/events/uuid-1"
    stubs.ok(kafka, "list_clusters", {"ClusterInfoList": [{"ClusterArn": arn}]})
    stubs.ok(kafka, "describe_cluster", {"ClusterInfo": {
        "ClusterArn": arn, "ClusterName": "events", "NumberOfBrokerNodes": 3,
    }})
    empty_metrics(stubs, cw, 3)

    with scan_scope(ctx):
        idle, resize, review = analyze_msk_clusters()

    stubs.assert_done()
    assert (idle.action_type, idle.estimated_monthly_savings) == ("TERMINATE", 300)
    assert (resize.action_type, resize.estimated_monthly_savings) == ("RESIZE", 100)
    assert resize.reasoning == (
        "MSK cluster has low throughput (0.00 MB/s) with 3 brokers. Consider reducing to 2 "
        "broker(s)."
    )
    assert (review.action_type, review.estimated_monthly_savings) == ("MODIFY", 0)


# ---------------------------------------------------------------- MQ


def test_mq_reports_an_oversized_low_traffic_broker(ctx, stubs):
    mq, cw = ctx.regional_client("mq"), ctx.regional_client("cloudwatch")
    stubs.ok(mq, "list_brokers", {"BrokerSummaries": [{"BrokerId": "b-1"}]})
    stubs.ok(mq, "describe_broker", {"BrokerId": "b-1", "HostInstanceType": "mq.m5.large"})
    datapoints(stubs, cw, 3500, key="Sum")  # MessagesIn: 500/day over the 7-day window
    datapoints(stubs, cw, key="Sum")  # MessagesOut
    datapoints(stubs, cw, 2)  # ActiveConnections

    with scan_scope(ctx):
        resize, review = analyze_mq_brokers()

    stubs.assert_done()
    assert (resize.resource_id, resize.action_type, resize.estimated_monthly_savings) == (
        "b-1", "RESIZE", 30,
    )
    assert resize.reasoning == (
        "MQ broker has low message throughput (500 messages/day) with mq.m5.large. Consider "
        "downsizing to mq.t3.micro or mq.t3.small."
    )
    assert review.action_type == "MODIFY"


# ---------------------------------------------------------------- ECR


def test_ecr_reports_a_stale_repository(ctx, stubs):
    ecr, cw = ctx.regional_client("ecr"), ctx.regional_client("cloudwatch")
    stubs.ok(ecr, "describe_repositories", {"repositories": [
        {"repositoryName": "app", "repositoryArn": "arn:aws:ecr:eu-west-1:1:repository/app"},
    ]})
    stubs.ok(ecr, "describe_images", {"imageDetails": [
        {"imagePushedAt": NOW - timedelta(days=200)},
        {"imagePushedAt": NOW - timedelta(days=100)},
    ]})
    datapoints(stubs, cw, 2 * 1024**3)

    with scan_scope(ctx):
        [rec] = analyze_ecr_repositories()

    stubs.assert_done()
    # 2 GB at $0.10/GB, not a $1 floor.
    assert (rec.resource_id, rec.action_type, rec.estimated_monthly_savings) == (
        "arn:aws:ecr:eu-west-1:1:repository/app", "TERMINATE", pytest.approx(0.2),
    )
    assert rec.evidence is None
    # ECR prices from an embedded rate, so assembly grades the finding "rate".
    adapted = FunctionBasedAnalyzerAdapter("ECR", lambda: [rec]).analyze()
    [waste] = assemble_findings(adapted, BUILT_IN_ANALYZERS.analyzers["ecr"].pricing).waste_detected
    assert (waste.price_source, waste.evidence) == ("legacy-table", "rate")
    assert rec.current_configuration == {
        "repositoryName": "app", "imageCount": 2, "lastImagePushedDaysAgo": 100,
        "oldestImagePushedDaysAgo": 200, "sizeGB": 2,
    }
    assert rec.reasoning == (
        'ECR repository "app" has no new images in 100 days and 2 total images. Consider '
        "deleting or cleaning up to reduce storage and scanning costs."
    )


# ---------------------------------------------------------------- Storage


def test_storage_reports_an_unused_efs_file_system(ctx, stubs):
    efs, fsx, s3, cw = (
        ctx.regional_client("efs"), ctx.regional_client("fsx"), ctx.regional_client("s3"),
        ctx.regional_client("cloudwatch"),
    )
    stubs.ok(efs, "describe_file_systems", {"FileSystems": [
        {"FileSystemId": "fs-1", "LifeCycleState": "available"},
    ]})
    empty_metrics(stubs, cw, 3)
    stubs.ok(fsx, "describe_file_systems", {"FileSystems": []})
    stubs.ok(s3, "list_buckets", {"Buckets": []})

    with scan_scope(ctx):
        [rec] = analyze_storage_services()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.action_type) == ("fs-1", "EFS", "TERMINATE")
    assert rec.price_source == "legacy-table"
    assert rec.reasoning == "EFS file system appears unused (no I/O activity, 0.00 GB)"


# ---------------------------------------------------------------- Backup


def test_backup_reports_old_recovery_points_and_no_recent_backup(ctx, stubs):
    backup, cw = ctx.regional_client("backup"), ctx.regional_client("cloudwatch")
    stubs.ok(backup, "list_backup_vaults", {"BackupVaultList": [{"BackupVaultName": "vault"}]})
    stubs.ok(backup, "list_recovery_points_by_backup_vault", {"RecoveryPoints": [
        {"RecoveryPointArn": f"arn:rp:{i}", "CreationDate": NOW - timedelta(days=100 + i)}
        for i in range(11)
    ]})
    datapoints(stubs, cw)
    stubs.ok(backup, "list_backup_plans", {"BackupPlansList": []}, {"MaxResults": 100})

    with scan_scope(ctx):
        old, stale = analyze_backup_services()

    stubs.assert_done()
    assert (old.resource_id, old.action_type) == ("vault", "MODIFY")
    # No size: $0.10 per old point, all of them.
    assert old.estimated_monthly_savings == pytest.approx(11 * 0.10)
    assert old.evidence == "rate"
    assert old.current_configuration == {"recoveryPointsCount": 11, "oldRecoveryPointsCount": 11}
    assert stale.current_configuration == {"lastBackupDays": 100}
    assert stale.confidence == "LOW"


def test_backup_flags_plan_rules_that_never_delete_recovery_points(ctx, stubs):
    backup, cw = ctx.regional_client("backup"), ctx.regional_client("cloudwatch")
    stubs.ok(backup, "list_backup_vaults", {"BackupVaultList": [{"BackupVaultName": "vault"}]})
    stubs.ok(backup, "list_recovery_points_by_backup_vault", {"RecoveryPoints": [
        {"RecoveryPointArn": f"arn:rp:{i}", "CreationDate": NOW - timedelta(days=1 + i),
         "BackupSizeInBytes": 10 * 1024**3,
         "CreatedBy": {"BackupPlanId": "forever", "BackupRuleId": "r-daily"}}
        for i in range(3)
    ] + [
        # No size: $0.10 per point. Older than 90 days: left to the vault check.
        {"RecoveryPointArn": "arn:rp:nosize", "CreationDate": NOW - timedelta(days=5),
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
    assert rec.estimated_monthly_savings == pytest.approx(30 * 0.05 + 0.10)
    assert rec.evidence == "rate"
    assert rec.current_configuration == {
        "backupPlanName": "keep-all",
        "rulesWithoutDeleteAfter": ["daily", "weekly"],
        "recoveryPointsCount": 5,
    }


def test_apigateway_cache_savings_extrapolate_the_7_day_request_count(monkeypatch):
    from aws_finops_agent.analyzers import apigateway_analyzer as gw
    from aws_finops_agent.services.aws_pricing_service import legacy_price

    prices = {"caching": 0.02, "restApiRequests": 3.5e-6}
    monkeypatch.setattr(gw, "_get_api_gateway_pricing", lambda kind, region: legacy_price(prices[kind]))
    metrics = gw.ApiGatewayMetrics(
        api_id="a", api_name="api", api_type="REST", stage="prod", request_count=7_000_000,
        cache_hit_count=0, cache_miss_count=0, integration_latency=0, latency=0, error_count=0,
        client_error_count=0, server_error_count=0, data_processed=0, tags={},
        monthly_cost=0, price_source="legacy-table", analysis_date="",
    )
    out = gw._get_cache_optimization(metrics, {"cacheClusterEnabled": False}, "eu-west-1")
    # 30M requests a month x 30% hits x 2 x request price, less a month of 0.5 GB cache.
    assert out["estimatedSavings"] == pytest.approx(30e6 * 0.3 * 3.5e-6 * 2 - 0.02 * 24 * 30)
