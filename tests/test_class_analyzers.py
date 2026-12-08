"""Stubber-driven smoke tests: one finding path per class analyzer."""

import math
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import Stubber

from aws_finops_agent.analyzers.cloudfront_analyzer import CloudFrontAnalyzer
from aws_finops_agent.analyzers.ebs_analyzer import EBSAnalyzer
from aws_finops_agent.analyzers.ec2_analyzer import EC2Analyzer
from aws_finops_agent.analyzers.nat_gateway_analyzer import NatGatewayAnalyzer
from aws_finops_agent.analyzers.opensearch_analyzer import OpenSearchAnalyzer
from aws_finops_agent.analyzers.s3_analyzer import S3Analyzer
from aws_finops_agent.analyzers.sagemaker_analyzer import SageMakerAnalyzer
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.analyzer_registry import BUILT_IN_ANALYZERS, assemble_findings
from aws_finops_agent.services.aws_pricing_service import clear_price_cache

pytestmark = pytest.mark.usefixtures("aws_env")


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_price_cache()
    yield
    clear_price_cache()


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

    def ok(self, client, operation, response=None):
        client, stub = self.client(client)
        op = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[operation])
        stub.add_response(operation, _fill(op.output_shape, response or {}))

    def error(self, client, operation, code="AccessDenied"):
        self.client(client)[1].add_client_error(operation, code, "denied")


@pytest.fixture
def stubs():
    with ExitStack() as stack:
        yield Stubs(stack)


def no_datapoints(stubs, cloudwatch, count):
    for _ in range(count):
        stubs.ok(cloudwatch, "get_metric_statistics", {"Datapoints": []})


def test_ec2_reports_a_long_stopped_instance_with_its_ebs_cost(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    stubs.ok(ec2, "describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "InstanceType": "t3.micro", "State": {"Name": "stopped"},
        "Placement": {"AvailabilityZone": "eu-west-1a"},
        "StateTransitionReason": "User initiated (2026-01-01 00:00:00 GMT)",
    }]}]})
    stubs.error(ctx.pricing(), "get_products")
    no_datapoints(stubs, cw, 2)
    stubs.ok(ec2, "describe_volumes", {"Volumes": [{"VolumeType": "gp2", "Size": 100}]})

    with scan_scope(ctx):
        result = EC2Analyzer().analyze()

    days = math.floor(
        (datetime.now(timezone.utc) - datetime(2026, 1, 1, tzinfo=timezone.utc)) / timedelta(days=1)
    )
    [waste] = result.waste_detected
    assert (waste.resource_id, waste.severity, waste.estimated_monthly_cost, waste.price_source) == (
        "i-1", "critical", 10.0, "legacy-table"
    )
    assert waste.description == (
        "Instance is stopped but still incurring EBS storage costs (~$10.00/month). "
        f"Stopped for {days} day(s)."
    )
    assert result.recommendations == []


def test_s3_reports_an_empty_bucket(ctx, stubs):
    s3, cw = ctx.global_client("s3"), ctx.regional_client("cloudwatch")
    stubs.ok(s3, "list_buckets", {"Buckets": [{"Name": "b1"}]})
    stubs.ok(s3, "get_bucket_location", {"LocationConstraint": "eu-west-1"})
    stubs.error(s3, "get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration")
    stubs.ok(s3, "get_bucket_versioning", {})
    stubs.error(s3, "get_bucket_replication", "ReplicationConfigurationNotFoundError")
    stubs.ok(s3, "get_bucket_accelerate_configuration", {})
    stubs.error(ctx.pricing(), "get_products")
    no_datapoints(stubs, cw, 5)
    stubs.ok(ctx.global_client("cloudfront"), "list_distributions", {"DistributionList": {}})

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    assert [(w.resource_id, w.waste_type, w.description) for w in result.waste_detected] == [
        ("b1", "unused", "Empty S3 bucket with no objects")
    ]
    assert result.resource_count == 1


def _s3_bucket_calls(stubs, ctx, size_gb, requests):
    """One bucket's S3 and CloudWatch calls; CloudFront is stubbed by the caller."""
    s3, cw = ctx.global_client("s3"), ctx.regional_client("cloudwatch")
    stubs.ok(s3, "get_bucket_location", {"LocationConstraint": "eu-west-1"})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": size_gb * 1024**3}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 100.0}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": n} for n in requests]})
    stubs.error(s3, "get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration")
    stubs.ok(s3, "get_bucket_versioning", {})
    no_datapoints(stubs, cw, 2)
    stubs.error(s3, "get_bucket_replication", "ReplicationConfigurationNotFoundError")
    stubs.ok(s3, "get_bucket_accelerate_configuration", {})


def test_s3_recommends_standard_ia_only_on_measured_request_rates(ctx, stubs, caplog):
    s3 = ctx.global_client("s3")
    stubs.ok(s3, "list_buckets", {"Buckets": [{"Name": "unknown"}, {"Name": "cold"}]})
    stubs.error(ctx.pricing(), "get_products")  # Standard, looked up once
    # No AllRequests datapoints (no request-metrics configuration): the rate is unknown.
    _s3_bucket_calls(stubs, ctx, 20, [])
    stubs.ok(ctx.global_client("cloudfront"), "list_distributions", {"DistributionList": {}})
    _s3_bucket_calls(stubs, ctx, 20, [3, 5])
    stubs.error(ctx.pricing(), "get_products")  # Standard-IA

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    # One distribution listing serves every bucket: a second call would find no stub and log.
    assert "CloudFront" not in caplog.text
    for _, stub in stubs._stubs.values():
        stub.assert_no_pending_responses()
    assert [(r.resource_id, r.recommended_configuration) for r in result.recommendations] == [
        ("cold", "S3 Standard-IA")
    ]
    assert result.recommendations[0].metrics["requestsPerDay"] == 4


def test_ebs_reports_an_unattached_gp2_volume_and_recommends_gp3(ctx, stubs):
    stubs.ok(ctx.regional_client("ec2"), "describe_volumes", {"Volumes": [
        {"VolumeId": "vol-1", "VolumeType": "gp2", "Size": 100, "State": "available"},
    ]})

    with scan_scope(ctx):
        result = assemble_findings(EBSAnalyzer().analyze(), BUILT_IN_ANALYZERS.analyzers["ebs"].pricing)

    [waste] = result.waste_detected
    assert (waste.estimated_monthly_cost, waste.price_source) == (100 * 0.11, "legacy-table")
    assert waste.description == (
        "Unattached gp2 volume (100 GB) - paying for storage but not in use"
    )
    [rec] = result.recommendations
    assert rec.recommended_configuration == "gp3 (100 GB)"
    assert rec.estimated_monthly_savings == pytest.approx(100 * (0.11 - 0.088))
    assert rec.reasoning == (
        "GP3 volumes are cheaper than GP2 ($0.088/GB vs $0.11/GB) and offer better baseline "
        "performance"
    )


def test_ecs_reports_an_idle_service_through_its_own_result_path(ctx, stubs):
    ecs, cw = ctx.regional_client("ecs"), ctx.regional_client("cloudwatch")
    arn = "arn:aws:ecs:eu-west-1:1:cluster/c"
    stubs.ok(ecs, "list_clusters", {"clusterArns": [arn]})
    stubs.ok(ecs, "describe_clusters", {"clusters": [
        {"clusterName": "c", "clusterArn": arn, "runningTasksCount": 0, "activeServicesCount": 1},
    ]})
    no_datapoints(stubs, cw, 6)
    stubs.ok(ecs, "list_services", {"serviceArns": ["arn:aws:ecs:eu-west-1:1:service/c/svc"]})
    stubs.ok(ecs, "describe_services", {"services": [{
        "serviceName": "svc", "serviceArn": "arn:aws:ecs:eu-west-1:1:service/c/svc",
        "desiredCount": 0, "runningCount": 0,
    }]})
    stubs.ok(ctx.regional_client("application-autoscaling"), "describe_scalable_targets",
             {"ScalableTargets": []})
    stubs.ok(ecs, "list_tasks", {"taskArns": []})

    with scan_scope(ctx):
        result = BUILT_IN_ANALYZERS.analyzers["ecs"].load().analyze(ctx)

    assert (result.service_name, result.resource_count) == ("ECS", 1)
    assert [(w.resource_id, w.estimated_monthly_cost, w.description) for w in result.waste_detected] == [
        ("svc", 10, 'ECS service "svc" has 0 desired count and no running tasks')
    ]
    assert [(r.recommended_configuration, r.estimated_monthly_savings)
            for r in result.recommendations] == [("Delete unused service", 10)]


def test_cloudfront_reports_a_disabled_distribution(ctx, stubs):
    cf = ctx.global_client("cloudfront")
    stubs.ok(cf, "list_distributions", {"DistributionList": {"Items": [{"Id": "D1"}]}})
    stubs.ok(cf, "get_distribution", {"Distribution": {
        "Id": "D1", "ARN": "arn:aws:cloudfront::1:distribution/D1",
        "DistributionConfig": {"Enabled": False},
    }})
    stubs.ok(cf, "list_tags_for_resource", {"Tags": {"Items": []}})

    with scan_scope(ctx):
        result = CloudFrontAnalyzer().analyze()

    assert [(w.resource_id, w.waste_type, w.description) for w in result.waste_detected] == [
        ("D1", "unused", "Distribution is disabled")
    ]


def test_nat_gateway_reports_an_idle_gateway(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]})
    stubs.ok(ec2, "describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-1", "SubnetId": "subnet-1", "State": "available"},
    ]})
    stubs.ok(ec2, "describe_vpc_endpoints", {"VpcEndpoints": []})
    stubs.ok(ec2, "describe_subnets", {"Subnets": [
        {"SubnetId": "subnet-1", "AvailabilityZone": "eu-west-1a"},
    ]})
    no_datapoints(stubs, cw, 2)

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    [waste] = result.waste_detected
    assert (waste.resource_id, waste.estimated_monthly_cost) == ("nat-1", 32.4)
    assert waste.description == "NAT Gateway has no traffic over the last 7 days (0.00 GB/day)."
    assert result.total_monthly_cost == 32.85


def test_opensearch_reports_an_idle_domain_at_the_embedded_family_price(ctx, stubs, monkeypatch):
    monkeypatch.setenv("AWS_ACCOUNT_ID", "123456789012")
    es, cw = ctx.regional_client("opensearch"), ctx.regional_client("cloudwatch")
    stubs.ok(es, "list_domain_names", {"DomainNames": [{"DomainName": "dom1"}]})
    stubs.ok(es, "describe_domain", {"DomainStatus": {
        "DomainName": "dom1", "ARN": "arn:aws:es:eu-west-1:1:domain/dom1",
        "ClusterConfig": {"InstanceType": "r6g.large.search", "InstanceCount": 2},
    }})
    stubs.ok(es, "list_tags", {"TagList": []})
    stubs.error(ctx.pricing(), "get_products")
    no_datapoints(stubs, cw, 4)

    with scan_scope(ctx):
        result = OpenSearchAnalyzer().analyze()

    [waste] = result.waste_detected
    assert (waste.resource_id, waste.estimated_monthly_cost, waste.price_source) == (
        "dom1", 320, "legacy-table"
    )
    assert waste.description == "Idle OpenSearch domain: CPU 0.0%, JVM 0.0%, SearchRate 0.00/s"


def test_sagemaker_reports_a_stopped_notebook(ctx, stubs):
    sm = ctx.regional_client("sagemaker")
    stubs.ok(sm, "list_notebook_instances", {"NotebookInstances": [{
        "NotebookInstanceName": "nb", "NotebookInstanceStatus": "Stopped",
        "InstanceType": "ml.t3.medium",
    }]})
    stubs.ok(sm, "list_endpoints", {"Endpoints": []})
    stubs.ok(sm, "list_training_jobs", {"TrainingJobSummaries": []})
    stubs.ok(sm, "list_processing_jobs", {"ProcessingJobSummaries": []})
    stubs.ok(sm, "list_domains", {"Domains": []})
    stubs.ok(sm, "list_pipelines", {"PipelineSummaries": []})
    stubs.error(ctx.pricing(), "get_products")
    stubs.ok(sm, "describe_notebook_instance", {})

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    [waste] = result.waste_detected
    assert (waste.resource_id, waste.estimated_monthly_cost, waste.price_source) == (
        "nb", 0.05 * 730 * 0.15, "legacy-table"
    )
    assert waste.description == (
        "Stopped notebook instance ml.t3.medium — EBS volume still incurring storage charges"
    )
