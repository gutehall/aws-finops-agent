"""Stubber-driven smoke tests: one finding path per class analyzer."""

import math
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY, Stubber

from aws_finops_agent.analyzers.cloudfront_analyzer import CloudFrontAnalyzer
from aws_finops_agent.analyzers.ebs_analyzer import EBSAnalyzer
from aws_finops_agent.analyzers.ec2_analyzer import EC2Analyzer, InstanceMetrics
from aws_finops_agent.analyzers.nat_gateway_analyzer import NatGatewayAnalyzer
from aws_finops_agent.analyzers.opensearch_analyzer import OpenSearchAnalyzer
from aws_finops_agent.analyzers.s3_analyzer import S3Analyzer
from aws_finops_agent.analyzers.sagemaker_analyzer import SageMakerAnalyzer
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.scan import warnings_from
from aws_finops_agent.services.analyzer_registry import BUILT_IN_ANALYZERS, assemble_findings
from aws_finops_agent.services.aws_pricing_service import clear_price_cache, legacy_price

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


def zero_datapoints(stubs, cloudwatch, count):
    """Measured zero use: one datapoint of 0 per metric query."""
    for _ in range(count):
        stubs.ok(cloudwatch, "get_metric_statistics", {"Datapoints": [
            {"Average": 0.0, "Sum": 0.0, "Maximum": 0.0, "Minimum": 0.0},
        ]})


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
    # Changed on purpose: eu-west-1's own EBS rate ($0.11/GB gp2), not a $0.10 approximation.
    assert (waste.resource_id, waste.severity, waste.estimated_monthly_cost, waste.price_source) == (
        "i-1", "critical", pytest.approx(11.0), "legacy-table"
    )
    assert waste.description == (
        "Instance is stopped but still incurring EBS storage costs (~$11.00/month). "
        f"Stopped for {days} day(s)."
    )
    assert result.recommendations == []


def test_ec2_ebs_cost_uses_the_instance_region_or_says_it_is_an_estimate(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    for _ in range(2):
        stubs.ok(ec2, "describe_volumes", {"Volumes": [{"VolumeType": "gp3", "Size": 100}]})
    with scan_scope(ctx):
        frankfurt = EC2Analyzer().get_ebs_cost_for_instance("i-1", "eu-central-1")
        stockholm = EC2Analyzer().get_ebs_cost_for_instance("i-1", "eu-north-1")
    assert frankfurt == (pytest.approx(9.52), True)
    assert stockholm == (pytest.approx(8.8), False)  # no table: eu-west-1 rates


class _RecordingPricing:
    def __init__(self):
        self.calls = []

    def quote_on_demand_price(self, service_code, instance_type, region, attributes=None):
        from aws_finops_agent.services.aws_pricing_service import list_price

        self.calls.append((instance_type, region, attributes))
        return list_price(100.0)


def test_ec2_prices_the_instance_os_and_skips_graviton_for_windows(ctx, monkeypatch):
    monkeypatch.setenv("ENABLE_DYNAMIC_PRICING", "true")
    windows = {
        "InstanceId": "i-w", "InstanceType": "m5.large", "State": {"Name": "running"},
        "PlatformDetails": "Windows", "Placement": {"AvailabilityZone": "eu-west-1a"},
    }
    host = {**windows, "PlatformDetails": "Linux/UNIX",
            "Placement": {"AvailabilityZone": "eu-west-1a", "Tenancy": "host"}}
    with scan_scope(ctx):
        analyzer = EC2Analyzer()
        pricing = _RecordingPricing()
        analyzer._pricing_service = pricing
        assert analyzer._get_graviton_recommendation(windows) is None
        assert pricing.calls == []  # Graviton runs Linux only
        quote = analyzer._quote_instance_price(
            "m5.large", "eu-west-1", {"operatingSystem": "Windows"}
        )
        unknown = analyzer._quote_instance_price("m5.large", "eu-west-1", None)
        assert analyzer._get_graviton_recommendation(host) is None
    assert pricing.calls == [
        ("m5.large", "eu-west-1", {"operatingSystem": "Windows"}),
        ("m5.large", "eu-west-1", None),
    ]
    assert quote.source == "price-list"
    # A platform without a Price List mapping is priced as Linux and graded an embedded rate.
    assert unknown.source == "legacy-table"


def test_rds_prices_the_engine_and_license(monkeypatch):
    from aws_finops_agent.analyzers import rds_analyzer

    pricing = _RecordingPricing()
    monkeypatch.setattr(rds_analyzer, "get_pricing_service", lambda: pricing)
    monkeypatch.setattr(rds_analyzer, "get_config", lambda name: "true")
    sql = {"databaseEngine": "SQL Server", "databaseEdition": "Standard"}
    quote = rds_analyzer._get_rds_instance_price("db.m5.large", "eu-west-1", True, sql)
    unknown = rds_analyzer._get_rds_instance_price("db.m5.large", "eu-west-1", False, None)
    assert pricing.calls == [
        ("db.m5.large", "eu-west-1", sql), ("db.m5.large", "eu-west-1", None),
    ]
    assert (quote.price, quote.source) == (200.0, "price-list")
    assert unknown.source == "legacy-table"


def test_ec2_running_instance_without_cpu_datapoints_is_not_idle(ctx, stubs):
    instance = {
        "InstanceId": "i-2", "InstanceType": "m5.large", "State": {"Name": "running"},
        "Placement": {"AvailabilityZone": "eu-west-1a"},
    }
    stubs.error(ctx.pricing(), "get_products")
    with scan_scope(ctx):
        analyzer = EC2Analyzer()
        assert analyzer._detect_instance_waste(instance, InstanceMetrics()) is None
        idle = analyzer._detect_instance_waste(instance, InstanceMetrics(sample_count=24))
    assert idle is not None and idle.waste_type == "idle"


class _FakeSavingsPlans:
    def __init__(self, coverage):
        self.coverage = coverage

    def get_coverage_for_instance(self, instance_type, region):
        return self.coverage


@pytest.mark.parametrize(("coverage", "expect_ri"), [
    (None, False),  # Savings Plan data unavailable: no RI, a warning instead
    ("plan", False),  # an active plan may cover it: no RI, no fake coverage note
    ("none", True),
])
def test_ec2_ri_recommendation_needs_known_savings_plan_data(
    ctx, monkeypatch, caplog, coverage, expect_ri
):
    from aws_finops_agent.analyzers import ec2_analyzer
    from aws_finops_agent.services.reserved_instance_recommender import RIRecommendation
    from aws_finops_agent.services.savings_plans_service import SavingsPlanCoverage

    instance = {
        "InstanceId": "i-3", "InstanceType": "m5.large", "State": {"Name": "running"},
        "PlatformDetails": "Windows", "Placement": {"AvailabilityZone": "eu-west-1a"},
    }
    sp = {None: None, "plan": SavingsPlanCoverage(plans=("Compute SP (sp-1)",)),
          "none": SavingsPlanCoverage(plans=())}[coverage]
    calls = []

    def fake_ri(instance_id, instance_type, region, inst=None):
        calls.append(inst)
        return RIRecommendation(
            resource_id=instance_id, resource_type="EC2", instance_type=instance_type,
            region=region, current_monthly_cost=100, recommended_ri_type="Standard",
            recommended_term="1yr", recommended_payment_option="no-upfront",
            estimated_monthly_cost=60, estimated_monthly_savings=40, savings_percentage=40,
            confidence="MEDIUM", reasoning="Instance ran 720 of 720 hours.",
            utilization_threshold=90, price_source="price-list",
        )

    monkeypatch.setattr(ec2_analyzer, "get_ri_recommendations", fake_ri)
    analyzer = EC2Analyzer(savings_plans_service=_FakeSavingsPlans(sp))
    monkeypatch.setattr(analyzer, "_get_all_instances", lambda: [instance])
    monkeypatch.setattr(analyzer, "_get_instance_metrics", lambda _id: InstanceMetrics())
    monkeypatch.setattr(analyzer, "_quote_instance_price", lambda *a: legacy_price(0))
    monkeypatch.setattr(analyzer, "_get_right_sizing_recommendation", lambda *a: None)
    monkeypatch.setattr(analyzer, "_get_graviton_recommendation", lambda *a: None)
    with scan_scope(ctx):
        result = analyzer.analyze()

    ri = [r for r in result.recommendations if r.commitment]
    if expect_ri:
        assert calls == [instance]  # the platform reaches the RI lookup
        [rec] = ri
        assert rec.reasoning == "Instance ran 720 of 720 hours."
    else:
        assert (calls, ri) == ([], [])
    if coverage is None:
        assert "Savings Plan data unavailable" in caplog.text


def _s3_single_bucket(ctx, stubs, location="eu-west-1", lifecycle="NoSuchLifecycleConfiguration"):
    s3 = ctx.global_client("s3")
    stubs.ok(s3, "list_buckets", {"Buckets": [{"Name": "b1"}]})
    stubs.ok(s3, "get_bucket_location", {"LocationConstraint": location})
    stubs.error(s3, "get_bucket_lifecycle_configuration", lifecycle)
    stubs.ok(s3, "get_bucket_versioning", {})
    stubs.error(s3, "get_bucket_replication", "ReplicationConfigurationNotFoundError")
    stubs.ok(s3, "get_bucket_accelerate_configuration", {})
    stubs.error(ctx.pricing(), "get_products")
    stubs.ok(ctx.global_client("cloudfront"), "list_distributions", {"DistributionList": {}})


def test_s3_reports_a_measured_empty_bucket(ctx, stubs):
    cw = ctx.regional_client("cloudwatch")
    _s3_single_bucket(ctx, stubs)
    zero_datapoints(stubs, cw, 2)  # BucketSizeBytes, NumberOfObjects: measured 0
    no_datapoints(stubs, cw, 3)

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    assert [(w.resource_id, w.waste_type, w.description, w.auto_remediable)
            for w in result.waste_detected] == [
        ("b1", "unused", "Empty S3 bucket with no objects", False)
    ]
    assert result.resource_count == 1


def test_s3_bucket_without_metrics_is_not_empty(ctx, stubs):
    # Changed on purpose: no datapoints used to be reported as an empty bucket.
    cw = ctx.regional_client("cloudwatch")
    _s3_single_bucket(ctx, stubs)
    no_datapoints(stubs, cw, 5)

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    assert (result.waste_detected, result.recommendations) == ([], [])


def test_s3_denied_lifecycle_is_not_a_missing_lifecycle(ctx, stubs):
    cw = ctx.regional_client("cloudwatch")
    _s3_single_bucket(ctx, stubs, lifecycle="AccessDenied")
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 500 * 1024**3}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 1000.0}]})
    no_datapoints(stubs, cw, 3)

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    # A 500 GB bucket "without lifecycle policy" would get Intelligent-Tiering advice.
    assert result.recommendations == []
    assert result.analyzed is True
    assert result.warnings
    assert warnings_from([result])


def test_denied_helper_does_not_report_analyzed_true_without_a_warning(ctx, stubs):
    """A swallowed AWS error must not look like a clean analyzed=True scan."""
    cw = ctx.regional_client("cloudwatch")
    _s3_single_bucket(ctx, stubs, lifecycle="AccessDenied")
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 500 * 1024**3}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 1000.0}]})
    no_datapoints(stubs, cw, 3)

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    assert result.analyzed is True
    assert result.recommendations == []
    assert result.warnings, "per-resource AWS error was swallowed without a warning"
    assert any("skipped" in warning for warning in warnings_from([result]))


def test_s3_legacy_eu_location_is_eu_west_1(ctx, stubs):
    cw = ctx.regional_client("cloudwatch")  # the scan region is eu-west-1
    _s3_single_bucket(ctx, stubs, location="EU")
    no_datapoints(stubs, cw, 5)

    with scan_scope(ctx):
        S3Analyzer().analyze()

    stubs.client(cw)[1].assert_no_pending_responses()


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
    # Changed on purpose: 8 requests over the 7-day window, not over the 2 days with data.
    assert result.recommendations[0].metrics["requestsPerDay"] == pytest.approx(8 / 7)
    assert result.recommendations[0].confidence == "medium"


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


def test_ebs_recommends_sc1_only_on_measured_low_iops(ctx, stubs):
    stubs.ok(ctx.regional_client("ec2"), "describe_volumes", {"Volumes": [
        {"VolumeId": "vol-cold", "VolumeType": "gp3", "Size": 600, "State": "in-use"},
        {"VolumeId": "vol-unknown", "VolumeType": "gp3", "Size": 600, "State": "in-use"},
    ]})
    cw = ctx.regional_client("cloudwatch")
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 0, "Timestamp": datetime.now(timezone.utc)}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 0, "Timestamp": datetime.now(timezone.utc)}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})  # unknown: no ReadOps
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})

    with scan_scope(ctx):
        result = EBSAnalyzer().analyze()

    [rec] = result.recommendations
    assert rec.resource_id == "vol-cold"
    assert rec.recommended_configuration == "sc1 (600 GB)"
    assert rec.evidence == "share"
    assert rec.estimated_monthly_savings == pytest.approx(600 * (0.088 - 0.0165))


def test_ebs_recommends_gp3_for_io1_when_measured_iops_fit(ctx, stubs):
    stubs.ok(ctx.regional_client("ec2"), "describe_volumes", {"Volumes": [
        {"VolumeId": "vol-io", "VolumeType": "io1", "Size": 100, "Iops": 1000, "State": "in-use"},
    ]})
    cw = ctx.regional_client("cloudwatch")
    stamp = datetime.now(timezone.utc)
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 3600, "Timestamp": stamp}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 3600, "Timestamp": stamp}]})

    with scan_scope(ctx):
        result = EBSAnalyzer().analyze()

    [rec] = result.recommendations
    assert rec.resource_id == "vol-io"
    assert rec.recommended_configuration.startswith("gp3 (100 GB")
    assert rec.evidence == "share"
    current = 100 * 0.138 + 1000 * 0.072  # eu-west-1 io1 GB rate
    gp3 = 100 * 0.088  # 1000 IOPS is within the free 3,000
    assert rec.estimated_monthly_savings == pytest.approx(current - gp3)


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
    # No running tasks bill nothing: $0 waste (kept), no invented $10 saving.
    assert [(w.resource_id, w.estimated_monthly_cost, w.description) for w in result.waste_detected] == [
        ("c/svc", 0, 'ECS service "svc" has 0 desired count and no running tasks')
    ]
    assert result.recommendations == []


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


def test_cloudfront_denied_tags_are_not_a_clean_scan(ctx, stubs):
    cf = ctx.global_client("cloudfront")
    stubs.ok(cf, "list_distributions", {"DistributionList": {"Items": [{"Id": "D1"}]}})
    stubs.ok(cf, "get_distribution", {"Distribution": {
        "Id": "D1", "ARN": "arn:aws:cloudfront::1:distribution/D1",
        "DistributionConfig": {"Enabled": False},
    }})
    stubs.error(cf, "list_tags_for_resource")

    with scan_scope(ctx):
        result = CloudFrontAnalyzer().analyze()

    assert result.waste_detected == []
    assert result.analyzed is True
    assert result.warnings


def _nat_vpc(stubs, ec2, nats=(("nat-1", "subnet-1", "eu-west-1a"),), endpoints=()):
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]})
    stubs.ok(ec2, "describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": n, "SubnetId": sn, "State": "available"} for n, sn, _ in nats
    ]})
    stubs.ok(ec2, "describe_vpc_endpoints", {"VpcEndpoints": list(endpoints)})
    stubs.ok(ec2, "describe_subnets", {"Subnets": [
        {"SubnetId": sn, "AvailabilityZone": az} for _, sn, az in nats
    ]})


def test_nat_gateway_reports_a_measured_idle_gateway(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _nat_vpc(stubs, ec2)
    zero_datapoints(stubs, cw, 2)  # 7 days: bytes out to and in from the destination
    zero_datapoints(stubs, cw, 2)  # 30 days: VPC endpoint opportunity

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    [waste] = result.waste_detected
    # 730 hours, as in the 32.85 used for the total (was 720 hours: 32.4).
    assert (waste.resource_id, waste.estimated_monthly_cost) == ("nat-1", 32.85)
    assert waste.description == "NAT Gateway has no traffic over the last 7 days (0.00 GB/day)."
    assert result.total_monthly_cost == 32.85


def test_nat_gateway_without_datapoints_is_not_idle(ctx, stubs):
    # Changed on purpose: no datapoints used to be reported as an idle gateway.
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _nat_vpc(stubs, ec2)
    no_datapoints(stubs, cw, 4)

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    assert (result.waste_detected, result.recommendations) == ([], [])


def test_nat_gateway_counts_reply_traffic_as_use(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _nat_vpc(stubs, ec2)
    for _ in range(2):  # 7-day and 30-day windows
        zero_datapoints(stubs, cw, 1)  # BytesOutToDestination
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 7 * 50 * 1024**3}]})

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    assert result.waste_detected == []


def test_nat_gateway_consolidation_leaves_out_idle_gateways(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    _nat_vpc(stubs, ec2, nats=[
        ("nat-1", "subnet-1", "eu-west-1a"),
        ("nat-2", "subnet-2", "eu-west-1b"),
        ("nat-3", "subnet-3", "eu-west-1c"),
    ])
    busy = {"Datapoints": [{"Sum": 7 * 200 * 1024**3}]}  # 200 GB/day: no per-NAT finding
    zero_datapoints(stubs, cw, 2)  # nat-1 idle
    for _ in range(4):  # nat-2, nat-3
        stubs.ok(cw, "get_metric_statistics", busy)
    no_datapoints(stubs, cw, 6)  # 30-day endpoint opportunity: unknown traffic

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    assert [w.resource_id for w in result.waste_detected] == ["nat-1"]
    [consolidate] = result.recommendations
    assert consolidate.resource_id == "vpc-1/multi-az-nat"
    assert consolidate.estimated_monthly_savings == pytest.approx(32.85)  # nat-2 or nat-3


def test_nat_gateway_raises_when_gateways_cannot_be_listed(ctx, stubs):
    ec2 = ctx.regional_client("ec2")
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]})
    stubs.error(ec2, "describe_nat_gateways")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        NatGatewayAnalyzer().analyze()


def test_vpc_endpoint_without_datapoints_is_not_unused(ctx, stubs):
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    stubs.ok(ec2, "describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1"}]})
    stubs.ok(ec2, "describe_nat_gateways", {"NatGateways": []})
    stubs.ok(ec2, "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-1", "VpcEndpointType": "Interface"},
        {"VpcEndpointId": "vpce-2", "VpcEndpointType": "Interface"},
    ]})
    no_datapoints(stubs, cw, 1)  # vpce-1: unknown
    zero_datapoints(stubs, cw, 1)  # vpce-2: measured zero

    with scan_scope(ctx):
        result = NatGatewayAnalyzer().analyze()

    assert [w.resource_id for w in result.waste_detected] == ["vpce-2"]


def test_cloudfront_missing_bytes_is_not_a_price_class_finding(ctx, stubs):
    cf, cw = ctx.global_client("cloudfront"), ctx.global_client("cloudwatch")
    stubs.ok(cf, "list_distributions", {"DistributionList": {"Items": [{"Id": "D1"}]}})
    stubs.ok(cf, "get_distribution", {"Distribution": {
        "Id": "D1", "ARN": "arn:aws:cloudfront::1:distribution/D1",
        "DistributionConfig": {"Enabled": True, "PriceClass": "PriceClass_All",
                               "DefaultCacheBehavior": {"Compress": True}},
    }})
    stubs.ok(cf, "list_tags_for_resource", {"Tags": {"Items": []}})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})  # BytesDownloaded unknown
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 5000.0}]})  # Requests
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})  # CacheHitRate
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})  # 5xxErrorRate

    with scan_scope(ctx):
        result = CloudFrontAnalyzer().analyze()

    assert result.recommendations == []
    assert result.waste_detected == []


def test_cloudfront_denied_metrics_are_not_low_usage(ctx, stubs):
    cf, cw = ctx.global_client("cloudfront"), ctx.global_client("cloudwatch")
    stubs.ok(cf, "list_distributions", {"DistributionList": {"Items": [{"Id": "D1"}]}})
    stubs.ok(cf, "get_distribution", {"Distribution": {
        "Id": "D1", "ARN": "arn:aws:cloudfront::1:distribution/D1",
        "DistributionConfig": {"Enabled": True, "PriceClass": "PriceClass_100",
                               "DefaultCacheBehavior": {"Compress": True}},
    }})
    stubs.ok(cf, "list_tags_for_resource", {"Tags": {"Items": []}})
    for _ in range(4):
        stubs.error(cw, "get_metric_statistics")

    with scan_scope(ctx):
        result = CloudFrontAnalyzer().analyze()

    assert result.waste_detected == []
    assert result.analyzed is True
    assert result.warnings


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
    zero_datapoints(stubs, cw, 4)

    with scan_scope(ctx):
        result = OpenSearchAnalyzer().analyze()

    [waste] = result.waste_detected
    assert (waste.resource_id, waste.estimated_monthly_cost, waste.price_source) == (
        "dom1", 320, "legacy-table"
    )
    assert waste.description == "Idle OpenSearch domain: CPU 0.0%, JVM 0.0%, SearchRate 0.00/s"


def _busy_large_domain(ctx, stubs, indexing):
    es, cw = ctx.regional_client("opensearch"), ctx.regional_client("cloudwatch")
    stubs.ok(es, "list_domain_names", {"DomainNames": [{"DomainName": "dom1"}]})
    stubs.ok(es, "describe_domain", {"DomainStatus": {
        "DomainName": "dom1", "ARN": "arn:aws:es:eu-west-1:1:domain/dom1",
        "ClusterConfig": {"InstanceType": "r6g.large.search", "InstanceCount": 2},
        "EBSOptions": {"VolumeSize": 1000},
    }})
    stubs.ok(es, "list_tags", {"TagList": []})
    stubs.error(ctx.pricing(), "get_products")
    for value in (50.0, 60.0, 5.0):  # CPU, JVM, SearchRate: busy
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": value}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": indexing})


def test_opensearch_ultrawarm_needs_a_measured_indexing_rate_and_is_share(
    ctx, stubs, monkeypatch
):
    monkeypatch.setenv("AWS_ACCOUNT_ID", "123456789012")
    _busy_large_domain(ctx, stubs, [])  # IndexingRate unknown
    with scan_scope(ctx):
        # Also: DescribeDomain has no creation time, so no Reserved recommendation.
        assert OpenSearchAnalyzer().analyze().recommendations == []
    _busy_large_domain(ctx, stubs, [{"Average": 1.0}])
    with scan_scope(ctx):
        [warm] = OpenSearchAnalyzer().analyze().recommendations
    assert warm.recommended_configuration == "Move older indices to UltraWarm (warm tier)"
    assert (warm.evidence, warm.price_source) == ("share", "legacy-table")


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


def test_sagemaker_notebook_without_memory_metrics_is_not_idle(ctx, stubs):
    sm, cw = ctx.regional_client("sagemaker"), ctx.regional_client("cloudwatch")
    stubs.ok(sm, "list_notebook_instances", {"NotebookInstances": [{
        "NotebookInstanceName": "nb", "NotebookInstanceStatus": "InService",
        "InstanceType": "ml.t3.medium",
    }]})
    stubs.ok(sm, "list_endpoints", {"Endpoints": []})
    stubs.ok(sm, "list_training_jobs", {"TrainingJobSummaries": []})
    stubs.ok(sm, "list_processing_jobs", {"ProcessingJobSummaries": []})
    stubs.ok(sm, "list_domains", {"Domains": []})
    stubs.ok(sm, "list_pipelines", {"PipelineSummaries": []})
    stubs.error(ctx.pricing(), "get_products")
    stubs.ok(sm, "describe_notebook_instance", {})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 1.0}]})  # CPU
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})  # MemoryUtilization unknown

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    assert result.waste_detected == []
    assert result.recommendations == []


def _sagemaker_lists(stubs, sm, endpoints=(), training_jobs=()):
    stubs.ok(sm, "list_notebook_instances", {"NotebookInstances": []})
    stubs.ok(sm, "list_endpoints", {"Endpoints": [
        {"EndpointName": e, "EndpointArn": f"arn:aws:sagemaker:eu-west-1:1:endpoint/{e}"}
        for e in endpoints
    ]})
    stubs.ok(sm, "list_training_jobs", {"TrainingJobSummaries": list(training_jobs)})
    stubs.ok(sm, "list_processing_jobs", {"ProcessingJobSummaries": []})
    stubs.ok(sm, "list_domains", {"Domains": []})
    stubs.ok(sm, "list_pipelines", {"PipelineSummaries": []})


def _endpoint(stubs, sm, variants):
    """describe_endpoint + describe_endpoint_config for (name, count, instance type) variants."""
    arn = "arn:aws:sagemaker:eu-west-1:1:endpoint/ep"
    stubs.ok(sm, "describe_endpoint", {
        "EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg",
        "ProductionVariants": [
            {"VariantName": n, **({"CurrentInstanceCount": c} if c else {})} for n, c, _ in variants
        ],
    })
    stubs.ok(sm, "describe_endpoint_config", {
        "EndpointConfigName": "cfg", "EndpointConfigArn": arn + "-config/cfg",
        "ProductionVariants": [
            {"VariantName": n, **({"InstanceType": t} if t else {})} for n, _, t in variants
        ],
    })


def _two_variant_endpoint(stubs, sm):
    _endpoint(stubs, sm, [
        ("a", 2, "ml.m5.large"),
        ("b", 1, "ml.c5.large"),
        ("serverless", None, None),  # no InstanceType: not billed per hour, not queried
    ])


@pytest.fixture
def sm_static_pricing(monkeypatch):
    import aws_finops_agent.analyzers.sagemaker_analyzer as sagemaker

    monkeypatch.setattr(sagemaker, "get_config", lambda key: None)


@pytest.mark.usefixtures("sm_static_pricing")
def test_sagemaker_endpoint_queries_each_variant_in_the_documented_namespaces(ctx, stubs):
    sm, cw = ctx.regional_client("sagemaker"), ctx.regional_client("cloudwatch")
    _sagemaker_lists(stubs, sm, endpoints=["ep"])
    _two_variant_endpoint(stubs, sm)
    cw_stub = stubs.client(cw)[1]
    zero = {"Datapoints": [{"Average": 0.0, "Sum": 0.0}]}
    for variant in ("a", "b"):
        dims = [{"Name": "EndpointName", "Value": "ep"}, {"Name": "VariantName", "Value": variant}]
        for namespace, metric in (
            ("AWS/SageMaker", "Invocations"),
            ("/aws/sagemaker/Endpoints", "CPUUtilization"),
        ):
            cw_stub.add_response("get_metric_statistics", zero, {
                "Namespace": namespace, "MetricName": metric, "Dimensions": dims,
                "StartTime": ANY, "EndTime": ANY, "Period": 3600,
                "Statistics": ["Average", "Sum"],
            })

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    cw_stub.assert_no_pending_responses()
    [waste] = result.waste_detected
    cost = (0.23 * 2 + 0.20) * 730
    assert (waste.resource_id, waste.estimated_monthly_cost, waste.price_source) == (
        "ep", pytest.approx(cost), "legacy-table"
    )
    assert waste.description == "No invocations in 14 days on ml.m5.large, ml.c5.large"
    assert result.total_monthly_cost == pytest.approx(cost)


@pytest.mark.usefixtures("sm_static_pricing")
def test_sagemaker_endpoint_without_datapoints_is_not_idle(ctx, stubs):
    sm, cw = ctx.regional_client("sagemaker"), ctx.regional_client("cloudwatch")
    _sagemaker_lists(stubs, sm, endpoints=["ep"])
    _two_variant_endpoint(stubs, sm)
    # Variant a reports zero use; variant b has no datapoints and its CPU query fails.
    zero_datapoints(stubs, cw, 2)
    no_datapoints(stubs, cw, 1)
    stubs.error(cw, "get_metric_statistics")

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    assert result.waste_detected == []
    assert result.recommendations == []
    assert result.analyzed is True
    assert result.warnings


def test_sagemaker_endpoint_describe_failure_assumes_no_instance(ctx, stubs):
    sm = ctx.regional_client("sagemaker")
    _sagemaker_lists(stubs, sm, endpoints=["ep"])
    stubs.error(sm, "describe_endpoint")

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    assert (result.waste_detected, result.recommendations, result.total_monthly_cost) == ([], [], 0)
    assert result.analyzed is True
    assert result.warnings


def test_sagemaker_training_jobs_get_no_zero_dollar_advice(ctx, stubs):
    sm = ctx.regional_client("sagemaker")
    _sagemaker_lists(stubs, sm, training_jobs=[
        {"TrainingJobName": "job", "TrainingJobStatus": "Failed"},
    ])

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    assert (result.recommendations, result.resource_count) == ([], 1)


@pytest.mark.usefixtures("sm_static_pricing")
def test_sagemaker_unknown_instance_family_price_is_graded_share(ctx, stubs):
    sm, cw = ctx.regional_client("sagemaker"), ctx.regional_client("cloudwatch")
    _sagemaker_lists(stubs, sm, endpoints=["ep"])
    _endpoint(stubs, sm, [("a", 1, "ml.inf2.xlarge")])
    zero_datapoints(stubs, cw, 2)

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    [waste] = result.waste_detected
    assert (waste.evidence, waste.estimated_monthly_cost) == ("share", pytest.approx(0.23 * 730))


def _busy_endpoint(ctx, stubs):
    """Two-variant endpoint with real traffic and CPU above the right-size threshold."""
    sm, cw = ctx.regional_client("sagemaker"), ctx.regional_client("cloudwatch")
    _sagemaker_lists(stubs, sm, endpoints=["ep"])
    _two_variant_endpoint(stubs, sm)
    for _ in range(2):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 1000.0}]})
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 50.0}]})
    return stubs.client(ctx.regional_client("application-autoscaling"))[1]


@pytest.mark.usefixtures("sm_static_pricing")
def test_sagemaker_auto_scaling_advice_only_without_scalable_targets(ctx, stubs):
    aas = _busy_endpoint(ctx, stubs)
    aas.add_response("describe_scalable_targets", {"ScalableTargets": []}, {
        "ServiceNamespace": "sagemaker",
        "ResourceIds": ["endpoint/ep/variant/a", "endpoint/ep/variant/b"],
    })

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    [rec] = result.recommendations
    assert rec.current_configuration == "Fixed 3 instances on ml.m5.large, ml.c5.large"
    assert rec.evidence == "share"


@pytest.mark.usefixtures("sm_static_pricing")
@pytest.mark.parametrize("scaled", [True, False], ids=["has-target", "lookup-fails"])
def test_sagemaker_no_auto_scaling_advice_when_scaled_or_unknown(ctx, stubs, scaled):
    aas = _busy_endpoint(ctx, stubs)
    if scaled:
        aas.add_response("describe_scalable_targets", {"ScalableTargets": [{
            "ServiceNamespace": "sagemaker", "ResourceId": "endpoint/ep/variant/a",
            "ScalableDimension": "sagemaker:variant:DesiredInstanceCount",
            "MinCapacity": 1, "MaxCapacity": 4, "RoleARN": "arn:aws:iam::1:role/r",
            "CreationTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
        }]})
    else:
        aas.add_client_error("describe_scalable_targets", "AccessDenied", "denied")

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    aas.assert_no_pending_responses()
    assert result.recommendations == []
    if not scaled:
        assert result.analyzed is True
        assert result.warnings


def _ecs_fargate_service(ctx, stubs, cpu_mem, autoscaling_ok=True, running=4):
    """One cluster with one Fargate service of `running` tasks; cluster metrics are empty."""
    ecs, cw = ctx.regional_client("ecs"), ctx.regional_client("cloudwatch")
    arn = "arn:aws:ecs:eu-west-1:1:cluster/c"
    stubs.ok(ecs, "list_clusters", {"clusterArns": [arn]})
    stubs.ok(ecs, "describe_clusters", {"clusters": [
        {"clusterName": "c", "clusterArn": arn, "runningTasksCount": running,
         "activeServicesCount": 1, "registeredContainerInstancesCount": 2},
    ]})
    no_datapoints(stubs, cw, 4)  # cluster CPU/memory utilization and reservation
    stubs.ok(ecs, "list_services", {"serviceArns": ["arn:aws:ecs:eu-west-1:1:service/c/svc"]})
    stubs.ok(ecs, "describe_services", {"services": [{
        "serviceName": "svc", "serviceArn": "arn:aws:ecs:eu-west-1:1:service/c/svc",
        "launchType": "FARGATE", "desiredCount": running, "runningCount": running,
        "taskDefinition": "arn:td:1",
    }]})
    for metrics in cpu_mem:  # service CPUUtilization, MemoryUtilization
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": metrics})
    aas = ctx.regional_client("application-autoscaling")
    if autoscaling_ok:
        stubs.ok(aas, "describe_scalable_targets", {"ScalableTargets": []})
    else:
        stubs.error(aas, "describe_scalable_targets")
    stubs.ok(ecs, "describe_task_definition", {"taskDefinition": {
        "taskDefinitionArn": "arn:td:1", "cpu": "4096", "memory": "8192",
    }})
    stubs.error(ctx.pricing(), "get_products")
    stubs.ok(ecs, "list_tasks", {"taskArns": []})


def _run_ecs(ctx):
    with scan_scope(ctx):
        return BUILT_IN_ANALYZERS.analyzers["ecs"].load().analyze(ctx)


def test_ecs_service_without_metrics_is_not_underutilized(ctx, stubs):
    _ecs_fargate_service(ctx, stubs, [[], []])
    result = _run_ecs(ctx)
    assert result.waste_detected == []
    # Only the auto-scaling advice (no targets found) remains; nothing usage-based.
    assert [r.recommended_configuration.split(" with")[0] for r in result.recommendations] == [
        "Enable auto-scaling"
    ]


def test_ecs_no_auto_scaling_advice_when_the_lookup_fails(ctx, stubs):
    _ecs_fargate_service(ctx, stubs, [[], []], autoscaling_ok=False)
    result = _run_ecs(ctx)
    assert result.recommendations == []
    assert result.analyzed is True
    assert result.warnings
    assert any("skipped" in warning for warning in warnings_from([result]))


def test_ecs_underused_fargate_service_offers_count_and_size_alternatives(ctx, stubs):
    low = [{"Average": 5.0, "Maximum": 10.0}]
    _ecs_fargate_service(ctx, stubs, [low, low])
    result = _run_ecs(ctx)

    # No full-cost "oversized" waste on top of the advice; no $50 per container instance.
    assert result.waste_detected == []
    by_config = {r.recommended_configuration: r for r in result.recommendations}
    count = by_config["2 tasks - Reduce due to low utilization"]
    size = by_config["2048 CPU / 4096 MB per task"]  # 4 vCPU / 8 GB -> 2 vCPU / 4 GB (valid)
    assert (count.evidence, size.evidence) == ("share", None)
    assert count.estimated_monthly_savings == pytest.approx(result.total_monthly_cost / 2)
    assert size.estimated_monthly_savings == pytest.approx(result.total_monthly_cost / 2)
    assert size.reasoning.startswith("Service svc (service-level average across its tasks)")
    # Alternatives on one service share one cluster-qualified id: the report counts the largest.
    assert {r.resource_id for r in result.recommendations} == {"c/svc"}
