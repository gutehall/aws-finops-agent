"""Stubber-driven smoke tests: one finding path per compute and database function analyzer."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import Stubber

from aws_finops_agent.analyzers.database_analyzer import analyze_database_services
from aws_finops_agent.analyzers.documentdb_analyzer import analyze_documentdb
from aws_finops_agent.analyzers.eks_analyzer import analyze_eks_clusters
from aws_finops_agent.analyzers.fargate_analyzer import analyze_fargate_tasks
from aws_finops_agent.analyzers.lambda_analyzer import analyze_lambda_functions
from aws_finops_agent.analyzers.rds_analyzer import analyze_rds_instances
from aws_finops_agent.analyzers.redshift_analyzer import analyze_redshift_clusters
from aws_finops_agent.analyzers.timestream_analyzer import analyze_timestream
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services.aws_pricing_service import AWSPricingService, clear_price_cache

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


def datapoints(stubs, cloudwatch, *averages, key="Average"):
    stubs.ok(cloudwatch, "get_metric_statistics", {"Datapoints": [{key: v} for v in averages]})


# ---------------------------------------------------------------- Lambda


def test_lambda_reports_an_oversized_fast_function_for_memory_reduction(ctx, stubs):
    lam, cw = ctx.regional_client("lambda"), ctx.regional_client("cloudwatch")
    stubs.ok(lam, "list_functions", {"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:fn", "MemorySize": 1024, "Timeout": 10},
    ]})
    datapoints(stubs, cw, 1_000_000, 1_000_000, key="Sum")  # Invocations
    datapoints(stubs, cw, 100, 300)  # Duration: avg 200 ms
    for _ in range(4):  # Errors, Throttles, ConcurrentExecutions, DeadLetterErrors
        datapoints(stubs, cw)
    stubs.ok(lam, "get_function", {"Tags": {"team": "a"}})

    with scan_scope(ctx):
        [rec] = analyze_lambda_functions()

    stubs.assert_done()
    current = (2e6 * 2e-7 + 1 * 0.2 * 2e6 * 0.0000166667) * (30 / 7)
    new = (2e6 * 2e-7 + 0.5 * 0.2 * 1.05 * 2e6 * 0.0000166667) * (30 / 7)
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("fn", "OPTIMIZE_MEMORY", "HIGH")
    assert rec.estimated_monthly_savings == pytest.approx(current - new)
    assert rec.recommended_configuration == {"memorySize": 512, "timeout": 10}
    assert rec.tags == {"team": "a"}
    assert rec.price_source is None  # the registry marks embedded pricing
    assert rec.reasoning == (
        "Function averages 200ms execution time with 1024MB memory. Reducing to 512MB "
        "could maintain performance while reducing costs."
    )


def test_lambda_reports_an_uninvoked_function_with_a_long_timeout_as_terminate(ctx, stubs):
    lam, cw = ctx.regional_client("lambda"), ctx.regional_client("cloudwatch")
    stubs.ok(lam, "list_functions", {"Functions": [
        {"FunctionName": "dead", "FunctionArn": "arn:dead", "MemorySize": 1024, "Timeout": 300},
    ]})
    for _ in range(6):  # no invocations, no duration, no errors, ...
        datapoints(stubs, cw)
    stubs.ok(lam, "get_function", {})

    with scan_scope(ctx):
        [rec] = analyze_lambda_functions()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("dead", "TERMINATE", "HIGH")


def test_lambda_raises_when_functions_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("lambda"), "list_functions")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_lambda_functions()


# ---------------------------------------------------------------- Fargate


def test_fargate_reports_a_task_without_metrics_as_terminate(ctx, stubs):
    ecs, cw = ctx.regional_client("ecs"), ctx.regional_client("cloudwatch")
    stubs.ok(ecs, "list_clusters", {"clusterArns": ["arn:aws:ecs:eu-west-1:1:cluster/c1"]})
    stubs.ok(ecs, "list_tasks", {"taskArns": ["arn:aws:ecs:eu-west-1:1:task/c1/t1"]})
    stubs.ok(ecs, "describe_tasks", {"tasks": [{
        "taskArn": "arn:aws:ecs:eu-west-1:1:task/c1/t1",
        "clusterArn": "arn:aws:ecs:eu-west-1:1:cluster/c1",
        "taskDefinitionArn": "arn:td:1",
        "lastStatus": "RUNNING",
        "createdAt": datetime.now(timezone.utc) - timedelta(days=1),
        "tags": [{"key": "env", "value": "dev"}],
    }]})
    stubs.ok(ecs, "describe_task_definition", {"taskDefinition": {
        "taskDefinitionArn": "arn:td:1", "cpu": "1024", "memory": "2048",
        "runtimePlatform": {"cpuArchitecture": "ARM64"},
    }})
    datapoints(stubs, cw)
    datapoints(stubs, cw)
    stubs.error(ctx.pricing(), "get_products")
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        [rec] = analyze_fargate_tasks()

    assert (rec.resource_id, rec.action_type, rec.confidence) == ("t1", "TERMINATE", "MEDIUM")
    fallback = AWSPricingService._get_fargate_fallback_price
    hourly = fallback("vcpu", "eu-west-1", "arm64") + 2 * fallback("memory", "eu-west-1", "arm64")
    assert rec.estimated_monthly_savings == pytest.approx(hourly * 730)
    assert rec.price_source == "legacy-table"
    assert rec.current_configuration["cpu"] == "1024 (1 vCPU)"
    assert rec.current_configuration["memory"] == "2048MB (2GB)"
    assert rec.recommended_configuration == {}
    assert rec.tags == {"env": "dev"}
    assert rec.reasoning == (
        "No utilization metrics available - possibly unused or very short-lived task"
    )


def test_fargate_raises_when_clusters_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("ecs"), "list_clusters")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_fargate_tasks()


# ---------------------------------------------------------------- EKS


def test_eks_reports_an_idle_static_cluster(ctx, stubs):
    eks, cw, ec2 = (ctx.regional_client(s) for s in ("eks", "cloudwatch", "ec2"))
    pricing = ctx.pricing()
    stubs.ok(eks, "list_clusters", {"clusters": ["c1"]})
    stubs.ok(eks, "describe_cluster", {"cluster": {
        "name": "c1", "arn": "arn:aws:eks:eu-west-1:1:cluster/c1", "tags": {"team": "a"},
    }})
    stubs.ok(eks, "list_nodegroups", {"nodegroups": ["ng"]})
    stubs.ok(eks, "describe_nodegroup", {"nodegroup": {
        "nodegroupName": "ng", "instanceTypes": ["m5.large"],
        "scalingConfig": {"minSize": 2, "maxSize": 2, "desiredSize": 2},
    }})
    stubs.error(eks, "list_fargate_profiles")  # swallowed: no profiles
    stubs.error(pricing, "get_products")  # m5.large -> embedded table
    for _ in range(5):
        datapoints(stubs, cw)
    stubs.ok(ec2, "describe_spot_price_history", {"SpotPriceHistory": [
        {"SpotPrice": "0.01"}, {"SpotPrice": "0.01"},
    ]})
    for _ in range(7):  # six general-purpose alternatives and t4g.medium
        stubs.error(pricing, "get_products")

    with scan_scope(ctx):
        recs = analyze_eks_clusters()

    stubs.assert_done()
    node = AWSPricingService._get_fallback_price("AmazonEC2", "m5.large", "eu-west-1")
    assert node > 0
    by_action = {}
    for rec in recs:
        by_action.setdefault(rec.action_type, []).append(rec)
    [idle] = by_action["TERMINATE"]
    assert idle.estimated_monthly_savings == pytest.approx(73 + 2 * node)
    assert idle.price_source == "legacy-table"
    assert idle.evidence is None  # full measured price, not an assumed share
    assert idle.reasoning == (
        "EKS cluster has 2 nodes with very low utilization (CPU: 0.00%, Memory: 0.00%). "
        "Consider terminating if no longer needed."
    )
    [scale] = by_action["SCALE"]
    assert scale.recommended_configuration["totalNodes"] == 1
    assert scale.estimated_monthly_savings == pytest.approx(node)
    autoscaler, spot = by_action["MODIFY"]
    assert autoscaler.resource_id == "c1/ng"
    assert autoscaler.reasoning.startswith(
        "Node group has static sizing (min=2, max=2, desired=2), preventing automatic scaling."
    )
    assert spot.resource_id == "c1/m5.large"
    assert spot.estimated_monthly_savings == pytest.approx((node - 0.01 * 730) * 2)
    assert spot.confidence == "HIGH"
    assert [r.action_type for r in recs][:4] == ["TERMINATE", "SCALE", "MODIFY", "MODIFY"]
    assert all(r.tags == {"team": "a"} for r in recs)


def test_eks_raises_when_clusters_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("eks"), "list_clusters")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_eks_clusters()


# ---------------------------------------------------------------- RDS


def test_rds_reports_an_unused_multi_az_instance_with_legacy_pricing(ctx, stubs):
    rds, cw = ctx.regional_client("rds"), ctx.regional_client("cloudwatch")
    stubs.ok(rds, "describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "db1", "DBInstanceClass": "db.t3.small", "Engine": "mysql",
        "AllocatedStorage": 20, "DBInstanceStatus": "available", "MultiAZ": True,
        "TagList": [{"Key": "team", "Value": "a"}],
    }]})
    datapoints(stubs, cw, 1.0)  # CPUUtilization
    datapoints(stubs, cw, 0.0)  # DatabaseConnections
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        [rec] = analyze_rds_instances()

    stubs.assert_done()
    fallback = AWSPricingService._get_fallback_price("AmazonRDS", "db.t3.small", "eu-west-1")
    compute = fallback * 2 if fallback > 0 else 0.040 * 730 * 2
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("db1", "TERMINATE", "HIGH")
    assert rec.estimated_monthly_savings == pytest.approx(compute + 0.115 * 20 * 2)
    assert rec.price_source == "legacy-table"
    assert rec.reasoning == "Potentially unused: avg 0.0 connections, 1.0% CPU"
    assert rec.current_configuration == {
        "dbInstanceClass": "db.t3.small", "engine": "mysql", "storage": 20, "status": "available",
    }
    assert rec.tags == {"team": "a"}


def test_rds_raises_when_instances_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("rds"), "describe_db_instances")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_rds_instances()


# ---------------------------------------------------------------- Database (Aurora, Neptune)


def test_database_reports_low_cpu_aurora_and_idle_neptune(ctx, stubs):
    rds, neptune, cw = (ctx.regional_client(s) for s in ("rds", "neptune", "cloudwatch"))
    stubs.ok(rds, "describe_db_clusters", {"DBClusters": [
        {"DBClusterIdentifier": "pg", "Engine": "postgres"},  # not Aurora: skipped
        {"DBClusterIdentifier": "au", "Engine": "aurora-mysql", "EngineMode": "provisioned"},
    ]})
    datapoints(stubs, cw, 12.34)  # CPU
    datapoints(stubs, cw, 5)  # connections
    datapoints(stubs, cw)
    datapoints(stubs, cw)
    stubs.ok(neptune, "describe_db_clusters", {"DBClusters": [{"DBClusterIdentifier": "nep"}]})
    for _ in range(3):
        datapoints(stubs, cw)

    with scan_scope(ctx):
        aurora, nep = analyze_database_services()

    stubs.assert_done()
    assert (aurora.resource_id, aurora.resource_type, aurora.action_type) == ("au", "AURORA", "RESIZE")
    assert aurora.estimated_monthly_savings == 50
    assert aurora.current_configuration == {"cpuUtilization": 12.34}
    assert aurora.reasoning == (
        "Aurora cluster has low CPU utilization (12.3%). Consider downsizing instance class."
    )
    assert (nep.resource_id, nep.resource_type, nep.action_type) == ("nep", "NEPTUNE", "TERMINATE")
    assert nep.estimated_monthly_savings == 200
    assert nep.reasoning == "Neptune cluster appears idle (CPU: 0.0%, Connections: 0)"
    assert nep.price_source is None  # the registry marks embedded pricing


def test_database_raises_when_clusters_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("rds"), "describe_db_clusters")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_database_services()


# ---------------------------------------------------------------- Redshift


def test_redshift_reports_an_idle_oversized_cluster(ctx, stubs):
    redshift, cw = ctx.regional_client("redshift"), ctx.regional_client("cloudwatch")
    stubs.ok(redshift, "describe_clusters", {"Clusters": [{
        "ClusterIdentifier": "rs", "NodeType": "zz.unknown", "NumberOfNodes": 4,
        "ClusterStatus": "available", "Tags": [{"Key": "team", "Value": "a"}],
    }]})
    datapoints(stubs, cw)
    datapoints(stubs, cw)
    stubs.error(ctx.pricing(), "get_products")  # unknown node type: PricingError -> estimate

    with scan_scope(ctx):
        idle, scale = analyze_redshift_clusters()

    stubs.assert_done()
    assert (idle.action_type, idle.estimated_monthly_savings, idle.price_source) == (
        "TERMINATE", 2000, "legacy-table"
    )
    assert idle.reasoning == (
        "Redshift cluster has very low utilization (CPU: 0.00%, Connections: 0.00). "
        "Consider pausing or terminating if not needed."
    )
    assert (scale.action_type, scale.estimated_monthly_savings) == ("SCALE", 1500)
    assert scale.recommended_configuration == {"nodeCount": 1, "estimatedMonthlyCost": 500}
    assert scale.reasoning == (
        "Redshift cluster is oversized with low CPU utilization (0.00%). "
        "Right-sizing from 4 to 1 nodes would save $1500.00/month."
    )
    assert idle.tags == {"team": "a"}


def test_redshift_raises_when_clusters_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("redshift"), "describe_clusters")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_redshift_clusters()


# ---------------------------------------------------------------- DocumentDB


def test_documentdb_reports_an_idle_cluster_with_long_backup_retention(ctx, stubs):
    docdb, cw = ctx.regional_client("docdb"), ctx.regional_client("cloudwatch")
    stubs.ok(docdb, "describe_db_clusters", {"DBClusters": [
        {"DBClusterIdentifier": "doc", "BackupRetentionPeriod": 14},
    ]})
    stubs.ok(docdb, "describe_db_instances", {"DBInstances": [
        {"DBInstanceClass": "db.r5.large"}, {"DBInstanceClass": "db.r5.large"},
    ]})
    for _ in range(4):
        datapoints(stubs, cw)

    with scan_scope(ctx):
        recs = analyze_documentdb()

    stubs.assert_done()
    assert [(r.action_type, r.estimated_monthly_savings) for r in recs] == [
        ("TERMINATE", 300),
        ("RESIZE", 50),
        ("MODIFY", 0),
        ("MODIFY", pytest.approx(200 * 0.095 * 7 * 0.3)),
    ]
    assert recs[0].reasoning == "DocumentDB cluster appears idle (CPU: 0.0%, Connections: 0)"
    assert recs[2].reasoning == (
        "DocumentDB cluster has low CPU utilization (0.0%) with 2 instance(s). "
        "Consider reviewing storage and instance configuration."
    )
    assert recs[3].reasoning == (
        "DocumentDB cluster has long backup retention (14 days). Consider reducing to 7 days "
        "unless compliance requires longer retention."
    )


# ---------------------------------------------------------------- Timestream


def test_timestream_reports_long_retention_tables(ctx, stubs):
    ts = ctx.regional_client("timestream-write")
    stubs.ok(ts, "list_databases", {"Databases": [{"DatabaseName": "db"}]})
    stubs.ok(ts, "describe_database", {"Database": {"DatabaseName": "db"}})
    stubs.ok(ts, "list_tables", {"Tables": [{"TableName": "t"}]})
    stubs.ok(ts, "describe_table", {"Table": {
        "Arn": "arn:ts:t", "TableName": "t",
        "RetentionProperties": {
            "MagneticStoreRetentionPeriodInDays": 3650, "MemoryStoreRetentionPeriodInHours": 8767,
        },
    }})

    with scan_scope(ctx):
        magnetic, memory = analyze_timestream()

    assert (magnetic.resource_id, magnetic.estimated_monthly_savings) == ("arn:ts:t", 36.5)
    assert magnetic.reasoning == (
        "Timestream table t has magnetic store retention of 3650 days. Consider reducing to "
        "730 days if long-term storage is not required."
    )
    assert magnetic.recommended_configuration == {"magneticStoreRetentionDays": 730}
    assert (memory.estimated_monthly_savings, memory.confidence) == (10, "LOW")
    assert memory.reasoning == (
        "Timestream table t has memory store retention of 8767 hours. Hot storage is "
        "expensive; consider shorter retention for non-critical data."
    )
