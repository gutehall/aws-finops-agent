"""Stubber-driven smoke tests: one finding path per compute and database function analyzer."""

from contextlib import ExitStack
from datetime import datetime, timezone

import pytest
from botocore.stub import Stubber

from aws_finops_agent.analyzers.database_analyzer import analyze_database_services
from aws_finops_agent.analyzers.documentdb_analyzer import analyze_documentdb
from aws_finops_agent.analyzers.eks_analyzer import analyze_eks_clusters
from aws_finops_agent.analyzers.fargate_analyzer import analyze_fargate_tasks, recommend_fargate_size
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
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("fn", "OPTIMIZE_MEMORY", "MEDIUM")
    assert rec.evidence == "share"  # duration alone does not measure memory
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
    # Changed on purpose: measured zero invocations; empty datapoints are unknown use.
    datapoints(stubs, cw, 0, key="Sum")  # Invocations
    for _ in range(5):  # Duration, Errors, Throttles, ConcurrentExecutions, DeadLetterErrors
        datapoints(stubs, cw)
    stubs.ok(lam, "get_function", {})

    with scan_scope(ctx):
        [rec] = analyze_lambda_functions()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("dead", "TERMINATE", "HIGH")
    assert rec.estimated_monthly_savings == 0  # on-demand Lambda bills nothing unused


def test_lambda_without_invocation_datapoints_is_not_dead(ctx, stubs):
    lam, cw = ctx.regional_client("lambda"), ctx.regional_client("cloudwatch")
    stubs.ok(lam, "list_functions", {"Functions": [
        {"FunctionName": "unknown", "FunctionArn": "arn:unknown", "MemorySize": 1024, "Timeout": 300},
    ]})
    for _ in range(6):  # no datapoints at all
        datapoints(stubs, cw)
    stubs.ok(lam, "get_function", {})

    with scan_scope(ctx):
        recs = analyze_lambda_functions()

    stubs.assert_done()
    assert recs == []


def test_lambda_raises_when_functions_cannot_be_listed(ctx, stubs):
    stubs.error(ctx.regional_client("lambda"), "list_functions")
    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_lambda_functions()


# ---------------------------------------------------------------- Fargate


def test_fargate_makes_no_per_task_finding_from_service_or_cluster_metrics(ctx, stubs):
    ecs = ctx.regional_client("ecs")
    stubs.ok(ecs, "list_clusters", {"clusterArns": ["arn:aws:ecs:eu-west-1:1:cluster/c1"]})
    stubs.ok(ecs, "list_tasks", {"taskArns": [
        "arn:aws:ecs:eu-west-1:1:task/c1/t1", "arn:aws:ecs:eu-west-1:1:task/c1/t2",
    ]})
    stubs.ok(ecs, "describe_tasks", {"tasks": [
        {"taskArn": "arn:aws:ecs:eu-west-1:1:task/c1/t1", "group": "service:api",
         "taskDefinitionArn": "arn:td:1", "lastStatus": "RUNNING"},
        {"taskArn": "arn:aws:ecs:eu-west-1:1:task/c1/t2", "group": "family:batch",
         "taskDefinitionArn": "arn:td:2", "lastStatus": "RUNNING"},
    ]})

    # Service tasks are the ECS analyzer's; a standalone task has no metrics of its own.
    # No CloudWatch query, so no TERMINATE for "no data" either.
    with scan_scope(ctx):
        assert analyze_fargate_tasks() == []


@pytest.mark.parametrize(("size", "usage", "expected"), [
    ((1024, 2), (5, 5), (512, 1)),
    ((4096, 8), (5, 50), (2048, 8)),  # CPU only; 8 GB is valid for 2 vCPU
    ((4096, 30), (5, 50), None),  # 2 vCPU allows at most 16 GB: keep 4 vCPU, nothing to cut
    ((4096, 30), (5, 5), (2048, 15)),
    ((256, 2), (50, 5), (256, 1)),
    ((256, 0.5), (5, 5), None),
    ((8192, 60), (50, 5), (8192, 32)),  # 30 GB rounded up to the 4 GB step, min 16
])
def test_recommend_fargate_size_keeps_valid_combinations(size, usage, expected):
    result = recommend_fargate_size(
        size[0], size[1], avg_cpu=usage[0], max_cpu=usage[0] * 2,
        avg_memory=usage[1], max_memory=usage[1] * 2 if usage[1] < 25 else 90,
    )
    assert (result[:2] if result else None) == expected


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
    stubs.ok(eks, "list_fargate_profiles", {"fargateProfileNames": []})
    stubs.error(pricing, "get_products")  # m5.large -> embedded table
    datapoints(stubs, cw, 0.0)  # node_cpu_utilization
    datapoints(stubs, cw, 0.0)  # node_memory_utilization
    datapoints(stubs, cw)  # node_number_of_running_pods: none, so no pod-density finding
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


def test_eks_without_container_insights_data_reports_no_idle_or_oversized_cluster(ctx, stubs):
    eks, cw = ctx.regional_client("eks"), ctx.regional_client("cloudwatch")
    pricing = ctx.pricing()
    stubs.ok(eks, "list_clusters", {"clusters": ["c1"]})
    stubs.ok(eks, "describe_cluster", {"cluster": {
        "name": "c1", "arn": "arn:aws:eks:eu-west-1:1:cluster/c1", "tags": {},
    }})
    stubs.ok(eks, "list_nodegroups", {"nodegroups": ["ng"]})
    stubs.ok(eks, "describe_nodegroup", {"nodegroup": {
        "nodegroupName": "ng", "instanceTypes": ["m5.large"], "capacityType": "SPOT",
        "scalingConfig": {"minSize": 1, "maxSize": 4, "desiredSize": 2},
    }})
    stubs.ok(eks, "list_fargate_profiles", {"fargateProfileNames": []})
    stubs.error(pricing, "get_products")
    for _ in range(3):
        datapoints(stubs, cw)

    with scan_scope(ctx):
        recs = analyze_eks_clusters()

    stubs.assert_done()  # no Spot price lookup: the nodegroup already runs on Spot
    assert recs == []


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


RDS_M5 = {
    "DBInstanceIdentifier": "db2", "DBInstanceClass": "db.m5.large", "Engine": "postgres",
    "AllocatedStorage": 20, "DBInstanceStatus": "available",
}


def test_rds_without_datapoints_reports_nothing(ctx, stubs):
    rds, cw = ctx.regional_client("rds"), ctx.regional_client("cloudwatch")
    stubs.ok(rds, "describe_db_instances", {"DBInstances": [RDS_M5]})
    datapoints(stubs, cw)
    datapoints(stubs, cw)

    with scan_scope(ctx):
        assert analyze_rds_instances() == []
    stubs.assert_done()


def test_rds_reads_the_hourly_maximum_so_spikes_block_a_downsize(ctx, stubs):
    rds, cw = ctx.regional_client("rds"), ctx.regional_client("cloudwatch")
    stubs.ok(rds, "describe_db_instances", {"DBInstances": [RDS_M5]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 10.0, "Maximum": 90.0}]})
    datapoints(stubs, cw, 5.0)  # DatabaseConnections

    with scan_scope(ctx):
        assert analyze_rds_instances() == []
    stubs.assert_done()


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
    # Changed on purpose: measured zeros; empty datapoints no longer read as idle.
    for _ in range(3):
        datapoints(stubs, cw, 0)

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
    # Fixed dollar guesses, not priced from the instance class.
    assert (aurora.evidence, nep.evidence) == ("share", "share")


def test_database_without_datapoints_reports_nothing(ctx, stubs):
    rds, neptune, cw = (ctx.regional_client(s) for s in ("rds", "neptune", "cloudwatch"))
    stubs.ok(rds, "describe_db_clusters", {"DBClusters": [
        {"DBClusterIdentifier": "au", "Engine": "aurora-mysql", "EngineMode": "provisioned"},
    ]})
    for _ in range(4):
        datapoints(stubs, cw)
    stubs.ok(neptune, "describe_db_clusters", {"DBClusters": [{"DBClusterIdentifier": "nep"}]})
    stubs.error(cw, "get_metric_statistics")  # failed query is an AWS error, not zero

    with scan_scope(ctx), pytest.raises(Exception, match="denied"):
        analyze_database_services()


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
    datapoints(stubs, cw, 0.0)
    datapoints(stubs, cw, 0.0)
    stubs.error(ctx.pricing(), "get_products")  # unknown node type: PricingError -> estimate
    datapoints(stubs, cw, 10.0)  # PercentageDiskSpaceUsed (not ra3: local storage)

    with scan_scope(ctx):
        idle, scale = analyze_redshift_clusters()

    stubs.assert_done()
    assert (idle.action_type, idle.estimated_monthly_savings, idle.price_source) == (
        "TERMINATE", 2000, "legacy-table"
    )
    # The $500 per node is a guess for an unknown node type: graded share.
    assert (idle.evidence, scale.evidence, scale.confidence) == ("share", "share", "MEDIUM")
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


def test_redshift_without_datapoints_reports_no_idle_or_oversized_cluster(ctx, stubs):
    redshift, cw = ctx.regional_client("redshift"), ctx.regional_client("cloudwatch")
    stubs.ok(redshift, "describe_clusters", {"Clusters": [{
        "ClusterIdentifier": "rs", "NodeType": "zz.unknown", "NumberOfNodes": 4,
        "ClusterStatus": "available",
    }]})
    datapoints(stubs, cw)
    datapoints(stubs, cw)
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        assert analyze_redshift_clusters() == []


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
    # Changed on purpose: measured zeros; empty datapoints no longer read as idle.
    for _ in range(4):
        datapoints(stubs, cw, 0)

    with scan_scope(ctx):
        recs = analyze_documentdb()

    stubs.assert_done()
    assert [r.evidence for r in recs[:2]] == ["share", "share"]
    assert recs[1].current_configuration["instanceClass"] == "db.r5.large"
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


def test_documentdb_without_datapoints_reports_only_backup_retention(ctx, stubs):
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

    assert [r.action_type for r in recs] == ["MODIFY"]
    assert recs[0].recommended_configuration == {"backupRetentionDays": 7}


@pytest.mark.parametrize(("disk", "expected_nodes"), [([60.0], 4), ([20.0], 2), (None, None)])
def test_redshift_scale_on_local_storage_keeps_room_for_the_data(ctx, stubs, disk, expected_nodes):
    redshift, cw = ctx.regional_client("redshift"), ctx.regional_client("cloudwatch")
    stubs.ok(redshift, "describe_clusters", {"Clusters": [{
        "ClusterIdentifier": "rs", "NodeType": "dc2.8xlarge", "NumberOfNodes": 4,
        "ClusterStatus": "available",
    }]})
    datapoints(stubs, cw, 10.0)  # CPU
    datapoints(stubs, cw, 5.0)  # connections
    stubs.error(ctx.pricing(), "get_products")
    if disk is None:
        datapoints(stubs, cw)
    else:
        datapoints(stubs, cw, *disk)

    with scan_scope(ctx):
        recs = analyze_redshift_clusters()

    # CPU alone would give ceil(4 * 0.10 * 1.3) = 1 node; 60% disk needs all 4.
    if expected_nodes is None or expected_nodes == 4:
        assert recs == []
    else:
        [scale] = recs
        assert scale.recommended_configuration["nodeCount"] == expected_nodes
        assert scale.evidence is None  # dc2.8xlarge is in the embedded table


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
    assert (magnetic.evidence, memory.evidence) == ("share", "share")  # guessed amounts
    assert memory.reasoning == (
        "Timestream table t has memory store retention of 8767 hours. Hot storage is "
        "expensive; consider shorter retention for non-critical data."
    )
