"""Regression tests for Python-native data correctness fixes across pricing, AWS APIs,
CloudWatch metrics, analyzer math, deduplication/reporting, identity matching, and pagination.
"""

from __future__ import annotations

import json
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY, Stubber

from aws_finops_agent.analyzers.amazon_q_analyzer import analyze_amazon_q
from aws_finops_agent.analyzers.analytics_analyzer import analyze_analytics_services
from aws_finops_agent.analyzers.apigateway_analyzer import analyze_api_gateways
from aws_finops_agent.analyzers.cloudwatch_analyzer import analyze_cloudwatch
from aws_finops_agent.analyzers.directconnect_analyzer import _get_smaller_port_size
from aws_finops_agent.analyzers.ebs_analyzer import _volume_cost
from aws_finops_agent.analyzers.ec2_analyzer import EC2Analyzer
from aws_finops_agent.analyzers.function_adapter import FunctionBasedAnalyzerAdapter
from aws_finops_agent.analyzers.elb_analyzer import analyze_load_balancers
from aws_finops_agent.analyzers.fargate_analyzer import analyze_fargate_tasks
from aws_finops_agent.analyzers.lambda_analyzer import analyze_lambda_functions
from aws_finops_agent.analyzers.opensearch_analyzer import (
    OpenSearchAnalyzer,
    _account_id_from_arn,
)
from aws_finops_agent.analyzers.rds_analyzer import analyze_rds_instances
from aws_finops_agent.analyzers.redshift_analyzer import analyze_redshift_clusters
from aws_finops_agent.analyzers.route53_analyzer import analyze_route53
from aws_finops_agent.analyzers.s3_analyzer import S3Analyzer
from aws_finops_agent.analyzers.sagemaker_analyzer import SageMakerAnalyzer
from aws_finops_agent.analyzers.workflow_analyzer import analyze_workflow_services
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.data.fallback_pricing import FALLBACK_PRICING
from aws_finops_agent.identity import _match_arn
from aws_finops_agent.models import (
    BilledService,
    Inventory,
    ServiceAnalysisResult,
    ServiceMetrics,
    ServiceNote,
    Verdict,
    WasteDetectionResult,
)
from aws_finops_agent.report import build_report
from aws_finops_agent.review import collect_findings
from aws_finops_agent.service_mappings import SERVICE_MAPPINGS
from aws_finops_agent.services.analyzer_registry import assemble_findings
from aws_finops_agent.services.aws_pricing_service import AWSPricingService, clear_price_cache
from aws_finops_agent.services.data_transfer_optimization_service import (
    DataTransferOptimizationService,
    is_data_transfer_usage_type,
)
from aws_finops_agent.services.right_sizing_service import (
    InstanceTypeInfo,
    RightSizingService,
    UtilizationMetrics,
    right_size_resource,
)
from aws_finops_agent.services.savings_plans_service import SavingsPlansService


class _Stubs:
    def __init__(self, stack: ExitStack) -> None:
        self._stack = stack
        self._by_client: dict[int, Stubber] = {}

    def _for(self, client) -> Stubber:
        stub = self._by_client.get(id(client))
        if stub is None:
            stub = self._stack.enter_context(Stubber(client))
            self._by_client[id(client)] = stub
        return stub

    def ok(self, client, op: str, response: dict, expected: dict | None = None) -> None:
        self._for(client).add_response(op, response, expected)

    def error(self, client, op: str, code: str = "AccessDenied") -> None:
        self._for(client).add_client_error(op, code, "denied")

    def assert_done(self) -> None:
        for stub in self._by_client.values():
            stub.assert_no_pending_responses()


@dataclass
class _EmptyLLM:
    status: str = "skipped"
    provider: str | None = None
    model: str | None = None
    reason: str | None = None


@dataclass
class _EmptyReview:
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    notes: list[ServiceNote] = field(default_factory=list)
    llm: _EmptyLLM = field(default_factory=_EmptyLLM)


@pytest.fixture
def env(aws_env):
    clear_price_cache()
    ctx = ScanContext(region="eu-west-1")
    with ExitStack() as stack:
        stubs = _Stubs(stack)
        yield ctx, stubs
    clear_price_cache()


# ---------------------------------------------------------------- Pricing & Right-Sizing


def test_pricing_parser_does_not_multiply_monthly_or_request_units_by_730():
    def _product(unit: str, usd: str) -> str:
        return json.dumps({
            "terms": {
                "OnDemand": {
                    "t1": {
                        "priceDimensions": {
                            "d1": {"unit": unit, "pricePerUnit": {"USD": usd}}
                        }
                    }
                }
            }
        })

    assert AWSPricingService._parse_pricing_data(
        _product("Hrs", "0.10"), "AmazonEC2"
    ) == pytest.approx(73.0)
    assert AWSPricingService._parse_pricing_data(
        _product("GB-Mo", "0.023"), "AmazonS3"
    ) == pytest.approx(0.023)
    assert AWSPricingService._parse_pricing_data(
        _product("Requests", "0.0000035"), "AmazonApiGateway"
    ) == pytest.approx(0.0000035)


def test_fallback_pricing_covers_modern_families_and_regional_ebs_s3():
    us_east = FALLBACK_PRICING["regions"]["us-east-1"]
    eu_west = FALLBACK_PRICING["regions"]["eu-west-1"]
    for inst in ("t4g.xlarge", "m6g.large", "m7g.large", "c7i.large", "r7g.xlarge"):
        assert inst in us_east["ec2"]
    for db in ("db.t4g.medium", "db.m6g.large", "db.r6g.large"):
        assert db in us_east["rds"]
    assert eu_west["ebs"]["gp3"] > 0
    assert eu_west["s3"]["standard"] > 0


def test_right_sizing_matches_instance_type_and_uses_percent_unit_math():
    sizes = [
        InstanceTypeInfo(
            v_cpus=2, memory_gb=8, network_performance="low", cost_per_month=70,
            instance_type="m5.large",
        ),
        InstanceTypeInfo(
            v_cpus=4, memory_gb=16, network_performance="med", cost_per_month=140,
            instance_type="m5.xlarge",
        ),
        InstanceTypeInfo(
            v_cpus=8, memory_gb=32, network_performance="high", cost_per_month=280,
            instance_type="m5.2xlarge",
        ),
    ]
    # 15% of 8 vCPUs = 1.2 vCPUs; with default 30% headroom -> 1.56 <= 2 vCPUs (m5.large).
    # 15% of 32 GB = 4.8 GB; with 30% headroom -> 6.24 <= 8 GB (m5.large).
    metrics = UtilizationMetrics(
        avg_cpu=10.0, max_cpu=15.0, min_cpu=5.0,
        avg_memory=12.0, max_memory=15.0, min_memory=8.0,
        sample_count=600, time_range_days=14,
    )
    rec = right_size_resource("m5.2xlarge", metrics, sizes)
    assert rec is not None
    assert rec.current_size == "m5.2xlarge"
    assert rec.recommended_size == "m5.large"
    assert rec.estimated_savings == pytest.approx(210.0)


def test_right_sizing_cluster_uses_max_of_cpu_and_memory_requirements():
    metrics = UtilizationMetrics(
        avg_cpu=10.0, max_cpu=15.0, min_cpu=5.0,
        avg_memory=40.0, max_memory=50.0, min_memory=30.0,
        sample_count=600, time_range_days=14,
    )
    # CPU needs ceil(10 * 0.15 * 1.3) = 2; Memory needs ceil(10 * 0.50 * 1.3) = 7 -> must pick 7!
    rec = RightSizingService().right_size_cluster(10, metrics, cost_per_node=100.0)
    assert rec is not None
    assert rec.recommended_size == 7
    assert rec.estimated_savings == pytest.approx(300.0)


def test_sagemaker_notebook_cost_is_not_inflated_730x(env):
    ctx, stubs = env
    sm, cw, pricing = (
        ctx.regional_client("sagemaker"),
        ctx.regional_client("cloudwatch"),
        ctx.pricing(),
    )
    stubs.ok(sm, "list_notebook_instances", {"NotebookInstances": [
        {
            "NotebookInstanceName": "nb1",
            "NotebookInstanceArn": "arn:aws:sagemaker:eu-west-1:1:notebook-instance/nb1",
            "NotebookInstanceStatus": "InService",
            "InstanceType": "ml.t3.medium",
            "LastModifiedTime": datetime.now(timezone.utc) - timedelta(days=20),
        }
    ]})
    stubs.ok(sm, "list_endpoints", {"Endpoints": []})
    stubs.ok(sm, "list_training_jobs", {"TrainingJobSummaries": []})
    stubs.ok(sm, "list_processing_jobs", {"ProcessingJobSummaries": []})
    stubs.ok(sm, "list_domains", {"Domains": []})
    stubs.ok(sm, "list_pipelines", {"PipelineSummaries": []})
    stubs.ok(sm, "describe_notebook_instance", {
        "NotebookInstanceName": "nb1",
        "NotebookInstanceArn": "arn:aws:sagemaker:eu-west-1:1:notebook-instance/nb1",
        "NotebookInstanceStatus": "InService",
        "InstanceType": "ml.t3.medium",
    })
    # Return $0.05/hr -> AWSPricingService returns $36.50/month; SageMaker must NOT * 730 again.
    stubs.ok(pricing, "get_products", {"PriceList": [json.dumps({
        "terms": {"OnDemand": {"t1": {"priceDimensions": {
            "d1": {"unit": "Hrs", "pricePerUnit": {"USD": "0.05"}}
        }}}}
    })]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 0.5}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 1.0}]})

    with scan_scope(ctx):
        result = SageMakerAnalyzer().analyze()

    stubs.assert_done()
    assert result.total_monthly_cost == pytest.approx(36.5)
    assert result.waste_detected[0].estimated_monthly_cost == pytest.approx(36.5)


# ---------------------------------------------------------------- AWS API & CW Fixes


def test_amazon_q_parses_top_level_get_application_response(env):
    ctx, stubs = env
    q = ctx.regional_client("qbusiness")
    app_id = "12345678-1234-1234-1234-123456789012"
    app_arn = f"arn:aws:qbusiness:eu-west-1:1:application/{app_id}"
    stubs.ok(q, "list_applications", {"applications": [{"applicationId": app_id}]})
    stubs.ok(q, "get_application", {
        "applicationId": app_id,
        "applicationArn": app_arn,
        "displayName": "assistant",
        "status": "FAILED",
        "autoSubscriptionConfiguration": {"autoSubscribe": "ENABLED"},
    })
    stubs.ok(q, "list_indices", {"indices": []})

    with scan_scope(ctx):
        [rec] = analyze_amazon_q()

    stubs.assert_done()
    assert rec.resource_id == app_id
    assert rec.current_configuration == {"status": "FAILED"}
    assert '"assistant" is FAILED' in rec.reasoning


def test_fargate_uses_service_name_from_task_group_in_cw_dimensions(env):
    ctx, stubs = env
    ecs, cw = ctx.regional_client("ecs"), ctx.regional_client("cloudwatch")
    stubs.ok(ecs, "list_clusters", {"clusterArns": ["arn:aws:ecs:eu-west-1:1:cluster/prod"]})
    stubs.ok(ecs, "list_tasks", {"taskArns": ["arn:aws:ecs:eu-west-1:1:task/prod/t1"]})
    stubs.ok(ecs, "describe_tasks", {"tasks": [{
        "taskArn": "arn:aws:ecs:eu-west-1:1:task/prod/t1",
        "clusterArn": "arn:aws:ecs:eu-west-1:1:cluster/prod",
        "taskDefinitionArn": "arn:td:1",
        "group": "service:api-svc",
        "lastStatus": "RUNNING",
        "createdAt": datetime.now(timezone.utc) - timedelta(days=2),
    }]})
    stubs.ok(ecs, "describe_task_definition", {"taskDefinition": {
        "taskDefinitionArn": "arn:td:1", "cpu": "512", "memory": "1024",
    }})
    expected_dims = [
        {"Name": "ServiceName", "Value": "api-svc"},
        {"Name": "ClusterName", "Value": "prod"},
    ]
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
        "Namespace": "AWS/ECS", "MetricName": "CPUUtilization", "Dimensions": expected_dims,
        "StartTime": ANY, "EndTime": ANY, "Period": 3600, "Statistics": ["Average", "Maximum"],
    })
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
        "Namespace": "AWS/ECS", "MetricName": "MemoryUtilization", "Dimensions": expected_dims,
        "StartTime": ANY, "EndTime": ANY, "Period": 3600, "Statistics": ["Average", "Maximum"],
    })
    stubs.error(ctx.pricing(), "get_products")
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        [rec] = analyze_fargate_tasks()

    stubs.assert_done()
    assert rec.resource_id == "t1"


def test_elb_uses_nlb_namespace_and_full_dimension(env):
    ctx, stubs = env
    elb, cw = ctx.regional_client("elbv2"), ctx.regional_client("cloudwatch")
    arn = "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/net/my-nlb/abc123"
    stubs.ok(elb, "describe_load_balancers", {"LoadBalancers": [{
        "LoadBalancerArn": arn, "LoadBalancerName": "my-nlb", "Type": "network",
    }]})
    stubs.ok(elb, "describe_target_groups", {"TargetGroups": []})
    expected_dim = [{"Name": "LoadBalancer", "Value": "net/my-nlb/abc123"}]
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
        "Namespace": "AWS/NetworkELB", "MetricName": "ActiveFlowCount",
        "Dimensions": expected_dim, "StartTime": ANY, "EndTime": ANY,
        "Period": 3600, "Statistics": ["Average", "Sum"],
    })
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
        "Namespace": "AWS/NetworkELB", "MetricName": "ProcessedBytes",
        "Dimensions": expected_dim, "StartTime": ANY, "EndTime": ANY,
        "Period": 3600, "Statistics": ["Average", "Sum"],
    })

    with scan_scope(ctx):
        recs = analyze_load_balancers()

    stubs.assert_done()
    assert len(recs) >= 1


def test_apigateway_uses_api_name_dimension_and_step_functions_uses_arn(env):
    ctx, stubs = env
    apigw, sfn, cw = (
        ctx.regional_client("apigateway"),
        ctx.regional_client("stepfunctions"),
        ctx.regional_client("cloudwatch"),
    )
    stubs.ok(apigw, "get_rest_apis", {"items": [{"id": "abc123", "name": "orders-api"}]})
    stubs.ok(apigw, "get_stages", {"item": [{"stageName": "v1", "cacheClusterEnabled": False}]})
    expected_apigw_dims = [
        {"Name": "ApiName", "Value": "orders-api"},
        {"Name": "Stage", "Value": "v1"},
    ]
    for metric in (
        "Count", "CacheHitCount", "CacheMissCount", "IntegrationLatency",
        "Latency", "4XXError", "5XXError", "DataProcessed",
    ):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
            "Namespace": "AWS/ApiGateway", "MetricName": metric, "Dimensions": expected_apigw_dims,
            "StartTime": ANY, "EndTime": ANY, "Period": 3600,
            "Statistics": ["Sum", "Average", "Maximum"],
        })
    stubs.error(ctx.pricing(), "get_products")
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        apigw_recs = analyze_api_gateways()

    assert len(apigw_recs) == 1

    sm_arn = "arn:aws:states:eu-west-1:123456789012:stateMachine:etl"
    stubs.ok(sfn, "list_state_machines", {"stateMachines": [{
        "stateMachineArn": sm_arn,
        "name": "etl",
        "type": "STANDARD",
        "creationDate": datetime.now(timezone.utc) - timedelta(days=30),
    }]})
    stubs.ok(sfn, "describe_state_machine", {
        "stateMachineArn": sm_arn,
        "name": "etl",
        "definition": "{}",
        "roleArn": "arn:aws:iam::123456789012:role/sfn",
        "type": "STANDARD",
        "creationDate": datetime.now(timezone.utc) - timedelta(days=30),
    })
    expected_sfn_dims = [{"Name": "StateMachineArn", "Value": sm_arn}]
    for metric in (
        "ExecutionsStarted", "ExecutionsSucceeded", "ExecutionsFailed",
        "ExecutionsAborted", "ExecutionsTimedOut", "ExecutionTime",
    ):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
            "Namespace": "AWS/States", "MetricName": metric, "Dimensions": expected_sfn_dims,
            "StartTime": ANY, "EndTime": ANY, "Period": ANY, "Statistics": ANY,
        })
    stubs.ok(ctx.regional_client("events"), "list_rules", {"Rules": []})
    stubs.ok(ctx.regional_client("events"), "list_archives", {"Archives": []})

    with scan_scope(ctx):
        sfn_recs = analyze_workflow_services()

    stubs.assert_done()
    assert len(sfn_recs) == 1


def test_opensearch_extracts_account_id_for_client_id_dimension(env):
    ctx, stubs = env
    es, cw = ctx.regional_client("opensearch"), ctx.regional_client("cloudwatch")
    arn = "arn:aws:es:eu-west-1:123456789012:domain/search"
    assert _account_id_from_arn(arn) == "123456789012"
    stubs.ok(es, "list_domain_names", {"DomainNames": [{"DomainName": "search"}]})
    stubs.ok(es, "describe_domain", {"DomainStatus": {
        "DomainId": "123456789012/search",
        "DomainName": "search",
        "ARN": arn,
        "ClusterConfig": {"InstanceType": "m5.large.search", "InstanceCount": 1},
        "EBSOptions": {"EBSEnabled": True, "VolumeSize": 100},
    }})
    stubs.ok(es, "list_tags", {"TagList": []})
    expected_dims = [
        {"Name": "DomainName", "Value": "search"},
        {"Name": "ClientId", "Value": "123456789012"},
    ]
    for metric in ("CPUUtilization", "JVMMemoryPressure", "SearchRate", "IndexingRate"):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []}, {
            "Namespace": "AWS/ES", "MetricName": metric, "Dimensions": expected_dims,
            "StartTime": ANY, "EndTime": ANY, "Period": ANY, "Statistics": ANY,
        })
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        result = OpenSearchAnalyzer().analyze()

    stubs.assert_done()
    assert result.resource_count == 1


def test_s3_queries_cw_in_bucket_home_region_and_sorts_datapoints(env):
    ctx, stubs = env
    s3 = ctx.global_client("s3")
    cw_us_west = ctx.global_client("cloudwatch", "us-west-2")
    cf = ctx.global_client("cloudfront")
    stubs.ok(s3, "list_buckets", {"Buckets": [
        {"Name": "west-bucket", "CreationDate": datetime.now(timezone.utc) - timedelta(days=90)}
    ]})
    stubs.ok(s3, "get_bucket_location", {"LocationConstraint": "us-west-2"}, {"Bucket": "west-bucket"})
    t_old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t_new = datetime(2026, 1, 5, tzinfo=timezone.utc)
    # Out-of-order datapoints: newest is 500 GB, oldest is 10 GB.
    stubs.ok(cw_us_west, "get_metric_statistics", {"Datapoints": [
        {"Timestamp": t_new, "Average": 500 * (1024**3)},
        {"Timestamp": t_old, "Average": 10 * (1024**3)},
    ]})
    stubs.ok(cw_us_west, "get_metric_statistics", {"Datapoints": [
        {"Timestamp": t_new, "Average": 1000.0},
    ]})
    for _ in range(3):
        stubs.ok(cw_us_west, "get_metric_statistics", {"Datapoints": []})
    stubs.error(ctx.pricing(), "get_products")
    stubs.error(s3, "get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration")
    stubs.ok(s3, "get_bucket_versioning", {})
    stubs.error(s3, "get_bucket_replication", "ReplicationConfigurationNotFoundError")
    stubs.ok(s3, "get_bucket_accelerate_configuration", {})
    stubs.ok(cf, "list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0, "Items": [],
    }})
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        result = S3Analyzer().analyze()

    stubs.assert_done()
    # 500 GB bucket (not 10 GB) should have total_monthly_cost based on 500 GB.
    assert result.total_monthly_cost > 5.0


def test_directconnect_100gbps_downsizes_to_10gbps():
    assert _get_smaller_port_size("100Gbps") == "10Gbps"
    assert _get_smaller_port_size("10Gbps") == "1Gbps"
    assert _get_smaller_port_size("50Mbps") is None


def test_route53_does_not_flag_unavailable_metrics_as_low_usage(env):
    ctx, stubs = env
    r53 = ctx.global_client("route53")
    cw_global = ctx.global_client("cloudwatch")
    zones_page = {
        "HostedZones": [{
            "Id": "/hostedzone/Z1",
            "Name": "example.com.",
            "CallerReference": "ref-1",
            "ResourceRecordSetCount": 10,
        }],
        "Marker": "",
        "IsTruncated": False,
        "MaxItems": "100",
    }
    records_page = {
        "ResourceRecordSets": [
            {"Name": "example.com.", "Type": "NS"},
            {"Name": "example.com.", "Type": "SOA"},
        ],
        "IsTruncated": False,
        "MaxItems": "100",
    }
    stubs.ok(r53, "list_hosted_zones", zones_page)
    stubs.ok(r53, "list_resource_record_sets", records_page)
    stubs.error(cw_global, "get_metric_statistics")  # hosted zone check: unavailable -> -1
    stubs.ok(r53, "list_health_checks", {
        "HealthChecks": [], "Marker": "", "IsTruncated": False, "MaxItems": "100",
    })
    stubs.ok(r53, "list_hosted_zones", zones_page)
    stubs.error(cw_global, "get_metric_statistics")  # query cost check: unavailable -> -1
    stubs.ok(r53, "list_hosted_zones", zones_page)
    stubs.ok(r53, "list_resource_record_sets", records_page)

    with scan_scope(ctx):
        recs = analyze_route53()

    stubs.assert_done()
    assert recs == []


# ---------------------------------------------------------------- Analyzer Cost Math


def test_ec2_stopped_instances_do_not_inflate_total_monthly_cost(env):
    ctx, stubs = env
    ec2, cw = ctx.regional_client("ec2"), ctx.regional_client("cloudwatch")
    stubs.ok(ec2, "describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-stopped",
        "InstanceType": "m5.large",
        "State": {"Name": "stopped"},
        "LaunchTime": datetime.now(timezone.utc) - timedelta(days=30),
        "StateTransitionReason": "User initiated (2025-01-01 00:00:00 GMT)",
        "Tags": [],
    }]}]})
    stubs.ok(ec2, "describe_volumes", {"Volumes": []})
    stubs.error(ctx.pricing(), "get_products")
    for _ in range(5):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.error(ctx.global_client("savingsplans"), "describe_savings_plans")

    with scan_scope(ctx):
        result = EC2Analyzer().analyze()

    assert result.total_monthly_cost == 0.0


def test_redshift_paused_cluster_has_zero_compute_savings(env):
    ctx, stubs = env
    rs, cw = ctx.regional_client("redshift"), ctx.regional_client("cloudwatch")
    stubs.ok(rs, "describe_clusters", {"Clusters": [{
        "ClusterIdentifier": "paused-rs", "NodeType": "dc2.large", "NumberOfNodes": 2,
        "ClusterStatus": "paused", "Tags": [],
    }]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.error(ctx.pricing(), "get_products")

    with scan_scope(ctx):
        recs = analyze_redshift_clusters()

    stubs.assert_done()
    assert len(recs) == 1
    assert recs[0].estimated_monthly_savings == 0


def test_rds_skips_aurora_docdb_and_neptune_engines(env):
    ctx, stubs = env
    rds = ctx.regional_client("rds")
    stubs.ok(rds, "describe_db_instances", {"DBInstances": [
        {"DBInstanceIdentifier": "a1", "Engine": "aurora-postgresql", "DBInstanceClass": "db.r6g.large"},
        {"DBInstanceIdentifier": "d1", "Engine": "docdb", "DBInstanceClass": "db.r6g.large"},
        {"DBInstanceIdentifier": "n1", "Engine": "neptune", "DBInstanceClass": "db.r6g.large"},
    ]})

    with scan_scope(ctx):
        recs = analyze_rds_instances()

    stubs.assert_done()
    assert recs == []


def test_lambda_arm64_uses_arm_duration_pricing(env):
    ctx, stubs = env
    lam, cw = ctx.regional_client("lambda"), ctx.regional_client("cloudwatch")
    stubs.ok(lam, "list_functions", {"Functions": [{
        "FunctionName": "arm-fn", "FunctionArn": "arn:arm", "MemorySize": 1024, "Timeout": 10,
        "Architectures": ["arm64"],
    }]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 2_000_000}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Average": 200.0}]})
    for _ in range(4):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.ok(lam, "get_function", {"Tags": {}})

    with scan_scope(ctx):
        [rec] = analyze_lambda_functions()

    stubs.assert_done()
    current = (2e6 * 2e-7 + 1 * 0.2 * 2e6 * 0.0000133334) * (30 / 7)
    new = (2e6 * 2e-7 + 0.5 * 0.2 * 1.05 * 2e6 * 0.0000133334) * (30 / 7)
    assert rec.estimated_monthly_savings == pytest.approx(current - new)


def test_cloudwatch_logs_storage_uses_storage_rate_not_ingestion_rate(env):
    ctx, stubs = env
    cw, logs = ctx.regional_client("cloudwatch"), ctx.regional_client("logs")
    stubs.ok(cw, "list_metrics", {"Metrics": []})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": []})
    stubs.ok(logs, "describe_log_groups", {"logGroups": [
        {"logGroupName": "/big", "storedBytes": 100 * (1024**3)},  # 100 GB, no retention
    ]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 1000}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 1000}]})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})

    with scan_scope(ctx):
        [rec] = analyze_cloudwatch()

    stubs.assert_done()
    # 100 GB * $0.03/GB-mo * 0.5 = $1.50 (previously inflated to $25.00 using $0.50 ingestion rate).
    assert rec.estimated_monthly_savings == pytest.approx(1.50)
    assert rec.confidence == "HIGH"
    # Stored bytes are not the bytes a retention change deletes: the dollar is an assumed share.
    assert rec.evidence == "share"
    # The explicit grade survives assembly; an embedded-priced finding would otherwise be "rate".
    [assembled] = assemble_findings(
        FunctionBasedAnalyzerAdapter("CloudWatch", lambda: [rec]).analyze(), "embedded"
    ).recommendations
    assert (assembled.price_source, assembled.evidence) == ("legacy-table", "share")


def test_ebs_gp3_accounts_for_baseline_and_excess_iops_throughput():
    us_east_ebs = FALLBACK_PRICING["regions"]["us-east-1"]["ebs"]
    # Baseline (<= 3000 IOPS, <= 125 MB/s) adds zero extra charge.
    assert _volume_cost(
        {"VolumeType": "gp3", "Size": 100, "Iops": 3000, "Throughput": 125},
        us_east_ebs,
    ) == pytest.approx(8.0)
    # 100 GB gp3 in us-east-1 ($0.08/GB) with 4000 IOPS (+$5) and 250 MB/s (+$5) = $18.
    assert _volume_cost(
        {"VolumeType": "gp3", "Size": 100, "Iops": 4000, "Throughput": 250},
        us_east_ebs,
    ) == pytest.approx(18.0)


# ---------------------------------------------------------------- Dedupe, Identity, Reporting


def test_build_report_aggregates_multi_region_service_results_and_surfaces_failures():
    ec2_name = "Amazon Elastic Compute Cloud - Compute"
    inv = Inventory(
        start="2026-11-01", end="2026-12-01", days=30, currency="USD", total_spend=500.0,
        services=[BilledService(
            service_name=ec2_name, aws_service_code="AmazonEC2", spend=500.0, monthly_cost=500.0,
            usage_quantity=1, currency="USD", has_analyzer=True,
        )],
        by_region=[],
    )
    r_fail = ServiceAnalysisResult(
        service_name=ec2_name, analyzed=False, resource_count=0, total_monthly_cost=0.0,
        recommendations=[], waste_detected=[], metrics=ServiceMetrics(),
        analysis_time=0.5, error="AccessDenied", region="eu-west-1",
    )
    r_ok = ServiceAnalysisResult(
        service_name=ec2_name, analyzed=True, resource_count=3, total_monthly_cost=100.0,
        recommendations=[], waste_detected=[], metrics=ServiceMetrics(),
        analysis_time=1.0, region="us-east-1",
    )
    report = build_report(
        account_id="123456789012", regions=["eu-west-1", "us-east-1"],
        inventory=inv, results=[r_fail, r_ok], review=_EmptyReview(),
    )
    [ec2_row] = report.services
    assert ec2_row.analyzer == "failed"
    assert ec2_row.error is not None
    assert "eu-west-1: AccessDenied" in ec2_row.error


def test_collect_findings_keeps_highest_savings_on_duplicate_key():
    low = ServiceAnalysisResult(
        service_name="EBS", analyzed=True, resource_count=1, total_monthly_cost=10.0,
        recommendations=[],
        waste_detected=[WasteDetectionResult(
            resource_id="vol-1", resource_type="EBS", waste_type="unused",
            severity="medium", estimated_monthly_cost=5.0, description="unused volume",
            recommendation="del", auto_remediable=False,
        )],
        metrics=ServiceMetrics(),
        analysis_time=0.1,
    )
    high = ServiceAnalysisResult(
        service_name="EBS", analyzed=True, resource_count=1, total_monthly_cost=20.0,
        recommendations=[],
        waste_detected=[WasteDetectionResult(
            resource_id="vol-1", resource_type="EBS", waste_type="unused",
            severity="high", estimated_monthly_cost=15.0, description="unused volume",
            recommendation="del", auto_remediable=False,
        )],
        metrics=ServiceMetrics(),
        analysis_time=0.1,
    )
    collected = collect_findings([low, high])
    assert len(collected) == 1
    _, item = collected[0]
    assert isinstance(item, WasteDetectionResult)
    assert item.estimated_monthly_cost == 15.0


def test_match_arn_rejects_partial_suffix_matches():
    resources = [
        {"ResourceARN": "arn:aws:ec2:eu-west-1:123456789012:volume/vol-10"},
        {"ResourceARN": "arn:aws:ec2:eu-west-1:123456789012:volume/vol-1"},
    ]
    assert _match_arn(resources, "vol-1") == resources[1]
    assert _match_arn([resources[0]], "vol-1") is None


def test_service_mappings_marks_unimplemented_services_without_analyzer():
    by_name = {m.cost_explorer_name: m for m in SERVICE_MAPPINGS}
    for name in (
        "Amazon DynamoDB",
        "Amazon Simple Notification Service",
        "Amazon Athena",
        "AWS Secrets Manager",
    ):
        assert by_name[name].has_analyzer is False


def test_data_transfer_filters_non_transfer_types_paginates_and_scopes_region(env):
    ctx, stubs = env
    ce = ctx.global_client("ce")
    assert not is_data_transfer_usage_type("EU-BoxUsage:m5.large")
    assert not is_data_transfer_usage_type("Region-Storage-GB")
    assert is_data_transfer_usage_type("EC2: Data Transfer - Inter-Availability Zone")

    # Paginated by_usage_type (2 pages) + by_region (1 page) with REGION filter.
    stubs.ok(ce, "get_cost_and_usage", {
        "ResultsByTime": [{
            "TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"},
            "Groups": [
                {"Keys": ["EC2: Data Transfer - Inter-Availability Zone"], "Metrics": {"UnblendedCost": {"Amount": "40.0"}}},
                {"Keys": ["Region-Storage-GB"], "Metrics": {"UnblendedCost": {"Amount": "999.0"}}},
            ],
        }],
        "NextPageToken": "tok-2",
    }, {
        "TimePeriod": ANY, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"],
        "GroupBy": [{"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"}],
        "Filter": {"Dimensions": {"Key": "REGION", "Values": ["eu-west-1"]}},
    })
    stubs.ok(ce, "get_cost_and_usage", {
        "ResultsByTime": [{
            "TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"},
            "Groups": [
                {"Keys": ["EC2: Data Transfer - Inter-Availability Zone"], "Metrics": {"UnblendedCost": {"Amount": "15.0"}}},
            ],
        }],
    }, {
        "TimePeriod": ANY, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"],
        "GroupBy": [{"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"}],
        "Filter": {"Dimensions": {"Key": "REGION", "Values": ["eu-west-1"]}},
        "NextPageToken": "tok-2",
    })
    stubs.ok(ce, "get_cost_and_usage", {
        "ResultsByTime": [{
            "TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"},
            "Groups": [
                {"Keys": ["eu-west-1", "EC2: Data Transfer - Inter-Availability Zone"], "Metrics": {"UnblendedCost": {"Amount": "55.0"}}},
                {"Keys": ["eu-west-1", ""], "Metrics": {"UnblendedCost": {"Amount": "500.0"}}},
            ],
        }],
    }, {
        "TimePeriod": ANY, "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"],
        "GroupBy": [
            {"Type": "DIMENSION", "Key": "REGION"},
            {"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"},
        ],
        "Filter": {"Dimensions": {"Key": "REGION", "Values": ["eu-west-1"]}},
    })

    with scan_scope(ctx):
        resp = DataTransferOptimizationService(region="eu-west-1").get_data_transfer_cost_breakdown()

    stubs.assert_done()
    assert resp.breakdown.inter_az_cost == pytest.approx(55.0)
    assert resp.breakdown.total == pytest.approx(55.0)
    assert resp.breakdown.by_region == {"eu-west-1": pytest.approx(55.0)}


# ---------------------------------------------------------------- Pagination


def test_savings_plans_service_paginates_describe_savings_plans(env):
    ctx, stubs = env
    sp = ctx.global_client("savingsplans")
    stubs.ok(sp, "describe_savings_plans", {
        "savingsPlans": [{"savingsPlanId": "sp-1", "savingsPlanType": "Compute", "state": "active"}],
        "nextToken": "p2",
    }, {"states": ["active"]})
    stubs.ok(sp, "describe_savings_plans", {
        "savingsPlans": [{"savingsPlanId": "sp-2", "savingsPlanType": "EC2Instance", "state": "active"}],
    }, {"states": ["active"], "nextToken": "p2"})

    with scan_scope(ctx):
        svc = SavingsPlansService()
        cov = svc.get_coverage_for_instance("m5.large", "eu-west-1")
        assert cov.coverage_percent == 100

    stubs.assert_done()


def test_kinesis_paginates_stream_shards(env):
    ctx, stubs = env
    kinesis, cw = ctx.regional_client("kinesis"), ctx.regional_client("cloudwatch")

    def _shard(sid: str) -> dict:
        return {
            "ShardId": sid,
            "HashKeyRange": {"StartingHashKey": "0", "EndingHashKey": "1"},
            "SequenceNumberRange": {"StartingSequenceNumber": "0"},
        }

    stubs.ok(kinesis, "list_streams", {"StreamNames": ["events"], "HasMoreStreams": False})
    stubs.ok(kinesis, "describe_stream", {"StreamDescription": {
        "StreamName": "events",
        "StreamARN": "arn:aws:kinesis:eu-west-1:1:stream/events",
        "StreamStatus": "ACTIVE",
        "Shards": [_shard("shard-001"), _shard("shard-002")],
        "HasMoreShards": True,
        "RetentionPeriodHours": 24,
        "EnhancedMonitoring": [],
        "StreamCreationTimestamp": datetime.now(timezone.utc),
    }}, {"StreamName": "events"})
    stubs.ok(kinesis, "describe_stream", {"StreamDescription": {
        "StreamName": "events",
        "StreamARN": "arn:aws:kinesis:eu-west-1:1:stream/events",
        "StreamStatus": "ACTIVE",
        "Shards": [_shard("shard-003"), _shard("shard-004")],
        "HasMoreShards": False,
        "RetentionPeriodHours": 24,
        "EnhancedMonitoring": [],
        "StreamCreationTimestamp": datetime.now(timezone.utc),
    }}, {"StreamName": "events", "ExclusiveStartShardId": "shard-002"})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    glue = ctx.regional_client("glue")
    stubs.ok(glue, "get_databases", {"DatabaseList": []})
    stubs.ok(glue, "list_crawlers", {"CrawlerNames": []})
    stubs.ok(ctx.regional_client("emr"), "list_clusters", {"Clusters": []})

    with scan_scope(ctx):
        [rec] = analyze_analytics_services()

    stubs.assert_done()
    # 4 shards total across 2 pages -> 4 * $0.015/hr * 730 = $43.80/mo
    assert "4 shard(s)" in rec.reasoning
    assert rec.estimated_monthly_savings == pytest.approx(4 * 0.015 * 730)


def test_cloudwatch_flags_a_small_log_group_with_no_retention(env):
    ctx, stubs = env
    cw, logs = ctx.regional_client("cloudwatch"), ctx.regional_client("logs")
    stubs.ok(cw, "list_metrics", {"Metrics": []})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": []})
    stubs.ok(logs, "describe_log_groups", {"logGroups": [
        {"logGroupName": "/aws/lambda/small", "storedBytes": int(0.2 * 1024**3)},
        {"logGroupName": "/aws/lambda/kept", "storedBytes": int(0.2 * 1024**3), "retentionInDays": 14},
    ]})
    for _ in range(2):
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 1000}]})
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 1000}]})
        stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})

    with scan_scope(ctx):
        [rec] = analyze_cloudwatch()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.confidence) == ("/aws/lambda/small", "MODIFY", "MEDIUM")
    assert rec.estimated_monthly_savings == pytest.approx(0.2 * 0.03 * 0.5, rel=1e-6)
    assert rec.current_configuration["retentionInDays"] == "Never"
