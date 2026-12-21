"""Stubber-driven smoke tests: one finding path per platform, security and misc analyzer."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from aws_finops_agent.analyzers import SECURITY_TRADE_OFF, support_analyzer
from aws_finops_agent.analyzers.amazon_q_analyzer import analyze_amazon_q
from aws_finops_agent.analyzers.analytics_analyzer import analyze_analytics_services
from aws_finops_agent.analyzers.bedrock_analyzer import analyze_bedrock
from aws_finops_agent.analyzers.cloudtrail_analyzer import analyze_cloudtrail
from aws_finops_agent.analyzers.cloudwatch_analyzer import analyze_cloudwatch
from aws_finops_agent.analyzers.codebuild_analyzer import analyze_codebuild
from aws_finops_agent.analyzers.config_analyzer import analyze_config
from aws_finops_agent.analyzers.connect_analyzer import analyze_connect
from aws_finops_agent.analyzers.guardduty_analyzer import analyze_guardduty
from aws_finops_agent.analyzers.securityhub_analyzer import analyze_securityhub
from aws_finops_agent.analyzers.inspector_analyzer import analyze_inspector
from aws_finops_agent.analyzers.kms_analyzer import analyze_kms
from aws_finops_agent.analyzers.macie_analyzer import analyze_macie
from aws_finops_agent.analyzers.outposts_analyzer import analyze_outposts
from aws_finops_agent.analyzers.support_analyzer import analyze_support
from aws_finops_agent.analyzers.transfer_analyzer import analyze_transfer
from aws_finops_agent.analyzers.waf_analyzer import analyze_waf
from aws_finops_agent.analyzers.workspaces_analyzer import analyze_workspaces
from aws_finops_agent.analyzers.xray_analyzer import analyze_xray
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope

pytestmark = pytest.mark.usefixtures("aws_env")

NOW = datetime.now(timezone.utc)
KEY_ARN = "arn:aws:kms:eu-west-1:123456789012:key/k1"
SERVER_ID = "s-0123456789abcdef0"
SERVER_ARN = f"arn:aws:transfer:eu-west-1:123456789012:server/{SERVER_ID}"
ACL_ARN = "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/web/a1"
APP_ID = "11111111-2222-3333-4444-555555555555"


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


def sums(stubs, cloudwatch, *values):
    stubs.ok(cloudwatch, "get_metric_statistics", {"Datapoints": [{"Sum": v} for v in values]})


# ---------------------------------------------------------------- Analytics


EMR_STATES = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"]


def _idle_hours(stubs, cw, cluster_id, *minimums):
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Minimum": m} for m in minimums]}, {
        "Namespace": "AWS/ElasticMapReduce", "MetricName": "IsIdle", "StartTime": ANY,
        "EndTime": ANY, "Period": 3600, "Statistics": ["Minimum"],
        "Dimensions": [{"Name": "JobFlowId", "Value": cluster_id}],
    })


def test_analytics_reports_an_idle_waiting_emr_cluster_and_an_unused_kinesis_stream(ctx, stubs):
    emr = ctx.regional_client("emr")
    kinesis, cw = ctx.regional_client("kinesis"), ctx.regional_client("cloudwatch")
    stubs.ok(emr, "list_clusters", {"Clusters": [
        {"Id": "j-1", "Status": {"State": "WAITING"}},
        {"Id": "j-2", "Status": {"State": "WAITING"}},  # busy in one hour
        {"Id": "j-3", "Status": {"State": "RUNNING"}},  # executing a step: never flagged
    ]}, {"ClusterStates": EMR_STATES})
    _idle_hours(stubs, cw, "j-1", *([1.0] * 24))
    stubs.ok(emr, "list_instances", {"Instances": [
        {"InstanceType": "m5.large", "Market": "ON_DEMAND"},
        {"InstanceType": "m5.large", "Market": "ON_DEMAND"},
        {"InstanceType": "m5.large", "Market": "SPOT"},
    ]}, {"ClusterId": "j-1", "InstanceStates": ["RUNNING"]})
    stubs.error(ctx.pricing(), "get_products")  # embedded EC2 price
    _idle_hours(stubs, cw, "j-2", *([1.0] * 30), 0.0)
    stubs.ok(kinesis, "list_streams", {"StreamNames": ["s1"], "HasMoreStreams": False})
    stubs.ok(kinesis, "describe_stream", {"StreamDescription": {
        "StreamName": "s1", "Shards": [
            {"ShardId": "a"}, {"ShardId": "b"},
            {"ShardId": "old", "SequenceNumberRange": {  # closed: not billed
                "StartingSequenceNumber": "1", "EndingSequenceNumber": "2"}},
        ],
    }}, {"StreamName": "s1"})
    for _ in range(4):
        sums(stubs, cw, 0)

    with scan_scope(ctx):
        emr_rec, kinesis_rec = analyze_analytics_services()

    stubs.assert_done()
    # Changed on purpose: the cost of the running on-demand instances (EC2 only), not $100,
    # and only after 24 measured idle hours; MEDIUM.
    assert (emr_rec.resource_id, emr_rec.action_type, emr_rec.confidence) == (
        "j-1", "TERMINATE", "MEDIUM",
    )
    assert emr_rec.estimated_monthly_savings == pytest.approx(2 * 75.19)
    assert emr_rec.price_source == "legacy-table"
    assert emr_rec.current_configuration == {"instanceCount": 3, "idleHours": 24}
    # Changed on purpose: open shards only; measured zero traffic; MEDIUM (was HIGH).
    assert (kinesis_rec.resource_id, kinesis_rec.action_type) == ("s1", "TERMINATE")
    assert kinesis_rec.confidence == "MEDIUM"
    assert kinesis_rec.estimated_monthly_savings == pytest.approx(2 * 0.015 * 730)
    assert kinesis_rec.reasoning == (
        "Kinesis stream has no incoming or outgoing records. Stream with 2 shard(s) is "
        "incurring costs."
    )


def test_kinesis_missing_record_metrics_is_not_unused(ctx, stubs):
    emr = ctx.regional_client("emr")
    kinesis, cw = ctx.regional_client("kinesis"), ctx.regional_client("cloudwatch")
    stubs.ok(emr, "list_clusters", {"Clusters": []})
    stubs.ok(kinesis, "list_streams", {"StreamNames": ["s1"], "HasMoreStreams": False})
    stubs.ok(kinesis, "describe_stream", {"StreamDescription": {
        "StreamName": "s1", "Shards": [{"ShardId": "a"}, {"ShardId": "b"}],
        "StreamModeDetails": {"StreamMode": "PROVISIONED"},
    }}, {"StreamName": "s1"})
    sums(stubs, cw)  # IncomingRecords: no datapoints
    sums(stubs, cw)  # GetRecords.Records: no datapoints
    sums(stubs, cw, 0)  # IncomingBytes: measured zero
    sums(stubs, cw, 0)  # GetRecords.Bytes: measured zero

    with scan_scope(ctx):
        assert analyze_analytics_services() == []
    stubs.assert_done()


def test_analytics_skips_unknown_traffic_and_on_demand_streams(ctx, stubs):
    emr = ctx.regional_client("emr")
    kinesis, cw = ctx.regional_client("kinesis"), ctx.regional_client("cloudwatch")
    stubs.ok(emr, "list_clusters", {"Clusters": [{"Id": "j-1", "Status": {"State": "WAITING"}}]})
    _idle_hours(stubs, cw, "j-1")  # no IsIdle datapoints: unknown
    stubs.ok(kinesis, "list_streams", {"StreamNames": ["s1", "s2", "s3"], "HasMoreStreams": False})
    for name, mode in (("s1", "PROVISIONED"), ("s2", "PROVISIONED"), ("s3", "ON_DEMAND")):
        stubs.ok(kinesis, "describe_stream", {"StreamDescription": {
            "StreamName": name, "Shards": [{"ShardId": "a"}, {"ShardId": "b"}],
            "StreamModeDetails": {"StreamMode": mode},
        }}, {"StreamName": name})
    stubs.error(cw, "get_metric_statistics")  # s1: query failed
    for _ in range(4):
        sums(stubs, cw)  # s2: no datapoints
    for _ in range(4):
        sums(stubs, cw, 0)  # s3: measured zero, but on-demand has no shard cost

    with scan_scope(ctx):
        assert analyze_analytics_services() == []
    stubs.assert_done()


def test_kinesis_right_size_keeps_capacity_for_the_busiest_hour():
    from aws_finops_agent.analyzers.analytics_analyzer import (
        KinesisMetrics,
        _analyze_kinesis_stream,
    )

    stream = {"StreamName": "s", "Shards": [{"ShardId": str(i)} for i in range(8)]}
    mb = 1024 * 1024
    quiet = KinesisMetrics(1000, 1000, mb, 100, mb, mb)
    [rec] = [_analyze_kinesis_stream(stream, quiet)]
    assert rec.recommended_configuration == {"shardCount": 4}  # at most halving
    assert rec.evidence == "share"
    # Busiest hour writes 3 GB: 3 GB/3600 s is ~0.85 MB/s, so 2 shards at 50% headroom.
    burst = KinesisMetrics(1000, 1000, 3 * 1024 * mb, 100, 3 * 1024 * mb, mb)
    assert _analyze_kinesis_stream({**stream, "Shards": stream["Shards"][:2]}, burst) is None


# ---------------------------------------------------------------- CloudWatch


def test_cloudwatch_reports_custom_metrics_and_an_unused_log_group(ctx, stubs):
    cw, logs = ctx.regional_client("cloudwatch"), ctx.regional_client("logs")
    stubs.ok(cw, "list_metrics", {"Metrics": [{"Namespace": f"App/{i}"} for i in range(10_005)] + [
        {"Namespace": "AWS/EC2"},
    ]})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": []}, {"MaxRecords": 100})
    stubs.ok(logs, "describe_log_groups", {"logGroups": [{"logGroupName": "/app"}]}, {"limit": 50})
    # Changed on purpose: one IncomingBytes query, measured zero (no datapoints is unknown).
    sums(stubs, cw, 0)

    with scan_scope(ctx):
        metrics, log_group = analyze_cloudwatch()

    stubs.assert_done()
    assert metrics.resource_id == "CloudWatch Custom Metrics"
    assert metrics.estimated_monthly_savings == pytest.approx(0.5)
    assert metrics.evidence == "share"  # assumes every metric above 10,000 can go
    assert metrics.reasoning.startswith("High number of custom metrics (10005).")
    assert (log_group.resource_id, log_group.action_type) == ("/app", "TERMINATE")


def test_cloudwatch_pages_all_metrics_and_skips_unmeasured_log_groups(ctx, stubs):
    cw, logs = ctx.regional_client("cloudwatch"), ctx.regional_client("logs")
    # More than 10,000 metrics over two pages: the count is no longer capped at 10,000.
    stubs.ok(cw, "list_metrics", {"Metrics": [{"Namespace": "App/a"}] * 10_000,
                                  "NextToken": "p2"})
    stubs.ok(cw, "list_metrics", {"Metrics": [{"Namespace": "App/b"}] * 20}, {"NextToken": "p2"})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": [
        {"AlarmName": f"ok-{i}", "StateValue": "OK"} for i in range(60)
    ]}, {"MaxRecords": 100})
    stubs.ok(logs, "describe_log_groups", {"logGroups": [
        {"logGroupName": "/quiet", "retentionInDays": 7},
    ]}, {"limit": 50})
    sums(stubs, cw)  # IncomingBytes: no datapoints, ingestion unknown

    with scan_scope(ctx):
        [metrics] = analyze_cloudwatch()  # OK alarms are not inactive; /quiet is unknown

    stubs.assert_done()
    assert metrics.current_configuration == {"customMetricsCount": 10_020}
    assert metrics.estimated_monthly_savings == pytest.approx(20 * 0.10)


def test_cloudwatch_flags_high_standard_ingest_for_infrequent_access(ctx, stubs):
    cw, logs = ctx.regional_client("cloudwatch"), ctx.regional_client("logs")
    stubs.ok(cw, "list_metrics", {"Metrics": []})
    stubs.ok(cw, "describe_alarms", {"MetricAlarms": []}, {"MaxRecords": 100})
    stubs.ok(logs, "describe_log_groups", {"logGroups": [
        {"logGroupName": "/busy", "retentionInDays": 14, "storedBytes": 1024, "logGroupClass": "STANDARD"},
    ]}, {"limit": 50})
    ingested = 20 * (1024**3)  # 20 GB in 7 days
    sums(stubs, cw, ingested)

    with scan_scope(ctx):
        [rec] = analyze_cloudwatch()

    stubs.assert_done()
    monthly = 20 * 0.50 * (30 / 7)
    assert rec.resource_id == "/busy"
    assert rec.evidence == "share"
    assert rec.estimated_monthly_savings == pytest.approx(monthly * 0.5)
    assert rec.recommended_configuration == {"logGroupClass": "INFREQUENT_ACCESS"}


# ---------------------------------------------------------------- CloudTrail


def test_cloudtrail_reports_data_events_logs_volume_and_a_non_org_trail(ctx, stubs):
    trail_api = ctx.regional_client("cloudtrail")
    arn = "arn:aws:cloudtrail:eu-west-1:1:trail/main"
    stubs.ok(trail_api, "list_trails", {"Trails": [{"TrailARN": arn, "Name": "main"}]})
    stubs.ok(trail_api, "get_trail", {"Trail": {
        "TrailARN": arn, "Name": "main", "HasCustomEventSelectors": True,
        "CloudWatchLogsLogGroupArn": "arn:logs", "IsMultiRegionTrail": True,
        "IsOrganizationTrail": False,
    }}, {"Name": "main"})

    with scan_scope(ctx):
        data, logs, org = analyze_cloudtrail()

    stubs.assert_done()
    assert (data.estimated_monthly_savings, data.confidence) == (0, "LOW")
    assert "custom event selectors" in data.reasoning
    assert (logs.estimated_monthly_savings, logs.confidence) == (0, "LOW")
    assert "CloudWatch Logs" in logs.reasoning
    assert (org.estimated_monthly_savings, org.confidence) == (0, "LOW")
    assert data.reasoning.startswith("Security trade-off: ")


def test_cloudtrail_reports_a_multi_region_trail_only_in_its_home_region(ctx, stubs):
    trail_api = ctx.regional_client("cloudtrail")
    stubs.ok(trail_api, "list_trails", {"Trails": [{
        "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/org", "Name": "org",
        "HomeRegion": "us-east-1",
    }]})

    with scan_scope(ctx):
        assert analyze_cloudtrail() == []
    stubs.assert_done()  # no get_trail call outside the home region


# ---------------------------------------------------------------- GuardDuty


def test_guardduty_reports_s3_protection_cost_as_a_security_trade_off(ctx, stubs):
    gd = ctx.regional_client("guardduty")
    stubs.ok(gd, "list_detectors", {"DetectorIds": ["d1"]}, {"MaxResults": 50})
    stubs.ok(gd, "get_detector", {
        "Status": "ENABLED", "FindingPublishingFrequency": "FIFTEEN_MINUTES",
        "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
    })
    stubs.ok(gd, "get_usage_statistics", {"UsageStatistics": {"SumByDataSource": [
        {"DataSource": "S3_LOGS", "Total": {"Amount": "200.5", "Unit": "USD"}},
    ]}})
    stubs.ok(gd, "list_members", {"Members": []})

    with scan_scope(ctx):
        # Publishing frequency does not change GuardDuty's bill: no finding for it.
        [s3] = analyze_guardduty()

    stubs.assert_done()
    assert s3.estimated_monthly_savings == pytest.approx(200.5 * 0.3)
    assert s3.evidence == "share"
    assert s3.reasoning.startswith(
        "Security trade-off: this saving lowers security coverage. "
        "GuardDuty S3 protection is costing $200.50/month."
    )
    assert s3.current_configuration == {"s3ProtectionEnabled": True, "s3LogsCost": 200.5}


# ---------------------------------------------------------------- Macie


def test_macie_reports_usage_cost_and_a_daily_full_scan_job(ctx, stubs):
    macie = ctx.regional_client("macie2")
    stubs.ok(macie, "get_macie_session", {"status": "ENABLED"})
    stubs.ok(macie, "get_usage_totals", {"usageTotals": [
        {"type": "SENSITIVE_DATA_DISCOVERY", "estimatedCost": "250", "currency": "USD"},
    ]})
    stubs.ok(macie, "list_classification_jobs", {"items": [{"jobId": "j1", "jobStatus": "RUNNING"}]})
    stubs.ok(macie, "describe_classification_job", {
        "jobId": "j1", "name": "nightly", "samplingPercentage": 100,
        "scheduleFrequency": {"dailySchedule": {}},
    }, {"jobId": "j1"})
    stubs.ok(macie, "describe_buckets", {"buckets": []}, {"maxResults": 100})

    with scan_scope(ctx):
        total, discovery, sampling, daily = analyze_macie()

    stubs.assert_done()
    assert total.estimated_monthly_savings == pytest.approx(50)
    assert discovery.estimated_monthly_savings == pytest.approx(75)
    assert sampling.reasoning == (
        'Macie job "nightly" scans 100% of objects on a daily schedule. Consider using '
        "sampling (e.g., 10-20%) to reduce costs."
    )
    assert (daily.estimated_monthly_savings, daily.recommended_configuration) == (
        30, {"scheduleFrequency": "WEEKLY"},
    )


def test_macie_not_enabled_gives_no_findings(ctx, stubs):
    stubs.error(ctx.regional_client("macie2"), "get_macie_session", "AccessDeniedException")
    with scan_scope(ctx):
        assert analyze_macie() == []
    stubs.assert_done()


# ---------------------------------------------------------------- Config


def test_config_grades_global_recording_as_share_and_skips_per_rule_dollars(ctx, stubs):
    # Config bills per rule evaluation, so a rule with insufficient data or one being deleted
    # has no per-rule saving: no findings for r1.
    config = ctx.regional_client("config")
    stubs.ok(config, "describe_configuration_recorders", {"ConfigurationRecorders": [{
        "name": "default",
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": True},
    }]})
    stubs.ok(config, "describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [
        {"name": "default", "recording": True},
    ]})
    stubs.ok(config, "describe_config_rules", {"ConfigRules": [{
        "ConfigRuleName": "r1", "ConfigRuleArn": "arn:rule", "ConfigRuleState": "DELETING",
        "Source": {"Owner": "CUSTOM_LAMBDA"},
    }]})

    with scan_scope(ctx):
        [global_rec] = analyze_config()

    stubs.assert_done()
    assert (global_rec.estimated_monthly_savings, global_rec.evidence, global_rec.confidence) == (
        5, "share", "LOW"
    )
    assert global_rec.current_configuration == {
        "includeGlobalResourceTypes": True, "region": "eu-west-1",
    }
    assert "recording global resources in eu-west-1." in global_rec.reasoning


def test_config_rule_consolidation_is_a_security_trade_off(ctx, stubs):
    config = ctx.regional_client("config")
    stubs.ok(config, "describe_configuration_recorders", {"ConfigurationRecorders": []})
    stubs.ok(config, "describe_configuration_recorder_status", {"ConfigurationRecordersStatus": []})
    stubs.ok(config, "describe_config_rules", {"ConfigRules": [
        {"ConfigRuleName": f"r{n}", "ConfigRuleArn": f"arn:r{n}", "ConfigRuleState": "ACTIVE"}
        for n in range(51)
    ]})

    with scan_scope(ctx):
        [rec] = analyze_config()

    assert rec.evidence == "share"
    assert rec.reasoning.startswith("Security trade-off: ")


# ---------------------------------------------------------------- Inspector


def test_inspector_reports_wide_ec2_coverage(ctx, stubs):
    inspector = ctx.regional_client("inspector2")
    stubs.ok(inspector, "list_coverage", {"coveredResources": [
        {"resourceType": "AWS_EC2_INSTANCE", "resourceId": f"i-{n:010d}", "accountId": "123456789012"} for n in range(501)
    ]})
    stubs.ok(inspector, "list_findings", {"findings": []}, {
        "filterCriteria": {"findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}]},
        "maxResults": 100,
    })

    with scan_scope(ctx):
        [rec] = analyze_inspector()

    stubs.assert_done()
    assert rec.resource_id == "Inspector-EC2-Coverage"
    assert rec.estimated_monthly_savings == pytest.approx(10.02)
    # Changed on purpose: narrowing scans is a security trade-off with a guessed amount.
    assert rec.reasoning.startswith(SECURITY_TRADE_OFF + "Inspector is scanning 501 EC2")
    assert rec.evidence == "share"


# ---------------------------------------------------------------- KMS


def test_kms_reports_rotation_and_an_unaliased_customer_key(ctx, stubs):
    kms = ctx.regional_client("kms")
    stubs.ok(kms, "list_keys", {"Keys": [{"KeyId": "k1"}, {"KeyId": "k2"}]}, {"Limit": 100})
    stubs.ok(kms, "describe_key", {"KeyMetadata": {
        "KeyId": "k1", "Arn": KEY_ARN, "KeyManager": "CUSTOMER", "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "Enabled",
    }}, {"KeyId": "k1"})
    stubs.ok(kms, "describe_key", {"KeyMetadata": {
        "KeyId": "k2", "Arn": KEY_ARN + "2", "KeyManager": "CUSTOMER", "KeyState": "PendingDeletion",
    }}, {"KeyId": "k2"})
    stubs.ok(kms, "list_aliases", {"Aliases": [
        {"AliasName": "alias/aws/s3", "TargetKeyId": "k1"},
    ]}, {"Limit": 100})
    stubs.ok(kms, "get_key_rotation_status", {"KeyRotationEnabled": False}, {"KeyId": "k1"})

    with scan_scope(ctx):
        rotation, unaliased = analyze_kms()

    stubs.assert_done()
    assert (rotation.resource_id, rotation.estimated_monthly_savings) == (KEY_ARN, 0)
    assert rotation.current_configuration == {"keyRotationEnabled": False}
    assert (unaliased.estimated_monthly_savings, unaliased.confidence) == (0, "LOW")
    assert unaliased.reasoning == (
        "KMS key k1 has no aliases. Verify via CloudTrail whether it is still in use "
        "(unused CMKs cost $1/month)."
    )


# ---------------------------------------------------------------- WAF


def test_waf_reports_no_blocks_and_many_rules(ctx, stubs):
    waf, cw = ctx.regional_client("wafv2"), ctx.regional_client("cloudwatch")
    global_waf = ctx.global_client("wafv2")
    stubs.ok(waf, "list_web_acls", {"WebACLs": [{"Id": "a1", "Name": "web", "ARN": ACL_ARN}]},
             {"Scope": "REGIONAL", "Limit": 100})
    stubs.ok(global_waf, "list_web_acls", {"WebACLs": []}, {"Scope": "CLOUDFRONT", "Limit": 100})
    stubs.ok(waf, "get_web_acl", {"WebACL": {
        "Id": "a1", "Name": "web", "ARN": ACL_ARN,
        "Rules": [{"Name": f"r{n}", "Priority": n} for n in range(12)],
    }}, {"Id": "a1", "Name": "web", "Scope": "REGIONAL"})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": [{"Sum": 5000}]}, {
        "Namespace": "AWS/WAFV2", "MetricName": "AllowedRequests",
        "Dimensions": [
            {"Name": "WebACL", "Value": "web"}, {"Name": "Rule", "Value": "ALL"},
            {"Name": "Region", "Value": "eu-west-1"},
        ],
        "StartTime": ANY, "EndTime": ANY, "Period": 86400, "Statistics": ["Sum"],
    })
    sums(stubs, cw)

    with scan_scope(ctx):
        no_blocks, rules = analyze_waf()

    stubs.assert_done()
    assert no_blocks.reasoning.startswith('WebACL "web" processed 5,000 requests but blocked none.')
    assert no_blocks.current_configuration == {
        "ruleCount": 12, "blockedRequests": 0, "allowedRequests": 5000,
    }
    assert rules.estimated_monthly_savings == pytest.approx(0.6)
    assert '"web" has 12 rules ($12/month for rules).' in rules.reasoning
    assert rules.reasoning.startswith("Security trade-off: ")


def test_waf_without_datapoints_is_not_unused(ctx, stubs):
    waf, cw = ctx.regional_client("wafv2"), ctx.regional_client("cloudwatch")
    stubs.ok(waf, "list_web_acls", {"WebACLs": [{"Id": "a1", "Name": "web", "ARN": ACL_ARN}]},
             {"Scope": "REGIONAL", "Limit": 100})
    stubs.ok(ctx.global_client("wafv2"), "list_web_acls", {"WebACLs": []},
             {"Scope": "CLOUDFRONT", "Limit": 100})
    stubs.ok(waf, "get_web_acl", {"WebACL": {"Id": "a1", "Name": "web", "ARN": ACL_ARN,
                                             "Rules": []}},
             {"Id": "a1", "Name": "web", "Scope": "REGIONAL"})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})
    stubs.ok(cw, "get_metric_statistics", {"Datapoints": []})

    with scan_scope(ctx):
        assert analyze_waf() == []
    stubs.assert_done()


# ---------------------------------------------------------------- X-Ray


def test_xray_reports_a_high_rate_rule_and_heavy_sampling(ctx, stubs):
    xray = ctx.regional_client("xray")
    stubs.ok(xray, "get_sampling_rules", {"SamplingRuleRecords": [
        {"SamplingRule": {"RuleName": "Default", "RuleARN": "arn:default", "FixedRate": 0.9, "Priority": 1, "Version": 1}},
        {"SamplingRule": {"RuleName": "api", "RuleARN": "arn:api", "FixedRate": 0.8, "Priority": 2, "Version": 1}},
    ]})
    stubs.ok(xray, "get_sampling_statistic_summaries", {"SamplingStatisticSummaries": [
        {"RequestCount": 2_000_000, "SampledCount": 1_500_000},
    ]})

    with scan_scope(ctx):
        rule, sampling = analyze_xray()

    stubs.assert_done()
    assert (rule.resource_id, rule.estimated_monthly_savings) == ("arn:api", 20)
    assert rule.reasoning == (
        'X-Ray sampling rule "api" has high sample rate (0.8). Consider reducing to 0.05 for '
        "cost savings."
    )
    assert sampling.reasoning.startswith("X-Ray is sampling ~75.0% of 2.0M requests.")
    assert (rule.evidence, sampling.evidence) == ("share", "share")  # fixed $20 / $50


# ---------------------------------------------------------------- Bedrock


def test_bedrock_prices_an_expensive_model_and_suggests_all_four_changes(ctx, stubs):
    cw, bedrock = ctx.regional_client("cloudwatch"), ctx.regional_client("bedrock")
    opus = "anthropic.claude-3-opus-20240229-v1:0"
    stubs.ok(cw, "list_metrics", {"Metrics": [
        {"Namespace": "AWS/Bedrock", "Dimensions": [{"Name": "ModelId", "Value": opus}]},
    ]}, {"Namespace": "AWS/Bedrock", "MetricName": "Invocations"})
    stubs.ok(bedrock, "list_model_invocation_jobs", {"invocationJobSummaries": []}, {"maxResults": 1})
    stubs.ok(bedrock, "list_inference_profiles", {"inferenceProfileSummaries": []}, {"maxResults": 50})
    sums(stubs, cw, 10_000_000)  # InputTokens
    sums(stubs, cw, 1_000_000)  # OutputTokens
    sums(stubs, cw, 5000)  # Invocations
    sums(stubs, cw)  # CacheReadInputTokenCount
    sums(stubs, cw)  # CacheWriteInputTokenCount
    stubs.error(cw, "get_metric_statistics")  # InvocationLatency: a failed metric counts as 0

    with scan_scope(ctx):
        efficiency, batch, cache, cross_region = analyze_bedrock()

    stubs.assert_done()
    assert efficiency.estimated_monthly_savings == pytest.approx(225 - 3.75)
    assert efficiency.reasoning == (
        f"Model {opus} costs ~$225.00/month for 5000 invocations. Switching to "
        "anthropic.claude-3-haiku-20240307-v1:0 for suitable workloads could save "
        "~$221.25/month (98%)."
    )
    assert efficiency.recommended_configuration["estimatedCostWithCheapestAlt"] == "3.75"
    assert batch.estimated_monthly_savings == pytest.approx(112.5)
    assert batch.recommended_configuration["estimatedBatchCostUsd"] == "112.50"
    assert cache.estimated_monthly_savings == pytest.approx(3000 * (0.015 - 0.0015))
    assert cache.current_configuration["cacheMissRatePct"] == "100.0"
    # Assumed fractions (all calls batchable, 30% cacheable, equal quality) are share.
    assert (efficiency.evidence, batch.evidence, cache.evidence) == ("share", "share", "share")
    assert cross_region.resource_id == "bedrock-cross-region-inference"
    assert cross_region.current_configuration == {"activeModels": [opus], "crossRegionProfiles": 0}


def test_bedrock_prices_a_claude_4_5_inference_profile_as_its_model(ctx, stubs):
    cw, bedrock = ctx.regional_client("cloudwatch"), ctx.regional_client("bedrock")
    sonnet = "eu.anthropic.claude-sonnet-4-5-20250929-v1:0"
    stubs.ok(cw, "list_metrics", {"Metrics": [
        {"Namespace": "AWS/Bedrock", "Dimensions": [{"Name": "ModelId", "Value": sonnet}]},
    ]}, {"Namespace": "AWS/Bedrock", "MetricName": "Invocations"})
    stubs.ok(bedrock, "list_model_invocation_jobs", {"invocationJobSummaries": []}, {"maxResults": 1})
    stubs.ok(bedrock, "list_inference_profiles",
             {"inferenceProfileSummaries": [{"inferenceProfileId": sonnet}]}, {"maxResults": 50})
    sums(stubs, cw, 20_000_000)  # InputTokens
    sums(stubs, cw, 2_000_000)  # OutputTokens
    sums(stubs, cw, 5000)  # Invocations
    sums(stubs, cw)  # CacheReadInputTokenCount
    sums(stubs, cw)  # CacheWriteInputTokenCount
    sums(stubs, cw)  # InvocationLatency

    with scan_scope(ctx):
        efficiency, batch, cache = analyze_bedrock()

    stubs.assert_done()
    # $60 input + $30 output on Sonnet 4.5; Haiku 4.5 would cost $20 + $10.
    assert efficiency.estimated_monthly_savings == pytest.approx(90 - 30)
    assert efficiency.recommended_configuration["alternativeModels"] == [
        "anthropic.claude-haiku-4-5-20251001-v1:0"
    ]
    assert batch.estimated_monthly_savings == pytest.approx(45)
    assert cache.estimated_monthly_savings == pytest.approx(6000 * (0.003 - 0.0003))


def test_bedrock_unknown_batch_jobs_and_profiles_give_no_batch_or_cross_region_advice(
    ctx, stubs
):
    cw, bedrock = ctx.regional_client("cloudwatch"), ctx.regional_client("bedrock")
    opus = "anthropic.claude-3-opus-20240229-v1:0"
    stubs.ok(cw, "list_metrics", {"Metrics": [
        {"Namespace": "AWS/Bedrock", "Dimensions": [{"Name": "ModelId", "Value": opus}]},
    ]}, {"Namespace": "AWS/Bedrock", "MetricName": "Invocations"})
    stubs.error(bedrock, "list_model_invocation_jobs")
    stubs.ok(bedrock, "list_inference_profiles", {"inferenceProfileSummaries": [],
             "nextToken": "p2"}, {"maxResults": 50})
    stubs.error(bedrock, "list_inference_profiles")  # second page fails: unknown
    sums(stubs, cw, 10_000_000)  # InputTokens
    sums(stubs, cw, 1_000_000)  # OutputTokens
    sums(stubs, cw, 5000)  # Invocations
    sums(stubs, cw)  # CacheReadInputTokenCount
    sums(stubs, cw)  # CacheWriteInputTokenCount
    sums(stubs, cw)  # InvocationLatency

    with scan_scope(ctx):
        recs = analyze_bedrock()

    stubs.assert_done()
    assert [r.resource_id for r in recs] == [f"bedrock-model-{opus}", f"bedrock-cache-{opus}"]


# ---------------------------------------------------------------- Security Hub

CIS_12 = "ruleset/cis-aws-foundations-benchmark/v/1.2.0"
CIS_14 = "standards/cis-aws-foundations-benchmark/v/1.4.0"
FSBP = "standards/aws-foundational-security-best-practices/v/1.0.0"


def _finding(*standards):
    return {"Compliance": {"AssociatedStandards": [{"StandardsId": s} for s in standards]}}


def test_securityhub_prices_a_superseded_standard_and_lists_inactive_members(ctx, stubs):
    hub = ctx.regional_client("securityhub")
    stubs.ok(hub, "describe_hub", {"HubArn": "arn:aws:securityhub:eu-west-1:1:hub/default"})
    stubs.ok(hub, "get_enabled_standards", {"StandardsSubscriptions": [
        {"StandardsSubscriptionArn": "s1", "StandardsArn": f"arn:aws:securityhub:::{CIS_12}",
         "StandardsInput": {}, "StandardsStatus": "READY"},
        {"StandardsSubscriptionArn": "s2",
         "StandardsArn": f"arn:aws:securityhub:eu-west-1::{CIS_14}",
         "StandardsInput": {}, "StandardsStatus": "READY"},
        {"StandardsSubscriptionArn": "s3",
         "StandardsArn": f"arn:aws:securityhub:eu-west-1::{FSBP}",
         "StandardsInput": {}, "StandardsStatus": "READY"},
    ]})
    # Findings of CIS 1.2.0, the older CIS version: two come only from it.
    stubs.ok(hub, "get_findings", {"Findings": [
        _finding(CIS_12), _finding(CIS_12, CIS_14), _finding(CIS_12),
    ]}, {
        "Filters": {
            "ComplianceAssociatedStandardsId": [{"Value": CIS_12, "Comparison": "EQUALS"}],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        },
        "MaxResults": 100,
    })
    stubs.ok(hub, "list_members", {"Members": [
        {"AccountId": "111111111111", "MemberStatus": "Resigned"},
        {"AccountId": "222222222222", "MemberStatus": "Enabled"},
    ]}, {"OnlyAssociated": False, "MaxResults": 50})

    with scan_scope(ctx):
        recs = analyze_securityhub()

    stubs.assert_done()
    assert [(r.resource_id, r.action_type, r.estimated_monthly_savings) for r in recs] == [
        (CIS_12, "TERMINATE", pytest.approx(0.06)), ("111111111111", "TERMINATE", 0),
    ]
    assert recs[1].reasoning == (
        "Member account 111111111111 is Resigned and no longer sends findings. "
        "Remove the member association."
    )


def test_securityhub_counts_only_checks_no_other_enabled_standard_runs(ctx, stubs):
    hub = ctx.regional_client("securityhub")
    stubs.ok(hub, "describe_hub", {})
    stubs.ok(hub, "get_enabled_standards", {"StandardsSubscriptions": [
        {"StandardsSubscriptionArn": "s1", "StandardsArn": f"arn:aws:securityhub:::{CIS_12}",
         "StandardsInput": {}, "StandardsStatus": "READY"},
        {"StandardsSubscriptionArn": "s2",
         "StandardsArn": f"arn:aws:securityhub:eu-west-1::{CIS_14}",
         "StandardsInput": {}, "StandardsStatus": "READY"},
    ]})
    stubs.ok(hub, "get_findings", {
        "Findings": [_finding(CIS_12), _finding(CIS_12, CIS_14)], "NextToken": "t",
    })
    stubs.ok(hub, "get_findings", {"Findings": [_finding(CIS_12)]})
    stubs.ok(hub, "list_members", {"Members": []})

    with scan_scope(ctx):
        [rec] = analyze_securityhub()

    stubs.assert_done()
    # 2 findings only in CIS 1.2.0 x 30 checks/month x $0.001.
    assert rec.estimated_monthly_savings == pytest.approx(0.06)
    assert (rec.evidence, rec.recommended_configuration) == ("share", {"standard": CIS_14})
    assert rec.reasoning.startswith(
        f"Standard {CIS_12} is enabled next to the newer {CIS_14}. 2 active control finding(s)"
    )


def test_securityhub_skips_a_region_where_it_is_not_enabled(ctx, stubs):
    stubs.error(ctx.regional_client("securityhub"), "describe_hub", "InvalidAccessException")

    with scan_scope(ctx):
        assert analyze_securityhub() == []

    stubs.assert_done()


def test_securityhub_raises_other_errors(ctx, stubs):
    stubs.error(ctx.regional_client("securityhub"), "describe_hub", "AccessDeniedException")

    with scan_scope(ctx), pytest.raises(ClientError):
        analyze_securityhub()


# ---------------------------------------------------------------- CodeBuild


def test_codebuild_reports_large_compute_and_a_stale_project(ctx, stubs):
    codebuild = ctx.regional_client("codebuild")
    stubs.ok(codebuild, "list_projects", {"projects": ["p1"]})
    stubs.ok(codebuild, "batch_get_projects", {"projects": [{
        "name": "p1", "arn": "arn:p1",
        "environment": {"type": "LINUX_CONTAINER", "image": "img", "computeType": "BUILD_GENERAL1_LARGE"},
        "lastModified": datetime(2020, 1, 2, 3, 4, 5, 678000, tzinfo=timezone.utc),
    }]}, {"names": ["p1"]})

    with scan_scope(ctx):
        resize, stale = analyze_codebuild()

    stubs.assert_done()
    assert (resize.action_type, resize.estimated_monthly_savings) == ("RESIZE", 15)
    assert resize.evidence == "share"  # fixed $15, not build minutes
    assert resize.reasoning.startswith('CodeBuild project "p1" uses large compute (BUILD_GENERAL1_LARGE).')
    assert stale.current_configuration == {"lastModified": "2020-01-02T03:04:05.678Z"}


# ---------------------------------------------------------------- Connect


def test_connect_reports_many_contact_flow_modules(ctx, stubs):
    connect = ctx.regional_client("connect")
    stubs.ok(connect, "list_instances", {"InstanceSummaryList": [{"Id": "i1", "Arn": "arn:i1"}]})
    stubs.ok(connect, "describe_instance", {"Instance": {"Id": "i1", "InstanceStatus": "ACTIVE"}},
             {"InstanceId": "i1"})
    stubs.ok(connect, "list_contact_flow_modules", {"ContactFlowModulesSummaryList": [
        {"Id": f"m{n}"} for n in range(51)
    ]}, {"InstanceId": "i1", "MaxResults": 100})

    with scan_scope(ctx):
        [rec] = analyze_connect()

    stubs.assert_done()
    assert (rec.resource_id, rec.action_type, rec.estimated_monthly_savings) == ("arn:i1", "MODIFY", 0)
    assert rec.reasoning == (
        "Connect instance has 51 contact flow modules. Review and consolidate unused flows."
    )


# ---------------------------------------------------------------- WorkSpaces


def test_workspaces_reports_a_stopped_workspace(ctx, stubs):
    workspaces = ctx.regional_client("workspaces")
    stubs.ok(workspaces, "describe_workspaces", {"Workspaces": [
        {"WorkspaceId": "ws-1", "DirectoryId": "d-12345678", "State": "STOPPED",
         "WorkspaceProperties": {"RunningMode": "ALWAYS_ON", "ComputeTypeName": "PERFORMANCE"}},
    ]})

    with scan_scope(ctx):
        stopped, always_on = analyze_workspaces()

    stubs.assert_done()
    assert (stopped.resource_id, stopped.estimated_monthly_savings) == ("ws-1", 0)
    assert stopped.reasoning == (
        "WorkSpace ws-1 is STOPPED. Consider terminating if permanently unused."
    )
    assert (always_on.resource_id, always_on.action_type) == ("ws-1", "RESIZE")
    assert always_on.current_configuration == {
        "runningMode": "ALWAYS_ON",
        "computeType": "PERFORMANCE",
    }
    assert always_on.evidence == "share"  # fixed $20, not the bundle price


def test_workspaces_idle_check_reads_the_last_connection(ctx, stubs):
    workspaces = ctx.regional_client("workspaces")
    stubs.ok(workspaces, "describe_workspaces", {"Workspaces": [
        {"WorkspaceId": f"ws-{n}", "DirectoryId": "d-12345678", "State": "AVAILABLE"}
        for n in (1, 2, 3)
    ]})
    stubs.ok(workspaces, "describe_workspaces_connection_status", {"WorkspacesConnectionStatus": [
        {"WorkspaceId": "ws-1", "LastKnownUserConnectionTimestamp": NOW - timedelta(days=45)},
        {"WorkspaceId": "ws-2", "LastKnownUserConnectionTimestamp": NOW - timedelta(days=2)},
        {"WorkspaceId": "ws-3"},  # never connected: unknown, not idle
    ]}, {"WorkspaceIds": ["ws-1", "ws-2", "ws-3"]})

    with scan_scope(ctx):
        [idle] = analyze_workspaces()

    stubs.assert_done()
    assert (idle.resource_id, idle.estimated_monthly_savings, idle.evidence) == ("ws-1", 30, "share")
    assert idle.reasoning.startswith("WorkSpace ws-1 has no user activity for 45 days.")


def test_workspaces_connection_status_failure_is_not_idle(ctx, stubs):
    workspaces = ctx.regional_client("workspaces")
    stubs.ok(workspaces, "describe_workspaces", {"Workspaces": [
        {"WorkspaceId": "ws-1", "DirectoryId": "d-12345678", "State": "AVAILABLE"},
    ]})
    stubs.error(workspaces, "describe_workspaces_connection_status")

    with scan_scope(ctx):
        assert analyze_workspaces() == []


# ---------------------------------------------------------------- Transfer


def test_transfer_reports_an_online_server_without_users(ctx, stubs):
    transfer = ctx.regional_client("transfer")
    stubs.ok(transfer, "list_servers", {"Servers": [{"ServerId": SERVER_ID, "Arn": SERVER_ARN}]},
             {"MaxResults": 100})
    stubs.ok(transfer, "describe_server", {"Server": {
        "ServerId": SERVER_ID, "Arn": SERVER_ARN, "State": "ONLINE",
        "IdentityProviderType": "SERVICE_MANAGED", "Protocols": ["SFTP", "FTPS"],
    }}, {"ServerId": SERVER_ID})
    stubs.ok(transfer, "list_users", {"ServerId": SERVER_ID, "Users": []},
             {"ServerId": SERVER_ID, "MaxResults": 100})

    with scan_scope(ctx):
        [rec] = analyze_transfer()

    stubs.assert_done()
    # Changed on purpose: priced from the endpoint hours of 2 protocols, not a fixed $25.
    assert (rec.resource_id, rec.action_type, rec.estimated_monthly_savings) == (
        SERVER_ARN, "MODIFY", pytest.approx(0.30 * 730 * 2),
    )
    assert rec.price_source == "legacy-table"
    assert rec.current_configuration == {"userCount": 0, "state": "ONLINE"}


@pytest.mark.parametrize("server", [
    {"State": "ONLINE", "IdentityProviderType": "AWS_LAMBDA"},  # users live in the provider
    {"State": "ONLINE", "IdentityProviderType": "SERVICE_MANAGED", "list_users": "error"},
])
def test_transfer_no_users_finding_needs_a_known_service_managed_user_list(ctx, stubs, server):
    transfer = ctx.regional_client("transfer")
    stubs.ok(transfer, "list_servers", {"Servers": [{"ServerId": SERVER_ID, "Arn": SERVER_ARN}]})
    fields = {k: v for k, v in server.items() if k != "list_users"}
    stubs.ok(transfer, "describe_server", {"Server": {
        "ServerId": SERVER_ID, "Arn": SERVER_ARN, **fields,
    }})
    if server.get("list_users") == "error":
        stubs.error(transfer, "list_users")

    with scan_scope(ctx):
        assert analyze_transfer() == []
    stubs.assert_done()


def test_transfer_offline_server_saves_no_endpoint_hours(ctx, stubs):
    transfer = ctx.regional_client("transfer")
    stubs.ok(transfer, "list_servers", {"Servers": [{"ServerId": SERVER_ID, "Arn": SERVER_ARN}]})
    stubs.ok(transfer, "describe_server", {"Server": {
        "ServerId": SERVER_ID, "Arn": SERVER_ARN, "State": "OFFLINE",
        "IdentityProviderType": "SERVICE_MANAGED", "Protocols": ["SFTP"],
    }})

    with scan_scope(ctx):
        [rec] = analyze_transfer()

    assert (rec.action_type, rec.estimated_monthly_savings) == ("TERMINATE", 0)


# ---------------------------------------------------------------- Outposts


def test_outposts_flags_available_racks_when_there_are_several(ctx, stubs):
    outposts = ctx.regional_client("outposts")
    stubs.ok(outposts, "list_outposts", {"Outposts": [
        {"OutpostId": "op-1", "OutpostArn": "arn:op-1"},
        {"OutpostId": "op-2", "OutpostArn": "arn:op-2"},
    ]}, {"MaxResults": 100})
    stubs.ok(outposts, "get_outpost", {"Outpost": {
        "OutpostId": "op-1", "OutpostArn": "arn:op-1", "Name": "rack", "LifeCycleStatus": "Available",
    }}, {"OutpostId": "op-1"})
    stubs.error(outposts, "get_outpost")  # one failed detail call is skipped

    with scan_scope(ctx):
        [rec] = analyze_outposts()

    stubs.assert_done()
    assert (rec.resource_id, rec.estimated_monthly_savings) == ("arn:op-1", 0)
    assert rec.reasoning == (
        'Outposts rack "rack" is available. With 2 total Outposts, verify capacity planning.'
    )


# ---------------------------------------------------------------- Amazon Q


def test_amazon_q_skips_every_application_as_the_typescript_does(ctx, stubs):
    # GetApplication returns its fields at the top level; the analyzer reads a nested
    # `application` key, so no application is analyzed and ListIndices is never called.
    q = ctx.regional_client("qbusiness")
    stubs.ok(q, "list_applications", {"applications": [{"applicationId": APP_ID}]})
    stubs.ok(q, "get_application", {"applicationId": APP_ID, "status": "FAILED"},
             {"applicationId": APP_ID})

    with scan_scope(ctx):
        assert analyze_amazon_q() == []

    stubs.assert_done()


# ---------------------------------------------------------------- Support


def test_support_suggests_a_business_to_developer_downgrade_with_global_clients(ctx, stubs):
    ce, support = ctx.global_client("ce"), ctx.global_client("support")
    start, end, label = support_analyzer._last_month_range()
    stubs.ok(ce, "get_cost_and_usage", {"ResultsByTime": [{"Groups": [
        {"Keys": ["AWS Support (Business)"], "Metrics": {"UnblendedCost": {"Amount": "500"}}},
        {"Keys": ["Amazon Elastic Compute Cloud - Compute"],
         "Metrics": {"UnblendedCost": {"Amount": "2000"}}},
    ]}]}, {
        "TimePeriod": {"Start": start, "End": end}, "Granularity": "MONTHLY",
        "Metrics": ["UnblendedCost"], "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}],
    })
    stubs.ok(support, "describe_severity_levels", {"severityLevels": [{"code": "low"}]})
    stubs.error(support, "describe_trusted_advisor_checks")
    stubs.ok(support, "describe_cases", {"cases": [{"severityCode": "normal"}], "nextToken": "p2"}, {
        "includeResolvedCases": True, "afterTime": ANY, "maxResults": 100,
    })
    stubs.ok(support, "describe_cases", {"cases": [{"severityCode": "low"}]}, {
        "includeResolvedCases": True, "afterTime": ANY, "maxResults": 100, "nextToken": "p2",
    })

    with scan_scope(ctx):
        [rec] = analyze_support()

    stubs.assert_done()
    assert (rec.resource_id, rec.resource_type, rec.confidence) == (
        "AWS-Support-Plan", "SUPPORT", "LOW",
    )
    # Changed on purpose: Developer is 3% of the bill without the $500 support line (was 3%
    # of $2500); the failed Trusted Advisor lookup is "unknown", not 0; cases are paged.
    assert rec.estimated_monthly_savings == pytest.approx(500 - 60)
    assert rec.reasoning == (
        f"Business Support is costing ~$500/month (period: {label}, AWS bill without support: "
        "$2000). Developer Support would cost ~$60/month — saving ~$440/month. "
        "Utilization: 2 cases in last 90 days, 0 high-severity, Trusted Advisor checks "
        "unknown. Consider Developer if you have no production workloads requiring 24/7 "
        "support or full Trusted Advisor access."
    )
    assert rec.current_configuration == {
        "plan": "Business", "monthlyCost": "500.00", "totalAWSBill": "2500.00", "period": label,
        "casesLast90Days": 2, "trustedAdvisorChecks": "unknown",
    }


def test_support_without_case_data_recommends_no_downgrade(ctx, stubs):
    ce, support = ctx.global_client("ce"), ctx.global_client("support")
    stubs.ok(ce, "get_cost_and_usage", {"ResultsByTime": [{"Groups": [
        {"Keys": ["AWS Support (Enterprise)"], "Metrics": {"UnblendedCost": {"Amount": "15000"}}},
        {"Keys": ["Amazon Elastic Compute Cloud - Compute"],
         "Metrics": {"UnblendedCost": {"Amount": "20000"}}},
    ]}]})
    stubs.ok(support, "describe_severity_levels", {"severityLevels": [{"code": "low"}]})
    stubs.ok(support, "describe_trusted_advisor_checks", {"checks": []})
    stubs.error(support, "describe_cases")  # usage unknown, not zero cases

    with scan_scope(ctx):
        assert analyze_support() == []
    stubs.assert_done()


def test_support_business_tiers_and_enterprise_minimum_text():
    assert support_analyzer._calculate_business_cost(500) == 100
    assert support_analyzer._calculate_business_cost(100_000) == pytest.approx(
        1000 + 4900 + 1000
    )
    # Changed on purpose: the Business estimate uses the bill without the support line.
    rec = support_analyzer._build_downgrade_recommendation(
        "ENTERPRISE", 15000, 115_000, "May 2026", None,
    )
    assert rec.estimated_monthly_savings == pytest.approx(15000 - 6900)
    assert "(min $15,000/month, period: May 2026)" in rec.reasoning
    assert "based on your $100000 AWS bill without support" in rec.reasoning
    assert "a console downgrade does not cancel them" in rec.reasoning
    assert rec.current_configuration["highSeverityCases"] == "unknown"


@pytest.mark.parametrize("tz", ["Europe/Stockholm", "Asia/Tokyo", "America/Los_Angeles"])
def test_support_cost_window_is_the_utc_month_in_any_local_timezone(monkeypatch, tz):
    import time as time_module

    monkeypatch.setenv("TZ", tz)
    time_module.tzset()
    try:
        # Mid-month and just after a UTC month starts (already a later day east of UTC).
        assert support_analyzer._last_month_range(datetime(2026, 12, 15, 12, tzinfo=timezone.utc)) == (
            "2026-11-01", "2026-12-01", "November 2026",
        )
        assert support_analyzer._last_month_range(datetime(2027, 1, 1, 0, 30, tzinfo=timezone.utc)) == (
            "2026-12-01", "2027-01-01", "December 2026",
        )
        # The live clock path takes the same UTC route.
        start, end, _ = support_analyzer._last_month_range()
        assert start.endswith("-01") and end.endswith("-01")
    finally:
        monkeypatch.delenv("TZ")
        time_module.tzset()


def test_support_cost_window_is_the_last_full_month():
    start, end, label = support_analyzer._last_month_range()
    assert start < end
    assert label.split()[-1].isdigit()
    assert NOW - timedelta(days=62) < datetime.fromisoformat(start).replace(tzinfo=timezone.utc)
