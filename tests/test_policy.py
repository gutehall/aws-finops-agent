"""iam/read-only-policy.json allows exactly the actions the scan calls, plus listed extras."""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path

import botocore.session
import pytest
from aws_calls import scan_package
from botocore import xform_name

POLICY_PATH = Path(__file__).resolve().parent.parent / "iam" / "read-only-policy.json"
POLICY = json.loads(POLICY_PATH.read_text())
ALLOWED = {
    action
    for statement in POLICY["Statement"]
    if statement["Effect"] == "Allow"
    for action in statement["Action"]
}

# botocore service name -> IAM service prefix, where they differ. Others use the
# service model's signing name.
PREFIX = {
    "application-autoscaling": "application-autoscaling",
    "ce": "ce",
    "cloudwatch": "cloudwatch",
    "docdb": "rds",
    "efs": "elasticfilesystem",
    "elbv2": "elasticloadbalancing",
    "emr": "elasticmapreduce",
    "events": "events",
    "logs": "logs",
    "neptune": "rds",
    "opensearch": "es",
    "resourcegroupstaggingapi": "tag",
    "stepfunctions": "states",
    "timestream-write": "timestream",
}
# API operations whose IAM action has another name.
RENAME = {
    "s3:GetBucketAccelerateConfiguration": "s3:GetAccelerateConfiguration",
    "s3:GetBucketIntelligentTieringConfiguration": "s3:GetIntelligentTieringConfiguration",
    "s3:GetBucketLifecycleConfiguration": "s3:GetLifecycleConfiguration",
    "s3:GetBucketReplication": "s3:GetReplicationConfiguration",
    "s3:ListBuckets": "s3:ListAllMyBuckets",
}
# Allowed although no call maps to them, each for a stated reason.
EXTRA = {
    "ce:GetCostForecast": "named in the plan for the read-only policy",
    "timestream:DescribeEndpoints": "the Timestream SDK calls it for endpoint discovery",
    "ecs:ListTagsForResource": "DescribeServices and DescribeTasks with include=TAGS read tags",
}


@cache
def _model(service: str):
    return botocore.session.get_session().get_service_model(service)


def iam_action(service: str, method: str) -> str:
    model = _model(service)
    prefix = PREFIX.get(service, model.signing_name)
    if prefix == "apigateway":
        return "apigateway:GET"  # API Gateway authorizes reads by HTTP verb
    operations = {xform_name(name): name for name in model.operation_names}
    if method not in operations:
        raise AssertionError(f"{service} has no operation {method}")
    action = f"{prefix}:{operations[method]}"
    return RENAME.get(action, action)


@pytest.fixture(scope="module")
def called() -> set[str]:
    calls, _ = scan_package()
    return {iam_action(call.service, call.method) for call in calls}


def test_allows_every_action_the_scan_calls(called):
    assert sorted(called - ALLOWED) == []


def test_allows_nothing_the_scan_does_not_call_apart_from_the_extras(called):
    assert sorted(ALLOWED - called - EXTRA.keys()) == []


def test_allows_the_reads_the_plan_names():
    for action in (
        "ce:GetCostAndUsage",
        "ce:GetCostForecast",
        "pricing:GetProducts",
        "sts:GetCallerIdentity",
        "tag:GetResources",
        "savingsplans:DescribeSavingsPlans",
        "ec2:DescribeSpotPriceHistory",
    ):
        assert action in ALLOWED, action


def test_allows_reads_only_and_nothing_from_athena():
    read = re.compile(r"^[a-z0-9-]+:(Describe|Get|List|BatchGet)\w+$")
    assert [a for a in ALLOWED if not read.match(a) and a != "apigateway:GET"] == []
    assert [a for a in ALLOWED if a.startswith("athena:") or "*" in a] == []
    assert all(statement["Effect"] == "Allow" for statement in POLICY["Statement"])


def test_maps_calls_to_iam_actions():
    assert iam_action("resourcegroupstaggingapi", "get_resources") == "tag:GetResources"
    assert iam_action("s3", "list_buckets") == "s3:ListAllMyBuckets"
    assert iam_action("apigateway", "get_rest_apis") == "apigateway:GET"
    assert iam_action("cloudwatch", "get_metric_statistics") == "cloudwatch:GetMetricStatistics"
    assert iam_action("opensearch", "list_domain_names") == "es:ListDomainNames"
