"""The scan is read-only: every AWS call in the package is a Describe, Get, List, or BatchGet."""

from __future__ import annotations

import pytest
from aws_calls import check_handle_imports, scan_package, scan_source


@pytest.fixture(scope="module")
def scanned():
    return scan_package()


def test_finds_the_analyzers(scanned):
    calls, _ = scanned
    assert any(call.path.startswith("analyzers/") for call in calls)
    assert {call.service for call in calls} >= {"ec2", "ce", "pricing", "sts", "s3"}


def test_package_has_no_violations(scanned):
    _, violations = scanned
    assert [str(v) for v in violations] == []


def test_calls_only_read_methods(scanned):
    calls, _ = scanned
    prefixes = ("describe_", "get_", "list_", "batch_get_")
    assert [c for c in calls if not c.method.startswith(prefixes)] == []


def test_uses_sts_for_get_caller_identity_only(scanned):
    calls, _ = scanned
    assert {c.method for c in calls if c.service == "sts"} == {"get_caller_identity"}


def test_never_uses_ssm_secrets_manager_dynamodb_sns_or_athena(scanned):
    calls, _ = scanned
    forbidden = {"ssm", "secretsmanager", "dynamodb", "sns", "athena"}
    assert [c for c in calls if c.service in forbidden] == []


def _messages(source: str) -> list[str]:
    _, violations = scan_source(source, "synthetic.py")
    return [v.message for v in violations]


def test_accepts_read_calls_through_handles_and_context():
    source = """
from aws_finops_agent.aws.scan_scope import global_client, regional_client
ec2 = regional_client("ec2")
ce = global_client("ce")

def run(ctx):
    ec2.describe_instances()
    ec2.get_paginator("describe_volumes")
    ctx.global_client("sts").get_caller_identity()
    ctx.cost_explorer().get_cost_and_usage()
"""
    calls, violations = scan_source(source, "synthetic.py")
    assert violations == []
    assert [(c.service, c.method) for c in calls] == [
        ("ec2", "describe_instances"),
        ("ec2", "describe_volumes"),
        ("sts", "get_caller_identity"),
        ("ce", "get_cost_and_usage"),
    ]


def test_rejects_put_item():
    source = 'table = regional_client("dynamodb")\ntable.put_item(Item={})\n'
    messages = _messages(source)
    assert any("put_item" in m for m in messages)
    assert any("dynamodb" in m for m in messages)


def test_rejects_boto3_client():
    source = 'import boto3\nboto3.client("ec2").describe_instances()\n'
    messages = _messages(source)
    assert "imports boto3 outside aws/context.py" in messages
    assert "uses boto3.client outside aws/context.py" in messages


def test_rejects_boto3_session_import_from():
    assert _messages("from boto3 import Session\n") == ["imports boto3 outside aws/context.py"]


def test_rejects_delete_call():
    source = 'ec2 = regional_client("ec2")\nec2.delete_volume(VolumeId="v")\n'
    assert _messages(source) == ["calls ec2.delete_volume, which is not a read"]


def test_rejects_mutating_paginator_and_non_literal_operation():
    source = (
        'ec2 = regional_client("ec2")\n'
        'ec2.get_paginator("delete_volumes")\n'
        "ec2.get_paginator(op)\n"
    )
    assert _messages(source) == [
        "calls ec2.delete_volumes, which is not a read",
        "get_paginator needs a string literal operation",
    ]


def test_rejects_sts_other_than_get_caller_identity():
    source = 'sts = global_client("sts")\nsts.get_session_token()\n'
    assert _messages(source) == [
        "calls sts.get_session_token; STS is get_caller_identity only"
    ]


def test_rejects_assume_role_anywhere():
    assert _messages('ROLE = "assume_role"\n') == ["references assume_role"]


def test_rejects_a_handle_that_escapes():
    source = 'ec2 = regional_client("ec2")\nhelper(ec2)\ngetattr(ec2, "delete_volume")()\n'
    assert _messages(source) == [
        "ec2 client handle escapes; call its methods directly",
        "ec2 client handle escapes; call its methods directly",
    ]


def test_rejects_a_dynamic_service_name():
    assert _messages("c = regional_client(name)\n") == ["client service must be a string literal"]


def test_rejects_mutating_call_on_a_context_client():
    source = "def run(ctx):\n    ctx.regional_client(\"s3\").delete_bucket(Bucket='b')\n"
    assert _messages(source) == ["calls s3.delete_bucket, which is not a read"]


def test_rejects_the_raw_client_behind_meta():
    _, bad = scan_source(
        'ec2 = regional_client("ec2")\n'
        "ec2.meta.client.terminate_instances()\n"
        "c = ec2.meta.client\n"
    )
    assert bad


def test_rejects_the_session_and_dynamic_boto3_imports():
    for source in (
        'ctx.session.client("ec2").terminate_instances()\n',
        'importlib.import_module("boto3").client("ec2")\n',
        '__import__("boto3")\n',
    ):
        _, bad = scan_source(source)
        assert bad, source


def test_rejects_a_handle_imported_from_another_module():
    sources = {
        "analyzers/a.py": 'ec2 = regional_client("ec2")\nec2.describe_instances()\n',
        "analyzers/b.py": "from aws_finops_agent.analyzers.a import ec2\nec2.terminate_instances()\n",
        "analyzers/c.py": "from . import a\na.ec2.terminate_instances()\n",
    }
    bad = check_handle_imports(sources)
    assert {v.path for v in bad} == {"analyzers/b.py", "analyzers/c.py"}
