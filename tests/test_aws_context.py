import getpass
from unittest import mock

import boto3
import pytest

from aws_finops_agent.aws import context
from aws_finops_agent.aws.context import ScanContext, default_regions

pytestmark = pytest.mark.usefixtures("aws_env")

CREDENTIALS = (
    "[default]\naws_access_key_id = chain\naws_secret_access_key = s\n"
    "[prod]\naws_access_key_id = ini-prod\naws_secret_access_key = s\n"
)


def access_key(client) -> str:
    return client._request_signer._credentials.access_key


@pytest.fixture
def session_spy(monkeypatch):
    spy = mock.Mock(wraps=boto3.Session)
    monkeypatch.setattr(context.boto3, "Session", spy)
    return spy


class TestCredentials:
    def test_named_profile_is_used_for_every_client(self, aws_env, session_spy):
        aws_env(credentials_body=CREDENTIALS)
        ctx = ScanContext(profile="prod", region="eu-west-1")
        session_spy.assert_called_once_with(profile_name="prod")
        assert ctx.session.profile_name == "prod"
        for client in (ctx.ec2(), ctx.cost_explorer(), ctx.s3()):
            assert access_key(client) == "ini-prod"

    def test_default_chain_without_a_profile(self, aws_env, session_spy):
        aws_env(credentials_body=CREDENTIALS)
        ctx = ScanContext(region="eu-west-1")
        session_spy.assert_called_once_with()
        assert access_key(ctx.cloudwatch()) == "chain"

    def test_default_chain_reads_the_environment_and_aws_profile(self, aws_env, monkeypatch):
        aws_env(credentials_body=CREDENTIALS)
        monkeypatch.setenv("AWS_PROFILE", "prod")
        assert access_key(ScanContext(region="eu-west-1").ec2()) == "ini-prod"
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "env-key")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s")
        assert access_key(ScanContext(region="eu-west-1").ec2()) == "env-key"

    def test_assume_role_keeps_the_interactive_mfa_prompt(self, aws_env):
        aws_env(
            config_body=(
                "[profile mfa]\nrole_arn = arn:aws:iam::123456789012:role/r\n"
                "source_profile = default\nmfa_serial = arn:aws:iam::123456789012:mfa/me\n"
            )
        )
        ctx = ScanContext(profile="mfa", region="eu-west-1")
        resolver = ctx.session._session.get_component("credential_provider")
        assert resolver.get_provider("assume-role")._prompter is getpass.getpass


class TestClients:
    def test_regional_clients_are_cached_until_use_switches_region(self):
        ctx = ScanContext(region="eu-west-1")
        first = ctx.ec2()
        assert ctx.ec2() is first
        assert first.meta.region_name == "eu-west-1"

        with mock.patch.object(first, "close") as close:
            ctx.use("eu-north-1")
        close.assert_called_once_with()
        second = ctx.ec2()
        assert second is not first
        assert second.meta.region_name == "eu-north-1"
        assert ctx.cloudwatch().meta.region_name == "eu-north-1"

    def test_use_with_the_same_region_keeps_clients(self):
        ctx = ScanContext(region="eu-west-1")
        first = ctx.ec2()
        ctx.use("eu-west-1")
        assert ctx.ec2() is first

    def test_cost_explorer_and_pricing_on_us_east_1_and_globals_kept_across_regions(self):
        ctx = ScanContext(region="eu-west-1")

        def globals_():
            return [
                ctx.cost_explorer(), ctx.pricing(), ctx.s3(), ctx.cloudfront(), ctx.route53(),
                ctx.savings_plans(),
            ]

        before = globals_()
        # botocore reports "aws-global" for services with one global endpoint (signed for
        # us-east-1); Cost Explorer's endpoint is the us-east-1 one.
        assert ctx.cost_explorer().meta.endpoint_url == "https://ce.us-east-1.amazonaws.com"
        assert ctx.pricing().meta.region_name == "us-east-1"
        assert {c.meta.region_name for c in before} <= {"us-east-1", "aws-global"}

        ctx.use("ap-southeast-2")
        for after, client in zip(globals_(), before):
            assert after is client

    def test_destroy_closes_every_client(self):
        ctx = ScanContext(region="eu-west-1")
        clients = [ctx.ec2(), ctx.cost_explorer()]
        with mock.patch.object(clients[0], "close") as a, mock.patch.object(clients[1], "close") as b:
            ctx.destroy()
        a.assert_called_once_with()
        b.assert_called_once_with()
        assert ctx.ec2() is not clients[0]


class TestDefaultRegions:
    def test_reads_the_profile_region_from_the_shared_config(self, aws_env):
        aws_env(config_body="[default]\nregion = us-west-2\n[profile prod]\nregion = eu-north-1\n")
        assert default_regions("prod") == ["eu-north-1"]
        assert default_regions() == ["us-west-2"]

    def test_uses_aws_profile_without_a_flag(self, aws_env, monkeypatch):
        aws_env(config_body="[default]\nregion = us-west-2\n[profile prod]\nregion = eu-north-1\n")
        monkeypatch.setenv("AWS_PROFILE", "prod")
        assert default_regions() == ["eu-north-1"]

    def test_falls_back_to_eu_west_1(self, aws_env, monkeypatch, tmp_path):
        aws_env(config_body="[profile prod]\noutput = json\n")
        assert default_regions("prod") == ["eu-west-1"]
        assert default_regions("missing") == ["eu-west-1"]
        monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
        assert default_regions() == ["eu-west-1"]
