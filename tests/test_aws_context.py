import inspect
import io
import threading
from unittest import mock

import boto3
import pytest
from botocore.credentials import AssumeRoleProvider

from aws_finops_agent.aws import context
from aws_finops_agent.aws.context import ScanContext, default_regions, prompt_for_mfa_code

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

    def test_botocore_assume_role_provider_still_has_prompter(self, aws_env):
        """Fail before ScanContext assigns, so a renamed botocore hook cannot hide."""
        aws_env(
            config_body=(
                "[profile mfa]\nrole_arn = arn:aws:iam::123456789012:role/r\n"
                "source_profile = default\nmfa_serial = arn:aws:iam::123456789012:mfa/me\n"
            )
        )
        source = inspect.getsource(AssumeRoleProvider.__init__)
        assert "self._prompter" in source, (
            "botocore AssumeRoleProvider.__init__ no longer sets _prompter"
        )
        session = boto3.Session(profile_name="mfa")
        resolver = session._session.get_component("credential_provider")
        provider = resolver.get_provider("assume-role")
        assert provider is not None
        assert "_prompter" in vars(provider), (
            "botocore assume-role provider instance has no _prompter before ScanContext assigns it"
        )

    def test_assume_role_keeps_the_interactive_mfa_prompt(self, aws_env):
        aws_env(
            config_body=(
                "[profile mfa]\nrole_arn = arn:aws:iam::123456789012:role/r\n"
                "source_profile = default\nmfa_serial = arn:aws:iam::123456789012:mfa/me\n"
            )
        )
        ctx = ScanContext(profile="mfa", region="eu-west-1")
        resolver = ctx.session._session.get_component("credential_provider")
        assert resolver.get_provider("assume-role")._prompter is prompt_for_mfa_code

    def test_resolves_credentials_once_across_clients(self, aws_env):
        aws_env(credentials_body=CREDENTIALS)
        ctx = ScanContext(profile="prod", region="eu-west-1")
        resolver = ctx.session._session.get_component("credential_provider")
        with mock.patch.object(resolver, "load_credentials", wraps=resolver.load_credentials) as load:
            threads = [
                threading.Thread(target=fn) for fn in (ctx.ec2, ctx.cost_explorer, ctx.s3)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            ctx.use("eu-north-1")
            ctx.cloudwatch()
        load.assert_called_once_with()
        shared = ctx.credentials()
        for client in (ctx.ec2(), ctx.cost_explorer(), ctx.s3(), ctx.cloudwatch()):
            assert client._request_signer._credentials is shared


    def test_mfa_profile_prompts_once_for_every_client(self, aws_env, monkeypatch):
        aws_env(
            credentials_body=CREDENTIALS,
            config_body=(
                "[profile mfa]\nrole_arn = arn:aws:iam::123456789012:role/r\n"
                "source_profile = default\nmfa_serial = arn:aws:iam::123456789012:mfa/me\n"
            ),
        )
        prompter = mock.Mock(return_value="123456")
        monkeypatch.setattr(context, "prompt_for_mfa_code", prompter)
        sts = mock.Mock()
        sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "assumed", "SecretAccessKey": "s", "SessionToken": "t",
                "Expiration": "2999-01-01T00:00:00Z",
            },
            "AssumedRoleUser": {"Arn": "arn:aws:sts::123456789012:assumed-role/r/x"},
        }
        monkeypatch.setattr(
            "botocore.credentials.AssumeRoleCredentialFetcher._create_client", lambda self: sts
        )
        ctx = ScanContext(profile="mfa", region="eu-west-1")
        clients = [ctx.ec2(), ctx.cost_explorer(), ctx.s3()]
        prompter.assert_not_called()
        threads = [threading.Thread(target=lambda c=c: access_key(c)) for c in clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert [access_key(c) for c in clients] == ["assumed"] * 3
        prompter.assert_called_once_with("Enter MFA code for arn:aws:iam::123456789012:mfa/me: ")
        assert sts.assume_role.call_count == 1
        assert sts.assume_role.call_args.kwargs["TokenCode"] == "123456"


class TestMfaPrompt:
    PROMPT = "Enter MFA code for arn:aws:iam::123456789012:mfa/me: "

    def test_prompts_on_stderr_and_reads_the_code(self, monkeypatch, capsys):
        stdin = io.StringIO(" 123456 \n")
        stdin.isatty = lambda: True  # type: ignore[method-assign]
        monkeypatch.setattr("sys.stdin", stdin)
        assert prompt_for_mfa_code(self.PROMPT) == "123456"
        out = capsys.readouterr()
        assert out.err == self.PROMPT
        assert out.out == ""

    def test_refuses_without_a_terminal(self, monkeypatch):
        monkeypatch.setattr("sys.stdin", io.StringIO("123456\n"))
        with pytest.raises(RuntimeError, match=r"requires MFA \(arn:aws:iam::123456789012:mfa/me\)"):
            prompt_for_mfa_code(self.PROMPT)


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


def test_mfa_prompt_without_stdin_raises_a_clear_error(monkeypatch):
    import sys

    import pytest

    from aws_finops_agent.aws.context import prompt_for_mfa_code

    monkeypatch.setattr(sys, "stdin", None)
    with pytest.raises(RuntimeError, match="not a terminal"):
        prompt_for_mfa_code("Enter MFA code for arn:aws:iam::1:mfa/me: ")
