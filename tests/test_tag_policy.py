import json

import pytest

from aws_finops_agent import cli
from aws_finops_agent.policy import TagPolicy, load_policy


def write(path, value) -> None:
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")


class TestLoadPolicy:
    def test_no_config_is_an_empty_policy_without_warnings(self, tmp_path):
        policy, warnings = load_policy(env={}, cwd=tmp_path)
        assert policy == TagPolicy()
        assert not policy.checks_tags and not policy.checks_environment
        assert warnings == []

    def test_env_lists_are_trimmed_deduped_and_empties_dropped(self, tmp_path):
        policy, warnings = load_policy(
            env={"FINOPS_REQUIRED_TAGS": " Owner, CostCenter,,Owner ",
                 "FINOPS_NON_PROD_VALUES": "dev,test"},
            cwd=tmp_path,
        )
        assert policy.required_tags == ("Owner", "CostCenter")
        assert policy.non_prod_values == ("dev", "test")
        assert policy.source == "env"
        assert warnings == []

    def test_reads_finops_policy_json_in_the_working_directory(self, tmp_path):
        write(tmp_path / "finops-policy.json", {
            "requiredTags": ["Owner", "CostCenter"], "environmentTag": "Stage",
            "nonProdValues": ["dev", "sandbox"],
        })
        policy, warnings = load_policy(env={}, cwd=tmp_path)
        assert policy == TagPolicy(
            required_tags=("Owner", "CostCenter"), environment_tag="Stage",
            non_prod_values=("dev", "sandbox"), source="finops-policy.json",
        )
        assert warnings == []

    def test_env_overrides_the_file_field_by_field(self, tmp_path):
        write(tmp_path / "finops-policy.json", {
            "requiredTags": ["Owner"], "nonProdValues": ["dev"],
        })
        policy, _ = load_policy(env={"FINOPS_REQUIRED_TAGS": "Team", "FINOPS_ENVIRONMENT_TAG": " "},
                                cwd=tmp_path)
        assert policy.required_tags == ("Team",)
        assert policy.non_prod_values == ("dev",)
        assert policy.environment_tag == "Environment"
        assert policy.source == "finops-policy.json + env"

    def test_reads_an_explicit_file_path(self, tmp_path):
        explicit = tmp_path / "elsewhere" / "policy.json"
        explicit.parent.mkdir()
        write(explicit, {"requiredTags": ["Owner"]})
        write(tmp_path / "finops-policy.json", {"requiredTags": ["Ignored"]})
        policy, warnings = load_policy(env={"FINOPS_POLICY_FILE": str(explicit)}, cwd=tmp_path)
        assert policy.required_tags == ("Owner",)
        assert warnings == []

    @pytest.mark.parametrize("content, reason", [
        ("{not json", "not valid JSON"),
        ({"requiredTags": ["Owner"], "owner": "x"}, "unknown key(s): owner"),
        ({"requiredTags": "Owner"}, "requiredTags must be a list of strings"),
        ({"requiredTags": ["Owner", 3]}, "requiredTags must be a list of strings"),
        ({"requiredTags": ["Owner", "  "]}, "requiredTags has a blank entry"),
        ({"requiredTags": ["Owner", "k" * 129]}, "longer than 128"),
        ({"requiredTags": ["Owner"], "environmentTag": ""}, "environmentTag must be"),
        (["Owner"], "must be a JSON object"),
    ])
    def test_an_invalid_file_is_ignored_entirely_with_a_warning(self, tmp_path, caplog, content, reason):
        write(tmp_path / "finops-policy.json", content)
        policy, warnings = load_policy(env={}, cwd=tmp_path)
        assert policy == TagPolicy()
        assert len(warnings) == 1
        assert warnings[0].startswith(f"Tag policy file {tmp_path / 'finops-policy.json'} ignored: ")
        assert reason in warnings[0]
        assert warnings[0] in caplog.text

    def test_a_missing_explicit_file_is_a_warning(self, tmp_path):
        missing = tmp_path / "nope.json"
        policy, warnings = load_policy(env={"FINOPS_POLICY_FILE": str(missing)}, cwd=tmp_path)
        assert policy == TagPolicy()
        assert warnings == [f"Tag policy file {missing} ignored: file not found"]

    def test_an_invalid_env_var_is_ignored_alone(self, tmp_path):
        policy, warnings = load_policy(
            env={"FINOPS_REQUIRED_TAGS": "Owner," + "k" * 129, "FINOPS_NON_PROD_VALUES": "dev"},
            cwd=tmp_path,
        )
        assert policy.required_tags == ()
        assert policy.non_prod_values == ("dev",)
        assert len(warnings) == 1
        assert warnings[0].startswith("Tag policy setting FINOPS_REQUIRED_TAGS ignored: ")

    def test_an_env_list_of_only_blanks_keeps_the_file_value(self, tmp_path):
        write(tmp_path / "finops-policy.json", {"requiredTags": ["Owner"]})
        policy, warnings = load_policy(env={"FINOPS_REQUIRED_TAGS": ",  ,"}, cwd=tmp_path)
        assert policy.required_tags == ("Owner",)
        assert warnings == [
            "Tag policy setting FINOPS_REQUIRED_TAGS ignored: FINOPS_REQUIRED_TAGS has no entries"
        ]

    def test_a_policy_file_in_a_parent_directory_is_not_read(self, tmp_path):
        write(tmp_path / "finops-policy.json", {"requiredTags": ["Owner"]})
        child = tmp_path / "child"
        child.mkdir()
        assert load_policy(env={}, cwd=child) == (TagPolicy(), [])


class TestTagPolicy:
    def test_missing_lists_absent_and_blank_keys_in_policy_order(self):
        policy = TagPolicy(required_tags=("Owner", "CostCenter", "Team"))
        assert policy.missing({"Team": "a", "CostCenter": "  "}) == ["Owner", "CostCenter"]
        assert policy.missing({"Owner": "a", "CostCenter": "b", "Team": "c"}) == []
        assert policy.missing(None) == []

    def test_non_prod_matches_case_and_whitespace_insensitively(self):
        policy = TagPolicy(non_prod_values=("dev", "Test"))
        assert policy.non_prod({"Environment": " DEV "}) == " DEV "
        assert policy.non_prod({"Environment": "test"}) == "test"
        assert policy.non_prod({"Environment": "prod"}) is None
        assert policy.non_prod({}) is None
        assert policy.non_prod(None) is None


class TestCliPolicy:
    def test_policy_line_names_source_and_checks(self):
        policy = TagPolicy(
            required_tags=("Owner", "CostCenter"), non_prod_values=("dev", "test"),
            source="finops-policy.json + env",
        )
        assert cli.policy_line(policy) == (
            "Tag policy (finops-policy.json + env): required Owner, CostCenter"
            " · non-prod Environment=dev,test"
        )
