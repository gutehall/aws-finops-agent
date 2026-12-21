import pytest
from botocore.stub import Stubber

from aws_finops_agent.analyzers.ec2_analyzer import EC2Analyzer
from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.identity import (
    GLOBAL,
    IdentityIndex,
    ResourceIdentity,
    identity_index,
    is_excluded,
    join_identity,
    record_identity,
    tag_map,
)
from aws_finops_agent.models import (
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.scan import warnings_from
from aws_finops_agent.services.aws_pricing_service import clear_price_cache

pytestmark = pytest.mark.usefixtures("aws_env")


def waste(resource_id: str, region: str | None = None) -> WasteDetectionResult:
    return WasteDetectionResult(
        resource_id=resource_id,
        resource_type="x",
        waste_type="idle",
        severity="low",
        estimated_monthly_cost=1,
        description="",
        recommendation="",
        auto_remediable=False,
        region=region,
    )


def result(
    service_name: str, findings: list[WasteDetectionResult], region: str | None = None
) -> ServiceAnalysisResult:
    return ServiceAnalysisResult(
        service_name=service_name,
        analyzed=True,
        resource_count=len(findings),
        total_monthly_cost=0,
        recommendations=[],
        waste_detected=findings,
        metrics=ServiceMetrics(),
        analysis_time=0,
        region=region,
    )


class TestIdentityIndexRecord:
    def test_names_from_the_name_tag_else_the_name_attribute_else_not_at_all(self):
        index = IdentityIndex()
        assert index.record("eu-west-1", id="a", tags=[{"Key": "Name", "Value": "web"}], name="attr").name == "web"
        assert index.record("eu-west-1", id="b", tags=[{"Key": "env", "Value": "prod"}], name="attr").name == "attr"
        assert index.record("eu-west-1", id="c", tags=[]).name is None

    def test_keeps_no_tags_apart_from_unknown_tags(self):
        index = IdentityIndex()
        assert index.record("eu-west-1", id="none", tags=[]).tags == {}
        assert index.record("eu-west-1", id="unknown").tags is None
        assert tag_map(None) is None
        assert tag_map({}) == {}
        assert tag_map([{"key": "team", "value": "a"}]) == {"team": "a"}

    def test_does_not_forget_known_tags_when_recorded_again_without_them(self):
        index = IdentityIndex()
        index.record("eu-west-1", id="a", tags=[{"Key": "Name", "Value": "web"}])
        assert index.record("eu-west-1", id="a") == ResourceIdentity(
            id="a", region="eu-west-1", name="web", tags={"Name": "web"}
        )


class TestIsExcluded:
    def test_matches_only_cost_optimization_disabled(self):
        assert is_excluded({"CostOptimization": "disabled"}) is True
        assert is_excluded({"CostOptimization": "enabled"}) is False
        assert is_excluded(None) is False


class TestRecordedRegion:
    def test_ec2_analyzer_records_the_region_from_the_availability_zone(self):
        clear_price_cache()
        ctx = ScanContext(region="eu-west-1")
        instances = [
            {"InstanceId": "i-tagged", "InstanceType": "t3.micro",
             "Placement": {"AvailabilityZone": "eu-north-1a"},
             "Tags": [{"Key": "Name", "Value": "api"}]},
            {"InstanceId": "i-bare", "InstanceType": "t3.micro",
             "Placement": {"AvailabilityZone": "eu-north-1b"}},
        ]
        with (
            Stubber(ctx.regional_client("ec2")) as ec2,
            Stubber(ctx.regional_client("cloudwatch")) as cloudwatch,
            Stubber(ctx.pricing()) as pricing,
            scan_scope(ctx),
        ):
            ec2.add_response("describe_instances", {"Reservations": [{"Instances": instances}]})
            for _ in range(4):
                cloudwatch.add_response("get_metric_statistics", {"Datapoints": []})
            pricing.add_client_error("get_products", "AccessDeniedException", "offline")
            EC2Analyzer().analyze()
        clear_price_cache()

        index = identity_index(ctx)
        assert index.get("eu-north-1", "i-tagged") == ResourceIdentity(
            id="i-tagged", region="eu-north-1", name="api", tags={"Name": "api"}
        )
        assert index.get("eu-north-1", "i-bare") == ResourceIdentity(
            id="i-bare", region="eu-north-1", tags={}
        )
        assert index.get("eu-west-1", "i-tagged") is None

        [joined] = join_identity(
            ctx,
            [
                ServiceAnalysisResult(
                    service_name="EC2",
                    analyzed=True,
                    resource_count=1,
                    total_monthly_cost=0,
                    metrics=ServiceMetrics(),
                    analysis_time=0,
                    region="eu-north-1",
                    recommendations=[
                        RightSizingRecommendation(
                            resource_id="i-tagged",
                            resource_type="EC2 Instance",
                            current_configuration="t3.micro",
                            recommended_configuration="t3.nano",
                            estimated_monthly_savings=3,
                            confidence="high",
                            reasoning="idle",
                            region="eu-north-1",
                        )
                    ],
                    waste_detected=[],
                )
            ],
        )
        rec = joined.recommendations[0]
        assert (rec.resource_id, rec.name, rec.tags, rec.region) == (
            "i-tagged",
            "api",
            {"Name": "api"},
            "eu-north-1",
        )

    def test_record_identity_does_nothing_outside_a_scan_or_without_an_id(self):
        ctx = ScanContext(region="eu-west-1")
        record_identity(id="outside", tags=[])
        with scan_scope(ctx):
            record_identity(id=None, tags=[])
            record_identity(id="", tags=[])
        assert identity_index(ctx).size == 0


class TestJoinIdentity:
    def test_joins_by_id_and_region_so_one_id_in_two_regions_stays_two_findings(self):
        ctx = ScanContext(region="eu-west-1")
        with scan_scope(ctx):
            record_identity(id="vol-1", tags=[{"Key": "Name", "Value": "west"}])
            record_identity(id="vol-1", tags=[{"Key": "Name", "Value": "north"}], region="eu-north-1")

        joined = join_identity(
            ctx,
            [
                result("EBS", [waste("vol-1", "eu-west-1")], "eu-west-1"),
                result("EBS", [waste("vol-1", "eu-north-1")], "eu-north-1"),
            ],
        )
        assert [(w.region, w.name) for r in joined for w in r.waste_detected] == [
            ("eu-west-1", "west"),
            ("eu-north-1", "north"),
        ]

    def test_gives_global_findings_the_recorded_region_when_known(self):
        ctx = ScanContext(region="eu-west-1")
        with scan_scope(ctx):
            record_identity(id="dist-1", tags=[], region=GLOBAL)
            record_identity(id="bucket-1", tags=[], region="eu-central-1")
        [joined] = join_identity(ctx, [result("Other", [waste("dist-1"), waste("bucket-1")])])
        assert [(w.resource_id, w.region, w.tags) for w in joined.waste_detected] == [
            ("dist-1", None, {}),
            ("bucket-1", "eu-central-1", {}),
        ]

    def test_drops_resources_tagged_cost_optimization_disabled_even_when_emitted(self):
        ctx = ScanContext(region="eu-west-1")
        with scan_scope(ctx):
            record_identity(id="keep", tags=[{"Key": "CostOptimization", "Value": "enabled"}])
            record_identity(
                id="skip-a",
                tags=[{"Key": "Team", "Value": "data"}, {"Key": "CostOptimization", "Value": "disabled"}],
            )
            record_identity(id="skip-b", tags=[{"Key": "CostOptimization", "Value": "disabled"}])
        [joined] = join_identity(
            ctx, [result("EBS", [waste("keep"), waste("skip-a"), waste("skip-b")], "eu-west-1")]
        )
        assert [w.resource_id for w in joined.waste_detected] == ["keep"]

    def test_fills_misses_from_one_get_resources_pagination_per_service_and_region(self):
        ctx = ScanContext(region="eu-west-1")
        west_client = ctx.global_client("resourcegroupstaggingapi", "eu-west-1")
        north_client = ctx.global_client("resourcegroupstaggingapi", "eu-north-1")
        with Stubber(west_client) as west, Stubber(north_client) as north:
            west.add_response(
                "get_resources",
                {
                    "PaginationToken": "p2",
                    "ResourceTagMappingList": [
                        {
                            "ResourceARN": "arn:aws:elasticache:eu-west-1:1:cluster:c10",
                            "Tags": [{"Key": "Name", "Value": "wrong"}],
                        },
                        {
                            "ResourceARN": "arn:aws:elasticache:eu-west-1:1:cluster:c2",
                            "Tags": [{"Key": "CostOptimization", "Value": "disabled"}],
                        },
                    ],
                },
                {"ResourceTypeFilters": ["elasticache"]},
            )
            west.add_response(
                "get_resources",
                {
                    "ResourceTagMappingList": [
                        {
                            "ResourceARN": "arn:aws:elasticache:eu-west-1:1:cluster:c1",
                            "Tags": [{"Key": "Name", "Value": "cache"}],
                        }
                    ]
                },
                {"ResourceTypeFilters": ["elasticache"], "PaginationToken": "p2"},
            )
            north.add_response(
                "get_resources",
                {"ResourceTagMappingList": []},
                {"ResourceTypeFilters": ["elasticache"]},
            )

            west_result, north_result = join_identity(
                ctx,
                [
                    result("ElastiCache", [waste("c1"), waste("c2"), waste("c3")], "eu-west-1"),
                    result("ElastiCache", [waste("c1", "eu-north-1")], "eu-north-1"),
                ],
            )
            # One pagination of two pages in eu-west-1, one page in eu-north-1, no more.
            west.assert_no_pending_responses()
            north.assert_no_pending_responses()

        assert [(w.resource_id, w.name, w.tags) for w in west_result.waste_detected] == [
            ("c1", "cache", {"Name": "cache"}),
            ("c3", None, None),
        ]
        assert [(w.resource_id, w.tags) for w in north_result.waste_detected] == [("c1", None)]

    def test_a_failed_get_resources_keeps_the_findings_without_identity(self, caplog):
        ctx = ScanContext(region="eu-west-1")
        with Stubber(ctx.global_client("resourcegroupstaggingapi", "eu-west-1")) as stub:
            stub.add_client_error("get_resources", "AccessDeniedException")
            [joined] = join_identity(ctx, [result("Lambda", [waste("fn")], "eu-west-1")])
        assert [(w.resource_id, w.tags) for w in joined.waste_detected] == [("fn", None)]
        assert "GetResources failed in eu-west-1" in caplog.text
        assert warnings_from([joined]) == [
            "tag:GetResources failed in eu-west-1; exclusion tags may not be applied"
        ]

    def test_denied_get_resources_warns_once_per_region_not_once_per_finding(self):
        ctx = ScanContext(region="eu-west-1")
        west = ctx.global_client("resourcegroupstaggingapi", "eu-west-1")
        north = ctx.global_client("resourcegroupstaggingapi", "eu-north-1")
        with Stubber(west) as west_stub, Stubber(north) as north_stub:
            west_stub.add_client_error("get_resources", "AccessDeniedException")
            west_stub.add_client_error("get_resources", "AccessDeniedException")
            north_stub.add_client_error("get_resources", "AccessDeniedException")
            joined = join_identity(
                ctx,
                [
                    result("Lambda", [waste("fn-1"), waste("fn-2")], "eu-west-1"),
                    result("ElastiCache", [waste("c1")], "eu-west-1"),
                    result("Lambda", [waste("fn-3")], "eu-north-1"),
                ],
            )
        warnings = warnings_from(joined)
        assert warnings == [
            "tag:GetResources failed in eu-west-1; exclusion tags may not be applied",
            "tag:GetResources failed in eu-north-1; exclusion tags may not be applied",
        ]


class TestIdentityIndexRegressions:
    def test_keeps_exclusion_tags_when_a_later_record_sees_no_tags(self):
        index = IdentityIndex()
        index.record("eu-west-1", id="fn-1", tags={"CostOptimization": "disabled"})
        index.record("eu-west-1", id="fn-1", tags={})
        found = index.get("eu-west-1", "fn-1")
        assert found is not None and found.tags == {"CostOptimization": "disabled"}

    def test_does_not_guess_a_region_for_a_global_finding_whose_id_is_in_two_regions(self):
        index = IdentityIndex()
        index.record("eu-west-1", id="shared", tags={"Name": "a"})
        index.record("eu-north-1", id="shared", tags={"Name": "b"})
        assert index.find("shared") is None
        index.record("us-west-2", id="only", tags={})
        found = index.find("only")
        assert found is not None and found.region == "us-west-2"
