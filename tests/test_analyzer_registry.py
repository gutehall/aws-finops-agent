import importlib
import importlib.util
import logging
import threading
import time

import pytest
from botocore.exceptions import ClientError

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import current_scan_context
from aws_finops_agent.scan import warnings_from
from aws_finops_agent.models import (
    ActiveService,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.service_mappings import get_service_mapping, has_analyzer_for_service
from aws_finops_agent.services import analyzer_registry
from aws_finops_agent.services.analyzer_registry import (
    ANALYZERS_PACKAGE,
    BUILT_IN_ANALYZERS,
    AnalyzerCatalog,
    AnalyzerEntry,
    AnalyzerRegistry,
    EcsAnalyzer,
    assemble_findings,
    run_pool,
)

EC2 = "Amazon Elastic Compute Cloud - Compute"
S3 = "Amazon Simple Storage Service"
SQS = "Amazon Simple Queue Service"
EFS = "Amazon Elastic File System"
FSX = "Amazon FSx"
CLOUDFRONT = "Amazon CloudFront"
ELASTICACHE = "Amazon ElastiCache"

DENIED = "User is not authorized to perform: elasticache:DescribeCacheClusters"


def service(name, monthly_cost):
    return ActiveService(
        service_name=name, aws_service_code="", monthly_cost=monthly_cost, usage_quantity=0,
        currency="USD", has_analyzer=True,
    )


def result(name, **update):
    return ServiceAnalysisResult(
        service_name=name, analyzed=True, resource_count=0, total_monthly_cost=0,
        recommendations=[], waste_detected=[], metrics=ServiceMetrics(), analysis_time=0,
    ).model_copy(update=update)


class FakeAnalyzer:
    def __init__(self, name, analyze):
        self.service_name = name
        self.version = "test"
        self.enabled = True
        self.priority = 1
        self._analyze = analyze

    def analyze(self, ctx=None):
        return self._analyze()

    def detect_waste(self):
        return []

    def get_right_sizing_recommendations(self):
        return []


def fake_catalog(analyze=None, scopes=None):
    """The built-in service -> analyzer wiring with every loader replaced by a fake."""
    analyze = analyze or (lambda id: result(id))
    scopes = scopes or {}
    loads = []
    analyzers = {}
    for id, entry in BUILT_IN_ANALYZERS.analyzers.items():

        def load(id=id):
            loads.append(id)
            return FakeAnalyzer(id, lambda: analyze(id))

        analyzers[id] = AnalyzerEntry(scope=scopes.get(id, entry.scope), load=load)
    catalog = AnalyzerCatalog(
        analyzers=analyzers, services=BUILT_IN_ANALYZERS.services, also=BUILT_IN_ANALYZERS.also
    )
    return catalog, loads


@pytest.fixture
def ctx(aws_env):
    return ScanContext(region="eu-west-1")


def denied(operation="DescribeCacheClusters"):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": DENIED}}, operation)


# The TypeScript BUILT_IN_ANALYZERS table: id -> (scope, embedded pricing).
EXPECTED = {
    "ec2": ("regional", False), "s3": ("global", False), "ebs": ("regional", True),
    "rds": ("regional", False), "ecs": ("regional", False), "fargate": ("regional", False),
    "lambda": ("regional", True), "apigateway": ("regional", False),
    "messaging": ("regional", False), "workflow": ("regional", True), "eks": ("regional", False),
    "cloudfront": ("global", True), "redshift": ("regional", False), "ecr": ("regional", True),
    "sagemaker": ("regional", False), "elasticache": ("regional", False),
    "elb": ("regional", True), "natgateway": ("regional", True), "vpc": ("regional", False),
    "storage": ("regional", False), "database": ("regional", True),
    "opensearch": ("regional", False), "route53": ("global", True),
    "directconnect": ("regional", True), "networking": ("regional", True),
    "analytics": ("regional", True), "cloudwatch": ("regional", True),
    "backup": ("regional", True), "msk": ("regional", True), "mq": ("regional", True),
    "cloudtrail": ("regional", True), "documentdb": ("regional", True),
    "bedrock": ("regional", True), "waf": ("regional", True), "config": ("regional", True),
    "guardduty": ("regional", True), "macie": ("regional", True),
    "securityhub": ("regional", True),
    "codebuild": ("regional", True), "connect": ("regional", True),
    "workspaces": ("regional", True), "kms": ("regional", True), "inspector": ("regional", True),
    "timestream": ("regional", True), "xray": ("regional", True), "transfer": ("regional", True),
    "outposts": ("regional", True), "amazonq": ("regional", True), "support": ("global", False),
}

CLASS_ANALYZERS = {
    "ec2": ("ec2_analyzer", "EC2Analyzer"), "s3": ("s3_analyzer", "S3Analyzer"),
    "ebs": ("ebs_analyzer", "EBSAnalyzer"), "cloudfront": ("cloudfront_analyzer", "CloudFrontAnalyzer"),
    "sagemaker": ("sagemaker_analyzer", "SageMakerAnalyzer"),
    "elasticache": ("elasticache_analyzer", "ElastiCacheAnalyzer"),
    "natgateway": ("nat_gateway_analyzer", "NatGatewayAnalyzer"),
    "opensearch": ("opensearch_analyzer", "OpenSearchAnalyzer"),
}

# Function analyzers that are ported; the registry must load each of them.
PORTED_FUNCTION_ANALYZERS = {
    "lambda", "fargate", "eks", "rds", "database", "redshift", "documentdb", "timestream",
    "apigateway", "vpc", "elb", "route53", "directconnect", "networking", "messaging",
    "workflow", "msk", "mq", "ecr", "storage", "backup", "analytics", "cloudwatch",
    "cloudtrail", "guardduty", "macie", "config", "inspector", "kms", "waf", "xray", "bedrock",
    "codebuild", "connect", "workspaces", "transfer", "outposts", "amazonq", "support",
    "securityhub",
}


class TestCatalog:
    def test_keeps_every_id_scope_and_embedded_pricing_flag(self):
        actual = {
            id: (entry.scope, entry.pricing == "embedded")
            for id, entry in BUILT_IN_ANALYZERS.analyzers.items()
        }
        assert actual == EXPECTED
        for entry in BUILT_IN_ANALYZERS.analyzers.values():
            assert entry.pricing in (None, "embedded")

    def test_does_not_wire_dynamodb_secrets_manager_athena_or_sns(self):
        for name in ["DynamoDB", "Secrets Manager", "Athena", "SNS"]:
            assert name not in BUILT_IN_ANALYZERS.services
        for id in BUILT_IN_ANALYZERS.services.values():
            assert id in BUILT_IN_ANALYZERS.analyzers

    def test_names_the_module_and_attribute_each_entry_loads(self):
        for id, entry in BUILT_IN_ANALYZERS.analyzers.items():
            assert entry.module and entry.module.endswith("_analyzer"), id
            assert entry.attribute, id
            if id == "ecs":
                assert entry.kind == "ecs"
                assert (entry.module, entry.attribute) == (
                    "ecs_comprehensive_analyzer", "ECSComprehensiveAnalyzer",
                )
            elif id in CLASS_ANALYZERS:
                assert entry.kind == "class"
                assert (entry.module, entry.attribute) == CLASS_ANALYZERS[id]
            else:
                assert entry.kind == "function", id
                assert entry.attribute.startswith("analyze_"), id

    def test_ecs_does_not_go_through_the_function_adapter(self, monkeypatch):
        ecs_result = type("ECSResult", (), {})()
        ecs_result.recommendations = [
            RightSizingRecommendation(
                resource_id="svc", resource_type="ECS Service", current_configuration="a",
                recommended_configuration="b", estimated_monthly_savings=7, confidence="high",
                reasoning="",
            )
        ]
        ecs_result.waste_detected = []
        ecs_result.total_monthly_cost = 12.5
        ecs_result.services = [object(), object()]

        class ECSComprehensiveAnalyzer:
            def analyze(self):
                return ecs_result

        real_import = analyzer_registry._import
        monkeypatch.setattr(
            analyzer_registry, "_import",
            lambda module, attr: ECSComprehensiveAnalyzer if module == "ecs_comprehensive_analyzer"
            else real_import(module, attr),
        )
        analyzer = BUILT_IN_ANALYZERS.analyzers["ecs"].load()
        assert isinstance(analyzer, EcsAnalyzer)
        out = analyzer.analyze()
        assert (out.service_name, out.resource_count, out.total_monthly_cost) == ("ECS", 2, 12.5)
        assert [r.resource_id for r in out.recommendations] == ["svc"]

    def test_builds_every_built_in_analyzer_without_a_scan_in_progress(self):
        built = []
        for id, entry in BUILT_IN_ANALYZERS.analyzers.items():
            assert importlib.util.find_spec(f"{ANALYZERS_PACKAGE}.{entry.module}"), id
            assert entry.load().enabled is True, id
            built.append(id)
        # Every catalog entry is ported: the class analyzers, ECS and the function analyzers.
        assert set(built) == set(BUILT_IN_ANALYZERS.analyzers)
        assert set(CLASS_ANALYZERS) | {"ecs"} | PORTED_FUNCTION_ANALYZERS == set(built)


class TestRegistration:
    def test_loads_analyzers_only_for_mapped_services_with_a_wired_analyzer(self):
        catalog, loads = fake_catalog()
        registry = AnalyzerRegistry(catalog=catalog)
        dropped = [
            "Amazon DynamoDB", "AWS Secrets Manager", "Amazon Athena",
            "Amazon Simple Notification Service",
        ]
        registry.register_analyzers_for_services([EC2, *dropped, "Some Unmapped Service", "Tax"])
        assert loads == ["ec2"]
        assert registry.has_analyzer(EC2)
        for name in dropped:
            assert not registry.has_analyzer(name)

    def test_loads_one_analyzer_for_services_that_share_it(self):
        catalog, loads = fake_catalog()
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([EFS, FSX])
        assert loads == ["storage"]

    def test_reports_services_without_an_analyzer_as_not_analyzed(self, ctx):
        registry = AnalyzerRegistry(catalog=fake_catalog()[0])
        out = registry.analyze_service(ctx, service("Amazon DynamoDB", 5))
        assert (out.analyzed, out.error) == (False, "No analyzer available for this service")

    def test_a_missing_analyzer_module_becomes_a_failed_result(self, ctx, caplog):
        catalog, _ = fake_catalog()

        def missing():
            return importlib.import_module(f"{ANALYZERS_PACKAGE}.no_such_analyzer").X()

        analyzers = dict(catalog.analyzers)
        analyzers["ec2"] = AnalyzerEntry(scope="regional", load=missing)
        registry = AnalyzerRegistry(catalog=AnalyzerCatalog(analyzers, catalog.services))
        with caplog.at_level(logging.WARNING, logger="aws_finops_agent"):
            registry.register_analyzers_for_services([EC2, S3])
        assert "Failed to register analyzer ec2" in caplog.text
        assert not registry.has_analyzer(EC2)

        results = registry.analyze_all_services(ctx, [service(EC2, 9), service(S3, 1)])
        assert [(r.service_name, r.analyzed) for r in results] == [(EC2, False), ("s3", True)]
        assert results[0].error == (
            "Analyzer failed to load: No module named "
            "'aws_finops_agent.analyzers.no_such_analyzer'"
        )
        assert results[0].total_monthly_cost == 9
        # It keeps its scope: a global pass leaves it out.
        assert registry.analyze_all_services(ctx, [service(EC2, 9)], scope="global") == []

    def test_register_adds_a_built_analyzer(self, ctx):
        registry = AnalyzerRegistry(catalog=fake_catalog()[0])
        registry.register("ec2", FakeAnalyzer("mine", lambda: result("mine")))
        assert registry.get_analyzer(EC2).id == "ec2"
        assert registry.analyze_service(ctx, service(EC2, 1)).service_name == "mine"
        assert [r.id for r in registry.get_all_analyzers()] == ["ec2"]

    def test_disabled_analyzer_is_not_run(self, ctx):
        registry = AnalyzerRegistry(catalog=fake_catalog()[0])
        analyzer = FakeAnalyzer("ec2", lambda: pytest.fail("ran"))
        analyzer.enabled = False
        registry.register("ec2", analyzer)
        out = registry.analyze_service(ctx, service(EC2, 1))
        assert (out.analyzed, out.error) == (False, "Analyzer is disabled")


class TestAnalyzeAllServices:
    def test_starts_the_highest_spend_first_and_runs_a_shared_analyzer_once(self, ctx):
        started = []

        def analyze(id):
            started.append(id)
            return result(id)

        catalog, _ = fake_catalog(analyze)
        registry = AnalyzerRegistry(catalog=catalog)
        services = [service(S3, 10), service(EFS, 5), service(EC2, 300), service(SQS, 40),
                    service(FSX, 50)]
        registry.register_analyzers_for_services([s.service_name for s in services])
        results = registry.analyze_all_services(ctx, services, concurrency=1)
        assert started == ["ec2", "storage", "messaging", "s3"]
        # Each result names the billed services it covers; a shared analyzer covers both.
        assert [r.billed_services for r in results] == [[EC2], [FSX, EFS], [SQS], [S3]]

    def test_ec2_other_runs_the_nat_and_ebs_analyzers(self, ctx):
        catalog, loads = fake_catalog()
        registry = AnalyzerRegistry(catalog=catalog)
        services = [service("EC2 - Other", 100), service("Amazon Elastic Block Store", 5)]
        registry.register_analyzers_for_services([s.service_name for s in services])
        assert loads == ["natgateway", "ebs"]
        results = registry.analyze_all_services(ctx, services)
        # One result per analyzer; EBS runs once although both billed names map to it.
        assert [(r.service_name, r.billed_services) for r in results] == [
            ("natgateway", ["EC2 - Other"]),
            ("ebs", ["EC2 - Other", "Amazon Elastic Block Store"]),
        ]

    def test_never_has_more_than_concurrency_analyzers_in_flight(self, ctx):
        lock = threading.Lock()
        state = {"in_flight": 0, "peak": 0}

        def analyze(id):
            with lock:
                state["in_flight"] += 1
                state["peak"] = max(state["peak"], state["in_flight"])
            time.sleep(0.05)
            with lock:
                state["in_flight"] -= 1
            return result(id)

        catalog, _ = fake_catalog(analyze)
        registry = AnalyzerRegistry(catalog=catalog)
        names = [EC2, S3, SQS, EFS, CLOUDFRONT, "Amazon Relational Database Service",
                 "AWS Lambda", "Amazon Redshift"]
        services = [service(name, 100 - i) for i, name in enumerate(names)]
        registry.register_analyzers_for_services(names)
        results = registry.analyze_all_services(ctx, services, concurrency=3)
        assert len(results) == len(names)
        assert state["peak"] == 3

    def test_runs_analyzers_inside_the_scan_context_and_keeps_going_after_a_failure(
        self, aws_env, caplog
    ):
        seen = []

        def analyze(id):
            if id == "s3":
                raise RuntimeError("boom")
            seen.append((current_scan_context().region, threading.current_thread().name))
            return result(id)

        catalog, _ = fake_catalog(analyze)
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([EC2, S3])
        ctx = ScanContext(region="eu-north-1")
        with caplog.at_level(logging.ERROR, logger="aws_finops_agent"):
            results = registry.analyze_all_services(ctx, [service(EC2, 2), service(S3, 1)])

        assert [region for region, _ in seen] == ["eu-north-1"]
        assert seen[0][1] != threading.current_thread().name  # ran on a worker thread
        assert [(r.service_name, r.analyzed, r.error) for r in results] == [
            ("ec2", True, None),
            (S3, False, "boom"),
        ]
        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1
        assert errors[0].getMessage() == f"Error analyzing {S3}"

    def test_a_denied_call_becomes_a_warning_and_the_others_continue(self, ctx):
        def analyze(id):
            if id == "elasticache":
                raise denied()
            return result(id)

        catalog, _ = fake_catalog(analyze)
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([ELASTICACHE, EC2])
        results = registry.analyze_all_services(
            ctx, [service(ELASTICACHE, 5), service(EC2, 1)], concurrency=2
        )
        assert [(r.service_name, r.analyzed, r.error) for r in results] == [
            (ELASTICACHE, False, DENIED),
            ("ec2", True, None),
        ]
        regional = [r.model_copy(update={"region": "eu-north-1"}) for r in results]
        assert warnings_from(regional) == [
            f"Access denied for {ELASTICACHE} in eu-north-1: {DENIED}"
        ]

    def test_calls_on_analyzer_around_each_run(self, ctx):
        events = []
        catalog, _ = fake_catalog()
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([EC2])

        def on_analyzer(name):
            events.append(("start", name))
            return lambda: events.append(("end", name))

        registry.analyze_all_services(ctx, [service(EC2, 1)], on_analyzer=on_analyzer)
        assert events == [("start", EC2), ("end", EC2)]

    def test_scope_limits_the_run(self, ctx):
        catalog, _ = fake_catalog()
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([EC2, S3])
        services = [service(EC2, 2), service(S3, 1)]
        assert [r.service_name for r in registry.analyze_all_services(ctx, services, scope="global")] == ["s3"]
        assert [r.service_name for r in registry.analyze_all_services(ctx, services, scope="regional")] == ["ec2"]


class TestRunPool:
    def test_keeps_result_order(self):
        calls = []

        def task(n):
            calls.append(n)
            time.sleep((5 - n) / 1000)
            return n * 2

        assert run_pool([1, 2, 3, 4], 2, task) == [2, 4, 6, 8]
        assert sorted(calls) == [1, 2, 3, 4]

    def test_empty(self):
        assert run_pool([], 3, lambda n: n) == []


def rec(resource_id, savings, price_source=None, evidence=None):
    return RightSizingRecommendation(
        resource_id=resource_id, resource_type="x", current_configuration="",
        recommended_configuration="", estimated_monthly_savings=savings, confidence="medium",
        reasoning="", price_source=price_source, evidence=evidence,
    )


def waste(resource_id, cost, evidence=None):
    return WasteDetectionResult(
        resource_id=resource_id, resource_type="x", waste_type="idle", severity="low",
        estimated_monthly_cost=cost, description="", recommendation="", auto_remediable=False,
        evidence=evidence,
    )


class TestAssembleFindings:
    def test_omits_recommendations_without_savings_and_keeps_waste_findings(self):
        out = assemble_findings(
            result(
                "svc",
                recommendations=[rec("saves", 5, "price-list"), rec("unpriced", 0, "legacy-table"),
                                 rec("costs-more", -3)],
                waste_detected=[waste("unpriced", 0)],
            )
        )
        assert [(r.resource_id, r.price_source) for r in out.recommendations] == [
            ("saves", "price-list")
        ]
        assert [(w.resource_id, w.estimated_monthly_cost, w.price_source)
                for w in out.waste_detected] == [("unpriced", 0, None)]

    def test_marks_priced_findings_of_embedded_pricing_analyzers_as_legacy_table(self):
        out = assemble_findings(
            result("svc", recommendations=[rec("r", 5)], waste_detected=[waste("w", 2)]),
            "embedded",
        )
        assert out.recommendations[0].price_source == "legacy-table"
        assert out.waste_detected[0].price_source == "legacy-table"

    def test_grades_embedded_findings_as_rate(self):
        out = assemble_findings(
            result("svc", recommendations=[rec("r", 5)], waste_detected=[waste("w", 2)]),
            "embedded",
        )
        assert out.recommendations[0].evidence == "rate"
        assert out.waste_detected[0].evidence == "rate"

    def test_grades_price_list_findings_as_priced(self):
        out = assemble_findings(result("svc", recommendations=[rec("r", 5, "price-list")]))
        assert out.recommendations[0].evidence == "priced"

    def test_keeps_an_explicit_share_grade(self):
        out = assemble_findings(
            result(
                "svc",
                recommendations=[rec("r", 5, "price-list", evidence="share")],
                waste_detected=[waste("w", 2, evidence="share")],
            ),
            "embedded",
        )
        assert out.recommendations[0].evidence == "share"
        assert out.waste_detected[0].evidence == "share"

    def test_a_zero_amount_gains_no_grade_and_no_source_leaves_it_ungraded(self):
        out = assemble_findings(
            result("svc", recommendations=[rec("r", 5)], waste_detected=[waste("w", 0)]),
            "embedded",
        )
        assert out.waste_detected[0].evidence is None
        out = assemble_findings(result("svc", recommendations=[rec("r", 5)]))
        assert out.recommendations[0].evidence is None

    def test_is_applied_to_every_analyzer_result(self, ctx):
        catalog, _ = fake_catalog(
            lambda id: result(id, recommendations=[rec("zero", 0), rec("five", 5)])
        )
        registry = AnalyzerRegistry(catalog=catalog)
        registry.register_analyzers_for_services([EC2])
        out = registry.analyze_service(ctx, service(EC2, 1))
        assert [r.resource_id for r in out.recommendations] == ["five"]


class TestCostExplorerServiceNames:
    @pytest.mark.parametrize(
        "name",
        [
            "EC2 - Other", "Amazon Elastic Load Balancing", "AmazonCloudWatch",
            "Amazon EC2 Container Registry (ECR)",
            "Claude Sonnet 4.5 (Amazon Bedrock Edition)",
        ],
    )
    def test_maps_the_name_to_an_analyzer(self, name):
        assert has_analyzer_for_service(name) is True
        mapping = get_service_mapping(name)
        assert mapping is not None
        assert mapping.friendly_name in BUILT_IN_ANALYZERS.services
        assert mapping.cost_explorer_name == name
