"""Analyzer registry: which analyzer covers a billed service, loading it, and running it.

Analyzers are imported only for the billed services whose SERVICE_MAPPINGS entry has
`has_analyzer=True`. Customer plugins are not supported. The analyzer module contract is
in the `aws_finops_agent.analyzers` docstring.
"""

from __future__ import annotations

import contextvars
import importlib
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, TypeVar

from aws_finops_agent.analyzers.function_adapter import error_message
from aws_finops_agent.analyzers.partial_failures import collect_partial_warnings
from aws_finops_agent.aws.scan_scope import with_scan_context
from aws_finops_agent.config import DEFAULT_CONCURRENCY
from aws_finops_agent.models import (
    ActiveService,
    AnalyzerConfig,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.service_mappings import get_service_mapping

if TYPE_CHECKING:
    from aws_finops_agent.analyzers import ServiceAnalyzer
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

AnalyzerScope = Literal["regional", "global"]
PricingMode = Literal["embedded"]
AnalyzerKind = Literal["class", "function", "ecs"]

ANALYZERS_PACKAGE = "aws_finops_agent.analyzers"

T = TypeVar("T")
R = TypeVar("R")
F = TypeVar("F", RightSizingRecommendation, WasteDetectionResult)


@dataclass(frozen=True)
class AnalyzerEntry:
    """How to load one analyzer. Several friendly names may share one entry."""

    # Regional analyzers run once per scanned region; global analyzers run once.
    scope: AnalyzerScope
    load: Callable[[], ServiceAnalyzer]
    # "embedded": the analyzer prices only from its own tables, so its priced findings are
    # "legacy-table". Otherwise findings carry the source they set.
    pricing: PricingMode | None = None
    # What `load` imports, for built-in entries: the module under aws_finops_agent.analyzers,
    # the attribute in it, and whether that is a class, a function, or the ECS analyzer.
    module: str | None = None
    attribute: str | None = None
    kind: AnalyzerKind | None = None


@dataclass(frozen=True)
class AnalyzerCatalog:
    # Analyzer id -> loader.
    analyzers: Mapping[str, AnalyzerEntry]
    # SERVICE_MAPPINGS friendly_name -> analyzer id.
    services: Mapping[str, str]
    # Friendly name -> further analyzer ids that also run for it. "EC2 - Other" bills NAT
    # gateways and EBS volumes, so both analyzers run for it.
    also: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class RegisteredAnalyzer:
    id: str
    scope: AnalyzerScope
    analyzer: ServiceAnalyzer
    pricing: PricingMode | None = None


def _import(module: str, attribute: str) -> Any:
    return getattr(importlib.import_module(f"{ANALYZERS_PACKAGE}.{module}"), attribute)


def _class(module: str, attribute: str) -> Callable[[], ServiceAnalyzer]:
    def load() -> ServiceAnalyzer:
        analyzer: ServiceAnalyzer = _import(module, attribute)()
        return analyzer

    return load


def _function(service_name: str, module: str, attribute: str) -> Callable[[], ServiceAnalyzer]:
    """Wrap a function analyzer in the ServiceAnalyzer interface."""

    def load() -> ServiceAnalyzer:
        from aws_finops_agent.analyzers.function_adapter import FunctionBasedAnalyzerAdapter

        return FunctionBasedAnalyzerAdapter(service_name, _import(module, attribute))

    return load


def _ecs(module: str, attribute: str) -> Callable[[], ServiceAnalyzer]:
    def load() -> ServiceAnalyzer:
        return EcsAnalyzer(_import(module, attribute)())

    return load


def _cls(
    scope: AnalyzerScope, module: str, attribute: str, pricing: PricingMode | None = None
) -> AnalyzerEntry:
    return AnalyzerEntry(scope, _class(module, attribute), pricing, module, attribute, "class")


def _fn(
    scope: AnalyzerScope,
    service_name: str,
    module: str,
    attribute: str,
    pricing: PricingMode | None = None,
) -> AnalyzerEntry:
    load = _function(service_name, module, attribute)
    return AnalyzerEntry(scope, load, pricing, module, attribute, "function")


_E: PricingMode = "embedded"

# Built-in analyzers. Left out on purpose (their mappings stay, but no analyzer is wired):
# DynamoDB and Secrets Manager (the scan does not call those services), Athena and SNS
# (only their calls were dropped from the analytics and messaging analyzers).
BUILT_IN_ANALYZERS = AnalyzerCatalog(
    analyzers={
        "ec2": _cls("regional", "ec2_analyzer", "EC2Analyzer"),
        "s3": _cls("global", "s3_analyzer", "S3Analyzer"),
        "ebs": _cls("regional", "ebs_analyzer", "EBSAnalyzer", _E),
        "rds": _fn("regional", "RDS", "rds_analyzer", "analyze_rds_instances"),
        "ecs": AnalyzerEntry(
            "regional",
            _ecs("ecs_comprehensive_analyzer", "ECSComprehensiveAnalyzer"),
            None,
            "ecs_comprehensive_analyzer",
            "ECSComprehensiveAnalyzer",
            "ecs",
        ),
        "fargate": _fn("regional", "Fargate", "fargate_analyzer", "analyze_fargate_tasks"),
        "lambda": _fn("regional", "Lambda", "lambda_analyzer", "analyze_lambda_functions", _E),
        "apigateway": _fn(
            "regional", "API Gateway", "apigateway_analyzer", "analyze_api_gateways"
        ),
        "messaging": _fn("regional", "SQS", "messaging_analyzer", "analyze_messaging_services"),
        "workflow": _fn(
            "regional", "Workflow", "workflow_analyzer", "analyze_workflow_services", _E
        ),
        "eks": _fn("regional", "EKS", "eks_analyzer", "analyze_eks_clusters"),
        "cloudfront": _cls("global", "cloudfront_analyzer", "CloudFrontAnalyzer", _E),
        "redshift": _fn("regional", "Redshift", "redshift_analyzer", "analyze_redshift_clusters"),
        "ecr": _fn("regional", "ECR", "ecr_analyzer", "analyze_ecr_repositories", _E),
        "sagemaker": _cls("regional", "sagemaker_analyzer", "SageMakerAnalyzer"),
        "elasticache": _cls("regional", "elasticache_analyzer", "ElastiCacheAnalyzer"),
        "elb": _fn("regional", "ELB", "elb_analyzer", "analyze_load_balancers", _E),
        "natgateway": _cls("regional", "nat_gateway_analyzer", "NatGatewayAnalyzer", _E),
        "vpc": _fn("regional", "VPC", "vpc_analyzer", "analyze_vpc"),
        "storage": _fn("regional", "Storage", "storage_analyzer", "analyze_storage_services"),
        "database": _fn(
            "regional", "Database", "database_analyzer", "analyze_database_services", _E
        ),
        "opensearch": _cls("regional", "opensearch_analyzer", "OpenSearchAnalyzer"),
        "route53": _fn("global", "Route 53", "route53_analyzer", "analyze_route53", _E),
        "directconnect": _fn(
            "regional", "Direct Connect", "directconnect_analyzer", "analyze_direct_connect", _E
        ),
        "networking": _fn(
            "regional", "Transit Gateway", "networking_analyzer", "analyze_networking_services",
            _E,
        ),
        "analytics": _fn(
            "regional", "Analytics", "analytics_analyzer", "analyze_analytics_services", _E
        ),
        "cloudwatch": _fn("regional", "CloudWatch", "cloudwatch_analyzer", "analyze_cloudwatch", _E),
        "backup": _fn("regional", "Backup", "backup_analyzer", "analyze_backup_services", _E),
        "msk": _fn("regional", "MSK", "msk_analyzer", "analyze_msk_clusters", _E),
        "mq": _fn("regional", "MQ", "mq_analyzer", "analyze_mq_brokers", _E),
        "cloudtrail": _fn("regional", "CloudTrail", "cloudtrail_analyzer", "analyze_cloudtrail", _E),
        "documentdb": _fn("regional", "DocumentDB", "documentdb_analyzer", "analyze_documentdb", _E),
        "bedrock": _fn("regional", "Bedrock", "bedrock_analyzer", "analyze_bedrock", _E),
        "waf": _fn("regional", "WAF", "waf_analyzer", "analyze_waf", _E),
        "config": _fn("regional", "Config", "config_analyzer", "analyze_config", _E),
        "guardduty": _fn("regional", "GuardDuty", "guardduty_analyzer", "analyze_guardduty", _E),
        "securityhub": _fn(
            "regional", "Security Hub", "securityhub_analyzer", "analyze_securityhub", _E
        ),
        "macie": _fn("regional", "Macie", "macie_analyzer", "analyze_macie", _E),
        "codebuild": _fn("regional", "CodeBuild", "codebuild_analyzer", "analyze_codebuild", _E),
        "connect": _fn("regional", "Connect", "connect_analyzer", "analyze_connect", _E),
        "workspaces": _fn("regional", "WorkSpaces", "workspaces_analyzer", "analyze_workspaces", _E),
        "kms": _fn("regional", "KMS", "kms_analyzer", "analyze_kms", _E),
        "inspector": _fn("regional", "Inspector", "inspector_analyzer", "analyze_inspector", _E),
        "timestream": _fn("regional", "Timestream", "timestream_analyzer", "analyze_timestream", _E),
        "xray": _fn("regional", "X-Ray", "xray_analyzer", "analyze_xray", _E),
        "transfer": _fn("regional", "Transfer", "transfer_analyzer", "analyze_transfer", _E),
        "outposts": _fn("regional", "Outposts", "outposts_analyzer", "analyze_outposts", _E),
        "amazonq": _fn("regional", "Amazon Q", "amazon_q_analyzer", "analyze_amazon_q", _E),
        "support": _fn("global", "Support", "support_analyzer", "analyze_support"),
    },
    services={
        "EC2": "ec2",
        "S3": "s3",
        "EBS": "ebs",
        "RDS": "rds",
        "ECS": "ecs",
        "Fargate": "fargate",
        "Lambda": "lambda",
        "API Gateway": "apigateway",
        "SQS": "messaging",
        "Step Functions": "workflow",
        "EventBridge": "workflow",
        "EKS": "eks",
        "CloudFront": "cloudfront",
        "Redshift": "redshift",
        "ECR": "ecr",
        "SageMaker": "sagemaker",
        "ElastiCache": "elasticache",
        "ELB": "elb",
        "Network Routing": "natgateway",
        "VPC": "vpc",
        "EFS": "storage",
        "FSx": "storage",
        "Glacier": "storage",
        "Aurora": "database",
        "Neptune": "database",
        "OpenSearch": "opensearch",
        "Route 53": "route53",
        "Direct Connect": "directconnect",
        "Transit Gateway": "networking",
        "EMR": "analytics",
        "Glue": "analytics",
        "Kinesis": "analytics",
        "CloudWatch": "cloudwatch",
        "Backup": "backup",
        "MSK": "msk",
        "MQ": "mq",
        "CloudTrail": "cloudtrail",
        "DocumentDB": "documentdb",
        "Bedrock": "bedrock",
        "WAF": "waf",
        "Config": "config",
        "GuardDuty": "guardduty",
        "Security Hub": "securityhub",
        "Macie": "macie",
        "CodeBuild": "codebuild",
        "Connect": "connect",
        "WorkSpaces": "workspaces",
        "KMS": "kms",
        "Inspector": "inspector",
        "Timestream": "timestream",
        "X-Ray": "xray",
        "Transfer": "transfer",
        "Outposts": "outposts",
        "Amazon Q": "amazonq",
        "Support": "support",
    },
    also={"Network Routing": ("ebs",)},
)


class EcsAnalyzer:
    """The comprehensive ECS analyzer, passed through without the function adapter.

    The adapter filters on OptimizationRecommendation.action_type and would drop every ECS
    finding; its right-sizing and waste results are passed through instead.
    """

    def __init__(self, ecs: Any) -> None:
        self._ecs = ecs
        self.service_name = "ECS"
        self.version = "1.0.0"
        self.enabled = True
        self.priority = 5

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        start = time.monotonic()
        with collect_partial_warnings() as partial:
            result = self._ecs.analyze()
        return ServiceAnalysisResult(
            service_name="ECS",
            analyzed=True,
            resource_count=len(result.services),
            total_monthly_cost=result.total_monthly_cost,
            recommendations=result.recommendations,
            waste_detected=result.waste_detected,
            metrics=ServiceMetrics(),
            analysis_time=(time.monotonic() - start) * 1000,
            warnings=list(partial),
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return list(self._ecs.analyze().waste_detected)

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return list(self._ecs.analyze().recommendations)


def _elapsed_ms(start: float) -> float:
    return (time.monotonic() - start) * 1000


@dataclass
class _LoadFailure:
    scope: AnalyzerScope
    message: str


class AnalyzerRegistry:
    """Loads the analyzers for billed services and runs them in the context's region."""

    def __init__(
        self, config: AnalyzerConfig | None = None, catalog: AnalyzerCatalog | None = None
    ) -> None:
        self.config = config if config is not None else AnalyzerConfig()
        # Read at construction, so a test can swap the module attribute.
        self._catalog = catalog if catalog is not None else BUILT_IN_ANALYZERS
        # Analyzer id -> loaded analyzer.
        self._loaded: dict[str, RegisteredAnalyzer] = {}
        # Analyzer id -> why it could not be loaded; its services get a failed result.
        self._failed: dict[str, _LoadFailure] = {}

    def register_analyzers_for_services(self, service_names: Sequence[str]) -> None:
        """Load analyzers for these Cost Explorer services (lazy loading).

        Names without a mapping, with `has_analyzer=False`, or without a wired analyzer are
        skipped. An analyzer that fails to load (a missing module included) is logged, and
        its services get a failed result when analyzed.
        """
        ids: dict[str, None] = {}
        for name in service_names:
            for analyzer_id in self._analyzer_ids_for(name):
                ids[analyzer_id] = None

        for analyzer_id in ids:
            if analyzer_id in self._loaded:
                continue
            entry = self._catalog.analyzers.get(analyzer_id)
            if entry is None:
                logger.warning("No analyzer registered under %s", analyzer_id)
                continue
            try:
                analyzer = entry.load()
            except Exception as error:
                logger.warning("Failed to register analyzer %s", analyzer_id, exc_info=error)
                self._failed[analyzer_id] = _LoadFailure(
                    entry.scope, f"Analyzer failed to load: {error_message(error)}"
                )
                continue
            self._failed.pop(analyzer_id, None)
            self._loaded[analyzer_id] = RegisteredAnalyzer(
                analyzer_id, entry.scope, analyzer, entry.pricing
            )

    def register(
        self, analyzer_id: str, analyzer: ServiceAnalyzer, scope: AnalyzerScope = "regional"
    ) -> None:
        """Register an already-built analyzer under `analyzer_id`, e.g. from a test."""
        if analyzer_id in self._loaded:
            logger.warning("Analyzer %s already registered, overwriting", analyzer_id)
        self._failed.pop(analyzer_id, None)
        self._loaded[analyzer_id] = RegisteredAnalyzer(analyzer_id, scope, analyzer)

    def get_analyzer(self, cost_explorer_name: str) -> RegisteredAnalyzer | None:
        """The registered analyzer for a Cost Explorer service name, if any."""
        analyzer_id = self._analyzer_id_for(cost_explorer_name)
        return self._loaded.get(analyzer_id) if analyzer_id else None

    def has_analyzer(self, cost_explorer_name: str) -> bool:
        return self.get_analyzer(cost_explorer_name) is not None

    def get_all_analyzers(self) -> list[RegisteredAnalyzer]:
        return list(self._loaded.values())

    def _analyzer_id_for(self, cost_explorer_name: str) -> str | None:
        """The service's main analyzer id (the first of _analyzer_ids_for)."""
        ids = self._analyzer_ids_for(cost_explorer_name)
        return ids[0] if ids else None

    def _analyzer_ids_for(self, cost_explorer_name: str) -> tuple[str, ...]:
        """Every analyzer id that runs for a billed service: its main one, then `also`."""
        mapping = get_service_mapping(cost_explorer_name)
        if mapping is None or not mapping.has_analyzer:
            return ()
        main = self._catalog.services.get(mapping.friendly_name)
        if main is None:
            return ()
        return (main, *self._catalog.also.get(mapping.friendly_name, ()))

    def analyze_service(
        self, ctx: ScanContext, service: ActiveService, analyzer_id: str | None = None
    ) -> ServiceAnalysisResult:
        """Analyze one service in the context's active region with its main analyzer, or
        with `analyzer_id`, one of its other analyzers."""

        def failed(error: str, analysis_time: float = 0) -> ServiceAnalysisResult:
            return ServiceAnalysisResult(
                service_name=service.service_name,
                analyzed=False,
                resource_count=0,
                total_monthly_cost=service.monthly_cost,
                recommendations=[],
                waste_detected=[],
                metrics=ServiceMetrics(),
                analysis_time=analysis_time,
                error=error,
            )

        if analyzer_id is None:
            analyzer_id = self._analyzer_id_for(service.service_name)
        registered = self._loaded.get(analyzer_id) if analyzer_id else None
        if registered is None:
            failure = self._failed.get(analyzer_id) if analyzer_id else None
            return failed(failure.message if failure else "No analyzer available for this service")
        if not registered.analyzer.enabled:
            return failed("Analyzer is disabled")

        analyzer = registered.analyzer
        start = time.monotonic()
        try:
            result = with_scan_context(ctx, lambda: analyzer.analyze(ctx))
            return assemble_findings(result, registered.pricing).model_copy(
                update={"analysis_time": _elapsed_ms(start)}
            )
        except Exception as error:
            logger.error("Error analyzing %s", service.service_name, exc_info=error)
            return failed(error_message(error), _elapsed_ms(start))

    def analyze_all_services(
        self,
        ctx: ScanContext,
        services: Sequence[ActiveService],
        *,
        concurrency: int | None = None,
        scope: AnalyzerScope | None = None,
        on_analyzer: Callable[[str], Callable[[], None] | None] | None = None,
    ) -> list[ServiceAnalysisResult]:
        """Analyze services in the context's active region, highest spend first.

        At most `concurrency` analyzers are in flight. Services that share an analyzer run it
        once, at the position of the highest-spending one. A service with several analyzers
        (AnalyzerCatalog.also) gets one result per analyzer. `scope` limits the run to regional
        or global analyzers. `on_analyzer` is called as each analyzer starts; the function it
        returns is called when that analyzer ends.
        """
        limit = max(1, concurrency if concurrency is not None else DEFAULT_CONCURRENCY)
        queue: list[tuple[ActiveService, str]] = []
        seen: set[str] = set()
        # Analyzer id -> the billed services it covers, highest spend first.
        covered: dict[str, list[str]] = {}
        for service in sorted(self._filter_services(services), key=lambda s: -s.monthly_cost):
            for analyzer_id in self._analyzer_ids_for(service.service_name):
                covered.setdefault(analyzer_id, []).append(service.service_name)
                if analyzer_id in seen:
                    continue
                registered = self._loaded.get(analyzer_id)
                failure = self._failed.get(analyzer_id)
                entry_scope = (
                    registered.scope if registered else failure.scope if failure else None
                )
                if entry_scope is None:
                    continue
                if scope is not None and entry_scope != scope:
                    continue
                seen.add(analyzer_id)
                queue.append((service, analyzer_id))

        def task(item: tuple[ActiveService, str]) -> ServiceAnalysisResult:
            service, analyzer_id = item
            done = on_analyzer(service.service_name) if on_analyzer else None
            try:
                result = self.analyze_service(ctx, service, analyzer_id)
                names = covered.get(analyzer_id) or [service.service_name]
                return result.model_copy(update={"billed_services": names})
            finally:
                if done is not None:
                    done()

        results = run_pool(queue, limit, task)
        successful = sum(1 for r in results if r.analyzed)
        logger.info(
            "Analysis complete: %d/%d services analyzed successfully", successful, len(queue)
        )
        return results

    def _filter_services(self, services: Sequence[ActiveService]) -> list[ActiveService]:
        out = list(services)
        if self.config.min_cost_threshold > 0:
            out = [s for s in out if s.monthly_cost >= self.config.min_cost_threshold]
        if self.config.include_services:
            out = [s for s in out if s.service_name in self.config.include_services]
        if self.config.exclude_services:
            out = [s for s in out if s.service_name not in self.config.exclude_services]
        return out


def assemble_findings(
    result: ServiceAnalysisResult, pricing: PricingMode | None = None
) -> ServiceAnalysisResult:
    """Finalise one analyzer's findings; the one place this happens for every analyzer.

    A recommendation that saves nothing is omitted, and an embedded-pricing analyzer's priced
    findings are marked "legacy-table". Waste findings are kept as reported.

    A finding without an evidence grade gets one from its price source: "price-list" is
    "priced", "legacy-table" is "rate". An explicit grade (e.g. "share") is kept, and a
    $0 finding gains none.
    """
    def source(finding: F, amount: float) -> F:
        # An unresolved price stays 0 and has no source.
        if amount <= 0:
            return finding.model_copy(update={"price_source": None})
        if pricing == "embedded" and finding.price_source is None:
            finding = finding.model_copy(update={"price_source": "legacy-table"})
        if finding.evidence is None and finding.price_source is not None:
            grade = "priced" if finding.price_source == "price-list" else "rate"
            finding = finding.model_copy(update={"evidence": grade})
        return finding

    return result.model_copy(
        update={
            "recommendations": [
                source(r, r.estimated_monthly_savings)
                for r in result.recommendations
                if r.estimated_monthly_savings > 0
            ],
            "waste_detected": [source(w, w.estimated_monthly_cost) for w in result.waste_detected],
        }
    )


def run_pool(items: Sequence[T], limit: int, task: Callable[[T], R]) -> list[R]:
    """Run `task` over `items` in order with at most `limit` in flight; results keep item order.

    Each task runs on a worker thread in a copy of the caller's contextvars context, so the
    scan context set by the caller is visible to it. Returns after every task has finished.
    """
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(limit, len(items)))) as pool:
        futures = [pool.submit(contextvars.copy_context().run, task, item) for item in items]
        return [future.result() for future in futures]
