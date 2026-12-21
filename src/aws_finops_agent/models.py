"""Shared data shapes: analyzer results, findings, and the report.

Field names are snake_case in Python. Each model also accepts and can emit the
camelCase names the TypeScript CLI used (`model_dump(by_alias=True)`), so JSON
output can keep the same keys.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

PriceSource = Literal["price-list", "legacy-table"]
# How the savings dollar was derived: a measured quantity times a Price List quote
# ("priced"), a measured quantity times an embedded unit price ("rate"), or an
# assumed fraction of unidentified usage ("share"). None means ungraded.
Evidence = Literal["priced", "rate", "share"]
WasteType = Literal["orphaned", "idle", "oversized", "unused", "duplicate"]
Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]
FindingKind = Literal["waste", "right-size", "governance"]
Priority = Literal["high", "medium", "low"]
VerdictValue = Literal["confirm", "false_positive", "unsure"]
LLMStatus = Literal["ok", "fallback", "skipped", "invalid", "partial"]
AnalyzerState = Literal["ran", "failed", "not run", "no analyzer"]
ServiceCategory = Literal["compute", "storage", "database", "networking", "analytics", "other"]

OptimizationResourceType = Literal[
    "EC2", "RDS", "ECS", "FARGATE", "EKS", "CLOUDFRONT", "REDSHIFT", "SAGEMAKER", "ELASTICACHE",
    "ELB", "EBS", "EIP", "ALB", "LAMBDA", "API_GATEWAY", "SQS", "SNS", "STEP_FUNCTIONS",
    "EVENTBRIDGE", "NAT_GATEWAY", "VPC_ENDPOINT", "VPC_PEERING", "NETWORK_ROUTING",
    "DATA_TRANSFER", "EFS", "FSX", "GLACIER", "ECR", "AURORA", "OPENSEARCH", "NEPTUNE", "ROUTE53",
    "DIRECT_CONNECT", "TRANSIT_GATEWAY", "ATHENA", "EMR", "GLUE", "KINESIS", "CLOUDWATCH",
    "BACKUP", "MSK", "MQ", "CLOUDTRAIL", "DOCUMENTDB", "BEDROCK", "WAF", "CONFIG", "GUARDDUTY",
    "MACIE", "ASG", "CODEBUILD", "CONNECT", "WORKSPACES", "KMS", "INSPECTOR", "TIMESTREAM",
    "XRAY", "SECRETS_MANAGER", "TRANSFER", "OUTPOSTS", "SUPPORT", "AMAZON_Q", "APPRUNNER",
    "LIGHTSAIL", "GLOBAL_ACCELERATOR", "MWAA", "MEDIACONVERT", "DATASYNC", "APP_MESH",
    "COMPUTE_OPTIMIZER", "SECURITY_HUB",
]
OptimizationConfidence = Literal["high", "medium", "low", "HIGH", "MEDIUM", "LOW"]
OptimizationAction = Literal[
    "RESIZE", "TERMINATE", "SCHEDULE", "MODIFY", "SCALE", "OPTIMIZE_MEMORY", "REDUCE_TIMEOUT",
    "BATCH_PROCESSING", "ADJUST_CAPACITY", "SCHEDULE_SCALING", "OPTIMIZE_BOUNDS",
]


class Model(BaseModel):
    """Base for every shape: snake_case attributes, camelCase aliases."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
    )


# ---------------------------------------------------------------- analyzer results


class OptimizationRecommendation(Model):
    resource_id: str
    resource_type: OptimizationResourceType
    current_configuration: dict[str, Any]
    recommended_configuration: dict[str, Any]
    estimated_monthly_savings: float
    confidence: OptimizationConfidence
    action_type: OptimizationAction
    reasoning: str
    auto_executable: bool
    tags: dict[str, str]
    # Where the price behind estimated_monthly_savings came from.
    price_source: PriceSource | None = None
    # How the savings dollar was derived; see Evidence.
    evidence: Evidence | None = None


class ActiveService(Model):
    service_name: str
    aws_service_code: str
    monthly_cost: float
    usage_quantity: float
    currency: str
    has_analyzer: bool


class ResourceInfo(Model):
    resource_arn: str
    resource_type: str
    service_name: str
    region: str
    tags: dict[str, str]
    metadata: dict[str, Any] | None = None


class WasteDetectionResult(Model):
    resource_id: str
    resource_type: str
    waste_type: WasteType
    severity: Severity
    estimated_monthly_cost: float
    description: str
    recommendation: str
    auto_remediable: bool
    # Display name of the resource (e.g. the Name tag), when known.
    name: str | None = None
    tags: dict[str, str] | None = None
    # AWS region the resource lives in; None for global services.
    region: str | None = None
    # Where the price behind the estimate came from.
    price_source: PriceSource | None = None
    # How the savings dollar was derived; see Evidence.
    evidence: Evidence | None = None


class RightSizingRecommendation(Model):
    resource_id: str
    resource_type: str
    current_configuration: str
    recommended_configuration: str
    estimated_monthly_savings: float
    confidence: Confidence
    reasoning: str
    metrics: dict[str, float] | None = None
    # Display name of the resource (e.g. the Name tag), when known.
    name: str | None = None
    tags: dict[str, str] | None = None
    # AWS region the resource lives in; None for global services.
    region: str | None = None
    # Where the price behind the estimate came from.
    price_source: PriceSource | None = None
    # How the savings dollar was derived; see Evidence.
    evidence: Evidence | None = None
    # A reservation or Savings Plan purchase; totalled apart from waste and right-sizing.
    commitment: bool | None = None


class CapacityReservation(Model):
    reservation_id: str
    instance_type: str
    availability_zone: str
    total_instance_count: int
    available_instance_count: int
    utilization_percentage: float
    state: Literal["active", "expired", "cancelled", "pending"]
    start_date: datetime | None = None
    end_date: datetime | None = None
    estimated_monthly_cost: float
    unused_capacity_cost: float


class SpotInstanceMetrics(Model):
    instance_type: str
    availability_zone: str
    interruption_rate: float  # percentage
    avg_price_savings: float  # percentage vs on-demand
    total_spot_instances: int
    interruptions_last30_days: int
    recommended_for_workload: bool


class CapacityUsageBreakdown(Model):
    on_demand_usage: float  # vCPU hours or instance hours
    reserved_usage: float
    spot_usage: float
    total_usage: float
    estimated_on_demand_cost: float
    actual_cost: float
    savings_from_reservations: float
    savings_from_spot: float


class ServiceMetrics(Model):
    avg_cpu_utilization: float | None = None
    avg_memory_utilization: float | None = None
    idle_resources: int | None = None
    oversized_resources: int | None = None
    capacity_reservations: list[CapacityReservation] | None = None
    spot_metrics: list[SpotInstanceMetrics] | None = None
    capacity_usage: CapacityUsageBreakdown | None = None


class ServiceAnalysisResult(Model):
    service_name: str
    analyzed: bool
    resource_count: int
    total_monthly_cost: float
    recommendations: list[RightSizingRecommendation]
    waste_detected: list[WasteDetectionResult]
    metrics: ServiceMetrics
    analysis_time: float  # milliseconds
    error: str | None = None
    # Per-resource AWS failures skipped while the rest of the analyzer continued.
    warnings: list[str] = []
    # Region the analyzer ran in; None for global analyzers.
    region: str | None = None
    # Cost Explorer service names this run covers (siblings sharing one analyzer included);
    # the report matches its service rows on these, since service_name is the analyzer's own.
    billed_services: list[str] = []


class DynamicAnalysisResult(Model):
    account_id: str
    analysis_timestamp: str
    total_services_discovered: int
    services_analyzed: int
    total_resources_found: int
    total_monthly_cost: float
    potential_monthly_savings: float
    service_results: list[ServiceAnalysisResult]
    top_recommendations: list[RightSizingRecommendation]
    top_waste_items: list[WasteDetectionResult]
    execution_time_ms: float


class AnalyzerConfig(Model):
    enabled: bool = True
    scan_interval_minutes: int = 60
    max_concurrent_analyzers: int = 100
    include_services: list[str] = []  # Empty = all services
    exclude_services: list[str] = []
    min_cost_threshold: float = 0  # Only analyze services above this monthly amount
    enable_waste_detection: bool = True
    enable_right_sizing: bool = True
    enable_plugins: bool = True
    enable_lazy_load: bool | None = True  # Only load analyzers for discovered services
    use_comprehensive_ecs_analyzer: bool | None = None


class ServiceMapping(Model):
    cost_explorer_name: str  # Name from the Cost Explorer API
    friendly_name: str
    aws_service_code: str  # e.g. "ec2", "rds"
    category: ServiceCategory
    has_analyzer: bool


# ---------------------------------------------------------------- discovery


class BilledService(ActiveService):
    """A billed service. `spend` is the window total; `monthly_cost` scales it to 30 days."""

    spend: float


class RegionalSpend(Model):
    service_name: str
    region: str
    spend: float


class Inventory(Model):
    start: str
    end: str
    days: int
    currency: str
    total_spend: float
    # Every service with spend above zero, highest spend first.
    services: list[BilledService]
    # Spend per service and region, highest first, for the report bars.
    by_region: list[RegionalSpend]


# ---------------------------------------------------------------- review and report


class Verdict(Model):
    verdict: VerdictValue
    why: str


class ServiceNote(Model):
    """A billed service with no analyzer that the model thinks is worth a later look."""

    service_name: str
    # The model's reason. The model gives no dollar amount.
    why: str
    # Cost Explorer spend for the window, from discovery, not from the model.
    spend: float


class ReportFinding(Model):
    id: str
    kind: FindingKind
    # A reservation or Savings Plan purchase: shown with right-size, totalled apart.
    commitment: bool
    priority: Priority
    service_name: str
    resource_id: str
    resource_type: str
    name: str | None = None
    # {} when the resource has no tags; None when they are unknown.
    tags: dict[str, str] | None = None
    region: str | None = None
    price_source: PriceSource | None = None
    # How the savings dollar was derived; see Evidence.
    evidence: Evidence | None = None
    monthly_savings: float
    current_configuration: str | None = None
    recommended_configuration: str | None = None
    waste_type: str | None = None
    severity: str | None = None
    confidence: str | None = None
    reasoning: str
    verdict: Verdict | None = None
    # Governance findings: the policy's required tag keys this resource lacks.
    missing_tags: list[str] | None = None
    # The non-prod Environment tag value; set only when the policy's non-prod check matched.
    environment: str | None = None


class ServiceRow(Model):
    service_name: str
    spend: float
    has_analyzer: bool
    analyzer: AnalyzerState
    error: str | None = None


class ReportWindow(Model):
    start: str
    end: str
    days: int


class SavingsByEvidence(Model):
    """Waste plus right-size savings by evidence grade; the four sum to ReportSavings.total."""

    priced: float
    rate: float
    share: float
    ungraded: float


class ReportSavings(Model):
    # Every waste and right-size finding; commitments are totalled apart.
    total: float
    waste: float
    right_sizing: float
    commitment: float
    floor: float
    # The headline: priced + rate. Assumed shares and ungraded findings stay out.
    actionable: float
    by_evidence: SavingsByEvidence


class ReportLLM(Model):
    status: LLMStatus
    provider: str | None = None
    model: str | None = None
    reason: str | None = None
    line: str


class ReportData(Model):
    title: str
    account_id: str
    profile: str | None = None
    regions: list[str]
    generated: str
    window: ReportWindow
    currency: str
    spend: float
    savings: ReportSavings
    llm: ReportLLM
    warnings: list[str]
    services: list[ServiceRow]
    by_region: list[RegionalSpend]
    findings: list[ReportFinding]
    notes: list[ServiceNote]
