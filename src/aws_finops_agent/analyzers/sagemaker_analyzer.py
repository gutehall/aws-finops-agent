"""SageMaker Analyzer.

Analyzes notebook instances, endpoints, training and processing jobs, Studio domains and
pipelines for cost optimization opportunities.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded, record_identity
from aws_finops_agent.models import (
    Evidence,
    RightSizingRecommendation,
    ServiceAnalysisResult,
    ServiceMetrics,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    get_pricing_service,
    combined_source,
    legacy_price,
)
from aws_finops_agent.utils.js_number import to_fixed

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

logger = logging.getLogger(__name__)

sm_client = regional_client("sagemaker")
cw_client = regional_client("cloudwatch")
auto_scaling_client = regional_client("application-autoscaling")

# Fallback hourly pricing by instance family (eu-west-1 on-demand)
SM_INSTANCE_HOURLY: dict[str, float] = {
    "ml.t3": 0.05,
    "ml.m5": 0.23,
    "ml.m5d": 0.30,
    "ml.c5": 0.20,
    "ml.p3": 3.06,
    "ml.p3dn": 3.50,
    "ml.p4": 10.00,
    "ml.g4dn": 0.74,
    "ml.g5": 1.41,
    "ml.r5": 0.37,
}

_Analysis = tuple[list[WasteDetectionResult], list[RightSizingRecommendation], float]


def _get_instance_monthly_cost(instance_type: str) -> PriceQuote:
    try:
        enabled = get_config("ENABLE_DYNAMIC_PRICING")
        if enabled is not None and enabled.lower() == "true":
            try:
                quote = get_pricing_service().quote_on_demand_price(
                    "AmazonSageMaker", instance_type, scan_region()
                )
                return PriceQuote(quote.price, quote.source)
            except Exception:
                pass  # fall through to static pricing
    except Exception:
        pass  # configuration unavailable
    family = ".".join(instance_type.split(".")[:2])
    return legacy_price(SM_INSTANCE_HOURLY.get(family, 0.23) * 730)


def _cost_evidence(instance_type: str, quote: PriceQuote) -> Evidence | None:
    """`share` when the price is the 0.23/h default for a family the table does not know."""
    family = ".".join(instance_type.split(".")[:2])
    if quote.source == "legacy-table" and family not in SM_INSTANCE_HOURLY:
        return "share"
    return None


def _get_cw_metric(
    namespace: str,
    metric_name: str,
    dimensions: list[dict[str, str]],
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    try:
        res = cw_client.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=start_time,
            EndTime=end_time,
            Period=3600,
            Statistics=["Average", "Sum"],
        )
        return list(res.get("Datapoints") or [])
    except Exception as exc:
        # Callers read [] as "no data", never as zero use.
        logger.warning("CloudWatch %s %s query failed: %s", namespace, metric_name, exc)
        return []


def _may_autoscale(endpoint: str, variants: list[str]) -> bool:
    """True when a variant already has a scalable target, or when the lookup fails."""
    try:
        res = auto_scaling_client.describe_scalable_targets(
            ServiceNamespace="sagemaker",
            ResourceIds=[f"endpoint/{endpoint}/variant/{v}" for v in variants],
        )
        return bool(res.get("ScalableTargets"))
    except Exception as exc:
        logger.warning("Application Auto Scaling lookup for endpoint %s failed: %s", endpoint, exc)
        return True


def _avg(dp: list[dict[str, Any]]) -> float:
    if not dp:
        return 0
    return sum(d.get("Average") or 0 for d in dp) / len(dp)


def _sum_dp(dp: list[dict[str, Any]]) -> float:
    return float(sum(d.get("Sum") or 0 for d in dp))


def _tag_map(tag_list: list[dict[str, Any]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for t in tag_list or []:
        if t.get("Key") and t.get("Value"):
            out[t["Key"]] = t["Value"]
    return out


def _list_all(paginator: Any, key: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for page in paginator.paginate(PaginationConfig={"PageSize": 100}):
        results.extend(page.get(key) or [])
    return results


class SageMakerAnalyzer:
    def __init__(self) -> None:
        self.service_name = "SageMaker"
        self.version = "2.0.0"
        self.enabled = True
        self.priority = 9

    def analyze(self, ctx: ScanContext | None = None) -> ServiceAnalysisResult:
        logger.info("Analyzing SageMaker resources...")
        start = time.monotonic()
        notebooks = _list_all(sm_client.get_paginator("list_notebook_instances"), "NotebookInstances")
        endpoints = _list_all(sm_client.get_paginator("list_endpoints"), "Endpoints")
        training_jobs = _list_all(sm_client.get_paginator("list_training_jobs"), "TrainingJobSummaries")
        processing_jobs = _list_all(sm_client.get_paginator("list_processing_jobs"), "ProcessingJobSummaries")
        domains = _list_all(sm_client.get_paginator("list_domains"), "Domains")
        pipelines = _list_all(sm_client.get_paginator("list_pipelines"), "PipelineSummaries")

        waste: list[WasteDetectionResult] = []
        recommendations: list[RightSizingRecommendation] = []
        total_cost = 0.0
        resource_count = (
            len(notebooks) + len(endpoints) + len(training_jobs) + len(processing_jobs)
            + len(domains) + len(pipelines)
        )

        # Notebooks
        for nb in notebooks:
            if not nb.get("NotebookInstanceName"):
                continue
            nb_waste, nb_recs, cost = self._analyze_notebook(nb)
            waste.extend(nb_waste)
            recommendations.extend(nb_recs)
            total_cost += cost

        # Endpoints
        for ep in endpoints:
            if not ep.get("EndpointName"):
                continue
            ep_waste, ep_recs, cost = self._analyze_endpoint(ep)
            waste.extend(ep_waste)
            recommendations.extend(ep_recs)
            total_cost += cost

        # Training and processing jobs are only counted: per-job advice had no measured saving.

        # Studio domains
        for domain in domains:
            domain_id = domain.get("DomainId")
            if not domain_id:
                continue
            domain_name = domain.get("DomainName")
            domain_waste = self._analyze_studio_domain(
                domain_id, domain_name if domain_name is not None else domain_id
            )
            if domain_waste:
                waste.append(domain_waste)

        # Pipelines
        for pipeline in pipelines:
            pipeline_name = pipeline.get("PipelineName")
            if not pipeline_name:
                continue
            pipeline_waste = self._analyze_pipeline(pipeline_name)
            if pipeline_waste:
                waste.append(pipeline_waste)

        return ServiceAnalysisResult(
            service_name=self.service_name,
            analyzed=True,
            resource_count=resource_count,
            total_monthly_cost=total_cost,
            recommendations=recommendations,
            waste_detected=waste,
            metrics=ServiceMetrics(
                idle_resources=sum(1 for w in waste if w.waste_type == "idle")
            ),
            analysis_time=(time.monotonic() - start) * 1000,
        )

    def detect_waste(self) -> list[WasteDetectionResult]:
        return self.analyze().waste_detected

    def get_right_sizing_recommendations(self) -> list[RightSizingRecommendation]:
        return self.analyze().recommendations

    def _analyze_notebook(self, nb: dict[str, Any]) -> _Analysis:
        waste: list[WasteDetectionResult] = []
        recs: list[RightSizingRecommendation] = []
        name: str = nb["NotebookInstanceName"]
        instance_type: str = nb.get("InstanceType") or "ml.t3.medium"
        cost_quote = _get_instance_monthly_cost(instance_type)
        cost = cost_quote.price

        try:
            details = sm_client.describe_notebook_instance(NotebookInstanceName=name)
            tags = _tag_map(details.get("Tags"))
            # Describe* has no tags; when absent they stay unknown for the join fallback.
            record_identity(id=name, tags=details.get("Tags"))
            if is_excluded(tags):
                return waste, recs, 0
        except Exception:
            pass  # proceed without tags

        status = nb.get("NotebookInstanceStatus")

        # 1. Stopped notebook (EBS still billing)
        if status == "Stopped":
            waste.append(
                WasteDetectionResult(
                    resource_id=name,
                    resource_type="SageMaker Notebook Instance",
                    waste_type="idle",
                    severity="high",
                    estimated_monthly_cost=cost * 0.15,  # EBS cost only when stopped
                    evidence="share",
                    price_source=cost_quote.source,
                    description=(
                        f"Stopped notebook instance {instance_type} — EBS volume still "
                        "incurring storage charges"
                    ),
                    recommendation=(
                        "Delete notebook instance if no longer needed. Take snapshot first if "
                        "data needs preserving."
                    ),
                    auto_remediable=False,
                )
            )
            return waste, recs, cost * 0.15

        # 2. Running but idle
        if status == "InService":
            end_time = datetime.now(timezone.utc)
            window_start = end_time - timedelta(days=14)
            dims = [{"Name": "NotebookInstanceName", "Value": name}]
            namespace = "/aws/sagemaker/NotebookInstances"
            cpu = _get_cw_metric(namespace, "CPUUtilization", dims, window_start, end_time)
            mem = _get_cw_metric(namespace, "MemoryUtilization", dims, window_start, end_time)
            avg_cpu = _avg(cpu)
            avg_mem = _avg(mem)

            if len(cpu) > 0 and len(mem) > 0 and avg_cpu < 5 and avg_mem < 10:
                waste.append(
                    WasteDetectionResult(
                        resource_id=name,
                        resource_type="SageMaker Notebook Instance",
                        waste_type="idle",
                        severity="high",
                        estimated_monthly_cost=cost,
                        evidence=_cost_evidence(instance_type, cost_quote),
                        price_source=cost_quote.source,
                        description=(
                            f"Idle running notebook: CPU {to_fixed(avg_cpu, 1)}%, memory "
                            f"{to_fixed(avg_mem, 1)}% over 14 days"
                        ),
                        recommendation="Stop or delete notebook instance.",
                        auto_remediable=False,
                    )
                )
            elif len(cpu) > 0 and len(mem) > 0 and avg_cpu < 20 and avg_mem < 30:
                # 3. Right-size
                recs.append(
                    RightSizingRecommendation(
                        resource_id=name,
                        resource_type="SageMaker Notebook Instance",
                        current_configuration=instance_type,
                        recommended_configuration=(
                            f"Smaller instance type (CPU {to_fixed(avg_cpu, 1)}%, mem "
                            f"{to_fixed(avg_mem, 1)}% avg)"
                        ),
                        estimated_monthly_savings=cost * 0.4,
                        evidence="share",
                        price_source=cost_quote.source,
                        confidence="medium",
                        reasoning=(
                            f"Low utilization: CPU {to_fixed(avg_cpu, 1)}%, memory "
                            f"{to_fixed(avg_mem, 1)}%. Consider downsizing to a smaller "
                            "instance type."
                        ),
                    )
                )

        return waste, recs, cost

    def _analyze_endpoint(self, ep: dict[str, Any]) -> _Analysis:
        waste: list[WasteDetectionResult] = []
        recs: list[RightSizingRecommendation] = []
        name: str = ep["EndpointName"]

        try:
            details = sm_client.describe_endpoint(EndpointName=name)
            tags = _tag_map(details.get("Tags"))
            record_identity(id=name, tags=details.get("Tags"))
            if is_excluded(tags):
                return waste, recs, 0
            # DescribeEndpoint has the live instance counts; the instance types are only in
            # the endpoint config.
            config = sm_client.describe_endpoint_config(
                EndpointConfigName=details["EndpointConfigName"]
            )
        except Exception as exc:
            # Without the variants neither the instance type nor the metrics are known.
            logger.warning("SageMaker endpoint %s could not be described: %s", name, exc)
            return waste, recs, 0
        types = {
            v.get("VariantName"): v.get("InstanceType")
            for v in config.get("ProductionVariants") or []
        }

        # Only instance-backed variants bill per hour; serverless variants have no InstanceType.
        variants = [
            {**v, "InstanceType": types[v["VariantName"]]}
            for v in details.get("ProductionVariants") or []
            if v.get("VariantName") and types.get(v["VariantName"])
        ]
        if not variants:
            return waste, recs, 0
        instance_types: list[str] = []
        instance_count = 0
        cost = 0.0
        quotes: list[PriceQuote] = []
        evidence: Evidence | None = None
        for v in variants:
            v_type: str = v["InstanceType"]
            current_count = v.get("CurrentInstanceCount")
            v_count = current_count if current_count is not None else 1
            v_quote = _get_instance_monthly_cost(v_type)
            quotes.append(v_quote)
            evidence = evidence or _cost_evidence(v_type, v_quote)
            cost += v_quote.price * v_count
            instance_count += v_count
            if v_type not in instance_types:
                instance_types.append(v_type)
        instance_type = ", ".join(instance_types)
        cost_quote = PriceQuote(cost, combined_source(*quotes))

        end_time = datetime.now(timezone.utc)
        window_start = end_time - timedelta(days=14)
        # Invocations: AWS/SageMaker; CPUUtilization: /aws/sagemaker/Endpoints. Both need
        # EndpointName + VariantName; a variant without datapoints leaves the endpoint unmeasured.
        invocations: list[dict[str, Any]] | None = []
        cpu: list[dict[str, Any]] | None = []
        for v in variants:
            dims = [
                {"Name": "EndpointName", "Value": name},
                {"Name": "VariantName", "Value": v["VariantName"]},
            ]
            v_inv = _get_cw_metric("AWS/SageMaker", "Invocations", dims, window_start, end_time)
            v_cpu = _get_cw_metric(
                "/aws/sagemaker/Endpoints", "CPUUtilization", dims, window_start, end_time
            )
            invocations = invocations + v_inv if invocations is not None and v_inv else None
            cpu = cpu + v_cpu if cpu is not None and v_cpu else None

        if invocations is None:
            invocations_known = False
            total_invocations = 0.0
        else:
            invocations_known = True
            total_invocations = _sum_dp(invocations)
        avg_cpu = _avg(cpu or [])
        daily_invocations = total_invocations / 14

        # 4. Zero invocations (measured: every variant reported datapoints that sum to 0)
        if invocations_known and total_invocations == 0:
            waste.append(
                WasteDetectionResult(
                    resource_id=name,
                    resource_type="SageMaker Endpoint",
                    waste_type="idle",
                    severity="high",
                    estimated_monthly_cost=cost,
                    evidence=evidence,
                    price_source=cost_quote.source,
                    description=f"No invocations in 14 days on {instance_type}",
                    recommendation="Delete endpoint if model serving is no longer needed.",
                    auto_remediable=False,
                )
            )
            return waste, recs, cost

        # 5. Near-idle endpoint
        if invocations_known and daily_invocations < 10:
            waste.append(
                WasteDetectionResult(
                    resource_id=name,
                    resource_type="SageMaker Endpoint",
                    waste_type="idle",
                    severity="medium",
                    estimated_monthly_cost=cost,
                    evidence=evidence,
                    price_source=cost_quote.source,
                    description=(
                        f"Very low endpoint traffic: {to_fixed(daily_invocations, 1)} "
                        "invocations/day"
                    ),
                    recommendation="Consider serverless inference or deleting endpoint.",
                    auto_remediable=False,
                )
            )

        # 6. Oversized endpoint
        if cpu and avg_cpu < 20:
            recs.append(
                RightSizingRecommendation(
                    resource_id=name,
                    resource_type="SageMaker Endpoint",
                    current_configuration=instance_type,
                    recommended_configuration=(
                        f"Smaller instance type (CPU avg {to_fixed(avg_cpu, 1)}%)"
                    ),
                    estimated_monthly_savings=cost * 0.4,
                    evidence="share",
                    price_source=cost_quote.source,
                    confidence="medium",
                    reasoning=(
                        f"Endpoint CPU at {to_fixed(avg_cpu, 1)}% avg. Downsize to smaller "
                        "instance type to reduce cost."
                    ),
                )
            )

        # Detection 7: Missing auto-scaling on fixed multi-instance endpoint with real traffic
        if (
            invocations_known
            and daily_invocations >= 10
            and instance_count > 1
            and not _may_autoscale(name, [v["VariantName"] for v in variants])
        ):
            recs.append(
                RightSizingRecommendation(
                    resource_id=name,
                    resource_type="SageMaker Endpoint",
                    current_configuration=f"Fixed {instance_count} instances on {instance_type}",
                    recommended_configuration=(
                        "Enable Application Auto Scaling with min/max instance bounds"
                    ),
                    estimated_monthly_savings=cost * 0.25,
                    evidence="share",
                    price_source=cost_quote.source,
                    confidence="medium",
                    reasoning=(
                        f"Endpoint has {instance_count} fixed instances with real traffic "
                        f"({to_fixed(daily_invocations, 1)} invocations/day). Auto-scaling could "
                        "reduce cost during low-traffic periods while handling spikes."
                    ),
                )
            )

        return waste, recs, cost

    def _analyze_studio_domain(
        self, domain_id: str, domain_name: str
    ) -> WasteDetectionResult | None:
        try:
            res = sm_client.list_apps(DomainIdEquals=domain_id)
            apps = res.get("Apps") or []
            active_apps = [a for a in apps if a.get("Status") == "InService"]
            if len(apps) > 0 and len(active_apps) == 0:
                return WasteDetectionResult(
                    resource_id=domain_id,
                    resource_type="SageMaker Studio Domain",
                    waste_type="idle",
                    severity="low",
                    estimated_monthly_cost=0,
                    description=(
                        f"Studio domain {domain_name} has no active apps (all deleted or failed)"
                    ),
                    recommendation=(
                        "Review whether Studio domain is still needed. Delete idle apps to stop "
                        "charges."
                    ),
                    auto_remediable=False,
                )
        except Exception:
            pass  # ListApps may not be available in all regions
        return None

    def _analyze_pipeline(self, pipeline_name: str) -> WasteDetectionResult | None:
        try:
            res = sm_client.list_pipeline_executions(PipelineName=pipeline_name, MaxResults=5)
            executions = res.get("PipelineExecutionSummaries") or []
            if not executions:
                return None
            # Sort descending by StartTime to get most recent
            ordered = sorted(
                (e for e in executions if e.get("StartTime")),
                key=lambda e: e["StartTime"],
                reverse=True,
            )
            last_execution = ordered[0] if ordered else None
            if last_execution and last_execution.get("PipelineExecutionStatus") == "Failed":
                return WasteDetectionResult(
                    resource_id=pipeline_name,
                    resource_type="SageMaker Pipeline",
                    waste_type="unused",
                    severity="medium",
                    estimated_monthly_cost=0,
                    description=f"Pipeline {pipeline_name} last execution status: Failed",
                    recommendation=(
                        "Investigate pipeline failures to avoid repeated wasted compute on failed "
                        "runs."
                    ),
                    auto_remediable=False,
                )
        except Exception:
            pass  # ignore
        return None
