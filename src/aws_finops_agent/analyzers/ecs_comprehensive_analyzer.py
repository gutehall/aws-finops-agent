"""Comprehensive ECS Workload Analyzer.

Deep analysis of ECS clusters, services, tasks, and container configurations with Container
Insights metrics, cost optimization, and auto-scaling recommendations.

`ECSComprehensiveAnalyzer().analyze()` returns an `ECSAnalysisResult`, not a
ServiceAnalysisResult; the analyzer registry wraps it (see `EcsAnalyzer`).
"""

from __future__ import annotations

import logging
import math
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.identity import record_identity
from aws_finops_agent.models import (
    PriceSource,
    RightSizingRecommendation,
    WasteDetectionResult,
)
from aws_finops_agent.services.aws_pricing_service import (
    AWSPricingService,
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

ecs_client = regional_client("ecs")
cloudwatch_client = regional_client("cloudwatch")
auto_scaling_client = regional_client("application-autoscaling")

_LEADING_INT = re.compile(r"\s*([+-]?\d+)")


def _parse_int(value: str) -> float:
    """`parseInt(value)`: the leading integer, else NaN."""
    match = _LEADING_INT.match(value)
    return float(int(match.group(1))) if match else math.nan


def _js_max(values: list[float]) -> float:
    """`Math.max(...values)`: -Infinity for no values."""
    return max(values, default=-math.inf)


@dataclass
class ClusterMetrics:
    avg_cpu_utilization: float = 0
    max_cpu_utilization: float = 0
    avg_memory_utilization: float = 0
    max_memory_utilization: float = 0
    avg_cpu_reservation: float = 0
    avg_memory_reservation: float = 0


@dataclass
class ServiceMetricsData:
    avg_cpu_utilization: float = 0
    max_cpu_utilization: float = 0
    avg_memory_utilization: float = 0
    max_memory_utilization: float = 0


@dataclass
class TaskMetrics:
    avg_cpu_utilization: float = 0
    avg_memory_utilization: float = 0


@dataclass
class AutoScalingConfig:
    enabled: bool
    min_capacity: int | None = None
    max_capacity: int | None = None
    target_cpu: float | None = None
    target_memory: float | None = None


@dataclass
class ClusterAnalysis:
    cluster_name: str
    cluster_arn: str
    status: str
    capacity_providers: list[str]
    running_tasks_count: int
    pending_tasks_count: int
    active_services_count: int
    registered_container_instances_count: int
    metrics: ClusterMetrics
    monthly_cost: float
    recommendations: list[str]


@dataclass
class ServiceAnalysis:
    service_name: str
    service_arn: str
    cluster_name: str
    status: str
    launch_type: str
    desired_count: int
    running_count: int
    pending_count: int
    task_definition: str
    load_balancers: list[Any]
    metrics: ServiceMetricsData
    auto_scaling: AutoScalingConfig
    monthly_cost: float
    price_source: PriceSource
    recommendations: list[str]


@dataclass
class ContainerAnalysis:
    name: str
    image: str
    cpu: int | None
    memory: int | None
    memory_reservation: int | None
    essential: bool


@dataclass
class TaskAnalysis:
    task_arn: str
    task_definition_arn: str
    cluster_name: str
    launch_type: str
    cpu: str
    memory: str
    containers: list[ContainerAnalysis]
    metrics: TaskMetrics
    monthly_cost: float
    price_source: PriceSource
    recommendations: list[str]


@dataclass
class ECSSummary:
    total_clusters: int = 0
    total_services: int = 0
    total_tasks: int = 0
    fargate_task_count: int = 0
    ec2_task_count: int = 0
    average_cpu_utilization: float = 0
    average_memory_utilization: float = 0
    underutilized_services: int = 0
    idle_clusters: int = 0


@dataclass
class ECSAnalysisResult:
    clusters: list[ClusterAnalysis] = field(default_factory=list)
    services: list[ServiceAnalysis] = field(default_factory=list)
    tasks: list[TaskAnalysis] = field(default_factory=list)
    recommendations: list[RightSizingRecommendation] = field(default_factory=list)
    waste_detected: list[WasteDetectionResult] = field(default_factory=list)
    total_monthly_cost: float = 0
    potential_savings: float = 0
    summary: ECSSummary = field(default_factory=ECSSummary)


def _calculate_average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(point.get("Average") or 0 for point in datapoints) / len(datapoints)


def _maxima(datapoints: list[dict[str, Any]]) -> list[float]:
    return [d.get("Maximum") or 0 for d in datapoints]


class ECSComprehensiveAnalyzer:
    def __init__(self, pricing_service: AWSPricingService | None = None) -> None:
        self._pricing_service = pricing_service or get_pricing_service()

    def analyze(self) -> ECSAnalysisResult:
        logger.info("Starting comprehensive ECS workload analysis...")
        start = time.monotonic()

        clusters = self._get_all_clusters()
        logger.info("Found %d ECS clusters", len(clusters))

        result = ECSAnalysisResult()
        total_cpu = 0.0
        total_memory = 0.0
        metric_count = 0
        summary = result.summary

        for cluster in clusters:
            cluster_name = cluster.get("clusterName")
            cluster_arn = cluster.get("clusterArn")
            if not cluster_name or not cluster_arn:
                continue

            # Analyze cluster
            cluster_analysis = self._analyze_cluster(cluster)
            result.clusters.append(cluster_analysis)
            result.total_monthly_cost += cluster_analysis.monthly_cost

            if (
                cluster_analysis.metrics.avg_cpu_utilization == 0
                and cluster_analysis.running_tasks_count == 0
            ):
                summary.idle_clusters += 1

            # Analyze services in cluster
            for service in self._get_cluster_services(cluster_arn):
                service_analysis = self._analyze_service(service, cluster_name)
                result.services.append(service_analysis)
                result.total_monthly_cost += service_analysis.monthly_cost

                total_cpu += service_analysis.metrics.avg_cpu_utilization
                total_memory += service_analysis.metrics.avg_memory_utilization
                metric_count += 1

                if (
                    service_analysis.metrics.avg_cpu_utilization < 30
                    and service_analysis.metrics.avg_memory_utilization < 30
                ):
                    summary.underutilized_services += 1

                # Generate recommendations
                service_recs = self._generate_service_recommendations(service_analysis)
                result.recommendations.extend(service_recs)
                result.potential_savings += sum(r.estimated_monthly_savings for r in service_recs)

                # Detect waste
                service_waste = self._detect_service_waste(service_analysis)
                if service_waste:
                    result.waste_detected.append(service_waste)

            # Analyze running tasks
            for task in self._get_cluster_tasks(cluster_arn):
                if task.get("launchType") == "FARGATE":
                    summary.fargate_task_count += 1
                if task.get("launchType") == "EC2":
                    summary.ec2_task_count += 1

                task_analysis = self._analyze_task(task, cluster_name)
                result.tasks.append(task_analysis)

                # Task-level recommendations
                task_recs = self._generate_task_recommendations(task_analysis)
                result.recommendations.extend(task_recs)
                result.potential_savings += sum(r.estimated_monthly_savings for r in task_recs)

        logger.info("ECS analysis completed in %dms", (time.monotonic() - start) * 1000)

        summary.total_clusters = len(clusters)
        summary.total_services = len(result.services)
        summary.total_tasks = len(result.tasks)
        summary.average_cpu_utilization = total_cpu / metric_count if metric_count > 0 else 0
        summary.average_memory_utilization = total_memory / metric_count if metric_count > 0 else 0
        return result

    def _get_all_clusters(self) -> list[dict[str, Any]]:
        try:
            cluster_arns: list[str] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {"maxResults": 100}
                if next_token:
                    params["nextToken"] = next_token
                list_response = ecs_client.list_clusters(**params)
                cluster_arns.extend(list_response.get("clusterArns") or [])
                next_token = list_response.get("nextToken")
                if not next_token:
                    break
            if not cluster_arns:
                return []

            clusters: list[dict[str, Any]] = []
            for start in range(0, len(cluster_arns), 100):
                batch = cluster_arns[start : start + 100]
                describe_response = ecs_client.describe_clusters(
                    clusters=batch, include=["STATISTICS", "TAGS"]
                )
                clusters.extend(describe_response.get("clusters") or [])
            return [cluster for cluster in clusters if cluster.get("clusterName")]
        except Exception:
            logger.exception("Failed to get ECS clusters")
            return []

    def _analyze_cluster(self, cluster: dict[str, Any]) -> ClusterAnalysis:
        cluster_name: str = cluster["clusterName"]
        cluster_arn: str = cluster["clusterArn"]

        # Get metrics for last 7 days
        metrics = self._get_cluster_metrics(cluster_name)

        # Calculate cluster cost (for EC2-based clusters, estimate based on instances)
        monthly_cost = 0.0
        registered = cluster.get("registeredContainerInstancesCount")
        if registered and registered > 0:
            for instance in self._get_container_instances(cluster_arn):
                monthly_cost += self._estimate_ec2_instance_cost(instance)

        running_tasks = cluster.get("runningTasksCount")
        capacity_providers = cluster.get("capacityProviders")

        # Generate recommendations
        recommendations: list[str] = []
        if metrics.avg_cpu_utilization < 20 and metrics.avg_memory_utilization < 20:
            recommendations.append(
                "Cluster is significantly underutilized - consider consolidating workloads"
            )
        if running_tasks == 0 and cluster.get("activeServicesCount") == 0:
            recommendations.append("Cluster has no active workloads - consider deletion")
        if (
            not (capacity_providers and "FARGATE" in capacity_providers)
            and running_tasks is not None
            and running_tasks < 10
        ):
            recommendations.append(
                "Small workload - consider migrating to Fargate to reduce operational overhead"
            )
        if metrics.avg_cpu_reservation > 80 or metrics.avg_memory_reservation > 80:
            recommendations.append(
                "Cluster capacity highly reserved - consider adding more instances or enabling "
                "auto-scaling"
            )

        return ClusterAnalysis(
            cluster_name=cluster_name,
            cluster_arn=cluster_arn,
            status=cluster.get("status") or "UNKNOWN",
            capacity_providers=capacity_providers or [],
            running_tasks_count=running_tasks or 0,
            pending_tasks_count=cluster.get("pendingTasksCount") or 0,
            active_services_count=cluster.get("activeServicesCount") or 0,
            registered_container_instances_count=registered or 0,
            metrics=metrics,
            monthly_cost=monthly_cost,
            recommendations=recommendations,
        )

    def _get_cluster_services(self, cluster_arn: str) -> list[dict[str, Any]]:
        try:
            service_arns: list[str] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {"cluster": cluster_arn, "maxResults": 100}
                if next_token:
                    params["nextToken"] = next_token
                list_response = ecs_client.list_services(**params)
                service_arns.extend(list_response.get("serviceArns") or [])
                next_token = list_response.get("nextToken")
                if not next_token:
                    break
            if not service_arns:
                return []

            services: list[dict[str, Any]] = []
            # DescribeServices accepts at most 10 services per request.
            for i in range(0, len(service_arns), 10):
                batch = service_arns[i : i + 10]
                describe_response = ecs_client.describe_services(
                    cluster=cluster_arn, services=batch, include=["TAGS"]
                )
                batch_services = describe_response.get("services") or []
                for service in batch_services:
                    record_identity(id=service.get("serviceName"), tags=service.get("tags") or [])
                services.extend(batch_services)
            return services
        except Exception:
            logger.exception("Failed to get services for cluster %s", cluster_arn)
            return []

    def _analyze_service(self, service: dict[str, Any], cluster_name: str) -> ServiceAnalysis:
        service_name: str = service["serviceName"]
        service_arn: str = service["serviceArn"]
        launch_type: str = service.get("launchType") or "EC2"
        running = service.get("runningCount")

        # Get service metrics
        metrics = self._get_service_metrics(cluster_name, service_name)

        # Get auto-scaling configuration
        auto_scaling = self._get_service_auto_scaling(service_arn)

        # Calculate service cost
        cost_quote = self._estimate_service_cost(service)

        # Generate recommendations
        recommendations: list[str] = []
        if service.get("desiredCount") == 0 and running == 0:
            recommendations.append(
                "Service has 0 desired count - consider deletion if no longer needed"
            )
        if (
            metrics.avg_cpu_utilization < 20
            and metrics.avg_memory_utilization < 20
            and running is not None
            and running > 1
        ):
            recommendations.append(
                "Service is underutilized - consider reducing task count from "
                f"{running} to {math.ceil(running / 2)}"
            )
        if not auto_scaling.enabled and running is not None and running > 3:
            recommendations.append(
                "Service has multiple tasks without auto-scaling - consider enabling "
                "auto-scaling for cost optimization"
            )
        if metrics.avg_cpu_utilization > 80 or metrics.avg_memory_utilization > 80:
            recommendations.append(
                "Service is highly utilized - consider increasing task count or enabling "
                "auto-scaling"
            )
        if launch_type == "EC2" and running is not None and running < 5:
            recommendations.append(
                "Small service on EC2 - consider migrating to Fargate for simplified operations"
            )

        return ServiceAnalysis(
            service_name=service_name,
            service_arn=service_arn,
            cluster_name=cluster_name,
            status=service.get("status") or "UNKNOWN",
            launch_type=launch_type,
            desired_count=service.get("desiredCount") or 0,
            running_count=running or 0,
            pending_count=service.get("pendingCount") or 0,
            task_definition=service.get("taskDefinition") or "",
            load_balancers=list(service.get("loadBalancers") or []),
            metrics=metrics,
            auto_scaling=auto_scaling,
            monthly_cost=cost_quote.price,
            price_source=cost_quote.source,
            recommendations=recommendations,
        )

    def _get_cluster_tasks(
        self, cluster_arn: str, max_tasks: int | None = None
    ) -> list[dict[str, Any]]:
        try:
            task_arns: list[str] = []
            next_token: str | None = None
            while True:
                page_size = 100
                if max_tasks is not None:
                    remaining = max_tasks - len(task_arns)
                    if remaining <= 0:
                        break
                    page_size = min(100, remaining)
                params: dict[str, Any] = {"cluster": cluster_arn, "maxResults": page_size}
                if next_token:
                    params["nextToken"] = next_token
                list_response = ecs_client.list_tasks(**params)
                task_arns.extend(list_response.get("taskArns") or [])
                next_token = list_response.get("nextToken")
                if not next_token:
                    break
            if not task_arns:
                return []

            tasks: list[dict[str, Any]] = []
            for start in range(0, len(task_arns), 100):
                batch = task_arns[start : start + 100]
                describe_response = ecs_client.describe_tasks(
                    cluster=cluster_arn, tasks=batch, include=["TAGS"]
                )
                batch_tasks = describe_response.get("tasks") or []
                for task in batch_tasks:
                    record_identity(id=task.get("taskArn"), tags=task.get("tags"))
                tasks.extend(batch_tasks)
            return tasks
        except Exception:
            logger.exception("Failed to get tasks for cluster %s", cluster_arn)
            return []

    def _analyze_task(self, task: dict[str, Any], cluster_name: str) -> TaskAnalysis:
        task_arn: str = task["taskArn"]
        task_definition_arn: str = task["taskDefinitionArn"]
        launch_type: str = task.get("launchType") or "EC2"

        # Get task definition details
        task_definition = self._get_task_definition(task_definition_arn)
        task_def = task_definition or {}

        cpu: str = task_def.get("cpu") or task.get("cpu") or "0"
        memory: str = task_def.get("memory") or task.get("memory") or "0"

        # Analyze containers
        containers = [
            ContainerAnalysis(
                name=c.get("name") or "unknown",
                image=c.get("image") or "unknown",
                cpu=c.get("cpu"),
                memory=c.get("memory"),
                memory_reservation=c.get("memoryReservation"),
                essential=c.get("essential") or False,
            )
            for c in task_def.get("containerDefinitions") or []
        ]

        # Get task metrics (if available)
        metrics = TaskMetrics()

        # Calculate task cost
        cost_quote = self._estimate_task_cost(launch_type, cpu, memory)

        # Generate recommendations
        recommendations: list[str] = []
        if _parse_int(cpu) > 2048 and metrics.avg_cpu_utilization < 30:
            recommendations.append(
                "Task has high CPU allocation but low utilization - consider reducing CPU units"
            )
        if _parse_int(memory) > 4096 and metrics.avg_memory_utilization < 30:
            recommendations.append(
                "Task has high memory allocation but low utilization - consider reducing memory"
            )
        if any(not c.essential and c.cpu and c.cpu > 1024 for c in containers):
            recommendations.append(
                "Non-essential containers consuming significant CPU - review necessity"
            )

        return TaskAnalysis(
            task_arn=task_arn,
            task_definition_arn=task_definition_arn,
            cluster_name=cluster_name,
            launch_type=launch_type,
            cpu=cpu,
            memory=memory,
            containers=containers,
            metrics=metrics,
            monthly_cost=cost_quote.price,
            price_source=cost_quote.source,
            recommendations=recommendations,
        )

    def _get_cluster_metrics(self, cluster_name: str) -> ClusterMetrics:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=7)

        try:
            cpu_util = self._get_metric_statistics(cluster_name, "CPUUtilization", start_time, end_time)
            mem_util = self._get_metric_statistics(
                cluster_name, "MemoryUtilization", start_time, end_time
            )
            cpu_res = self._get_metric_statistics(cluster_name, "CPUReservation", start_time, end_time)
            mem_res = self._get_metric_statistics(
                cluster_name, "MemoryReservation", start_time, end_time
            )
            return ClusterMetrics(
                avg_cpu_utilization=_calculate_average(cpu_util),
                max_cpu_utilization=_js_max(_maxima(cpu_util)),
                avg_memory_utilization=_calculate_average(mem_util),
                max_memory_utilization=_js_max(_maxima(mem_util)),
                avg_cpu_reservation=_calculate_average(cpu_res),
                avg_memory_reservation=_calculate_average(mem_res),
            )
        except Exception as error:
            logger.warning("Failed to get metrics for cluster %s: %r", cluster_name, error)
            return ClusterMetrics()

    def _get_service_metrics(self, cluster_name: str, service_name: str) -> ServiceMetricsData:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=7)

        try:
            cpu_util = self._get_metric_statistics(
                cluster_name, "CPUUtilization", start_time, end_time, service_name
            )
            mem_util = self._get_metric_statistics(
                cluster_name, "MemoryUtilization", start_time, end_time, service_name
            )
            return ServiceMetricsData(
                avg_cpu_utilization=_calculate_average(cpu_util),
                max_cpu_utilization=_js_max(_maxima(cpu_util)),
                avg_memory_utilization=_calculate_average(mem_util),
                max_memory_utilization=_js_max(_maxima(mem_util)),
            )
        except Exception as error:
            logger.warning("Failed to get metrics for service %s: %r", service_name, error)
            return ServiceMetricsData()

    def _get_metric_statistics(
        self,
        cluster_name: str,
        metric_name: str,
        start_time: datetime,
        end_time: datetime,
        service_name: str | None = None,
    ) -> list[dict[str, Any]]:
        dimensions = [{"Name": "ClusterName", "Value": cluster_name}]
        if service_name:
            dimensions.append({"Name": "ServiceName", "Value": service_name})

        try:
            response = cloudwatch_client.get_metric_statistics(
                Namespace="AWS/ECS",
                MetricName=metric_name,
                Dimensions=dimensions,
                StartTime=start_time,
                EndTime=end_time,
                Period=3600,  # 1 hour
                Statistics=["Average", "Maximum"],
            )
            return list(response.get("Datapoints") or [])
        except Exception as error:
            logger.warning("No metrics available for %s: %r", metric_name, error)
            return []

    def _get_service_auto_scaling(self, service_arn: str) -> AutoScalingConfig:
        try:
            resource_id = self._extract_resource_id_from_arn(service_arn)
            response = auto_scaling_client.describe_scalable_targets(
                ServiceNamespace="ecs", ResourceIds=[resource_id]
            )
            targets = response.get("ScalableTargets") or []
            target = targets[0] if targets else None
            if not target:
                return AutoScalingConfig(enabled=False)

            # Get scaling policies
            policies_response = auto_scaling_client.describe_scaling_policies(
                ServiceNamespace="ecs", ResourceId=resource_id
            )
            policies = policies_response.get("ScalingPolicies") or []

            def tracking(policy: dict[str, Any]) -> dict[str, Any]:
                return policy.get("TargetTrackingScalingPolicyConfiguration") or {}

            def find(metric_type: str) -> dict[str, Any] | None:
                return next(
                    (
                        p
                        for p in policies
                        if (tracking(p).get("PredefinedMetricSpecification") or {}).get(
                            "PredefinedMetricType"
                        )
                        == metric_type
                    ),
                    None,
                )

            cpu_policy = find("ECSServiceAverageCPUUtilization")
            memory_policy = find("ECSServiceAverageMemoryUtilization")

            return AutoScalingConfig(
                enabled=True,
                min_capacity=target.get("MinCapacity"),
                max_capacity=target.get("MaxCapacity"),
                target_cpu=tracking(cpu_policy).get("TargetValue") if cpu_policy else None,
                target_memory=tracking(memory_policy).get("TargetValue") if memory_policy else None,
            )
        except Exception:
            return AutoScalingConfig(enabled=False)

    @staticmethod
    def _extract_resource_id_from_arn(service_arn: str) -> str:
        # Convert service ARN to auto-scaling resource ID
        # arn:aws:ecs:region:account-id:service/cluster-name/service-name
        # -> service/cluster-name/service-name
        return service_arn.split(":")[-1]

    def _get_container_instances(self, cluster_arn: str) -> list[dict[str, Any]]:
        try:
            instance_arns: list[str] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {"cluster": cluster_arn, "maxResults": 100}
                if next_token:
                    params["nextToken"] = next_token
                list_response = ecs_client.list_container_instances(**params)
                instance_arns.extend(list_response.get("containerInstanceArns") or [])
                next_token = list_response.get("nextToken")
                if not next_token:
                    break
            if not instance_arns:
                return []

            instances: list[dict[str, Any]] = []
            for i in range(0, len(instance_arns), 100):
                describe_response = ecs_client.describe_container_instances(
                    cluster=cluster_arn, containerInstances=instance_arns[i : i + 100]
                )
                instances.extend(describe_response.get("containerInstances") or [])
            return instances
        except Exception as error:
            logger.warning(
                "Failed to get container instances for cluster %s: %r", cluster_arn, error
            )
            return []

    def _get_task_definition(self, task_definition_arn: str) -> dict[str, Any] | None:
        try:
            response = ecs_client.describe_task_definition(taskDefinition=task_definition_arn)
            return response.get("taskDefinition") or None
        except Exception as error:
            logger.warning("Failed to get task definition %s: %r", task_definition_arn, error)
            return None

    @staticmethod
    def _estimate_ec2_instance_cost(instance: dict[str, Any]) -> float:
        # Estimate EC2 instance cost based on instance type
        # This is a simplified calculation
        return 50  # Default $50/month per instance

    def _estimate_service_cost(self, service: dict[str, Any]) -> PriceQuote:
        launch_type = service.get("launchType") or "EC2"
        task_count = service.get("runningCount") or 0

        if launch_type == "FARGATE":
            # Get task definition to calculate Fargate cost
            task_definition = service.get("taskDefinition")
            if task_definition:
                task_def = self._get_task_definition(task_definition)
                if task_def:
                    cpu = _parse_int(task_def.get("cpu") or "256")
                    memory_mb = _parse_int(task_def.get("memory") or "512")
                    runtime_platform = task_def.get("runtimePlatform") or {}
                    arch: Literal["x86_64", "arm64"] = (
                        "arm64"
                        if runtime_platform.get("cpuArchitecture") == "ARM64"
                        else "x86_64"
                    )
                    task_quote = self._estimate_task_cost(
                        "FARGATE", js_str(cpu), js_str(memory_mb), arch
                    )
                    return PriceQuote(task_quote.price * task_count, task_quote.source)
            return legacy_price(task_count * 30)  # Fallback estimate
        # EC2 launch type - cost is attributed to cluster
        return legacy_price(0)

    def _estimate_task_cost(
        self,
        launch_type: str,
        cpu: str,
        memory: str,
        architecture: Literal["x86_64", "arm64"] = "x86_64",
    ) -> PriceQuote:
        if launch_type != "FARGATE":
            return legacy_price(0)  # EC2 costs are at cluster level

        try:
            region = scan_region()
            vcpu_quote = self._pricing_service.quote_fargate_price("vcpu", region, architecture)
            memory_quote = self._pricing_service.quote_fargate_price(
                "memory", region, architecture
            )
            cpu_units = _parse_int(cpu) / 1024  # Convert to vCPUs
            memory_gb = _parse_int(memory) / 1024  # Convert to GB

            hourly_cost = cpu_units * vcpu_quote.price + memory_gb * memory_quote.price
            # Monthly cost (730 hours/month)
            return PriceQuote(hourly_cost * 730, combined_source(vcpu_quote, memory_quote))
        except Exception as error:
            logger.warning("Failed to get Fargate pricing, using estimate: %r", error)
            # Fallback pricing
            cpu_units = _parse_int(cpu) / 1024
            memory_gb = _parse_int(memory) / 1024
            vcpu_rate = 0.03238 if architecture == "arm64" else 0.04048
            mem_rate = 0.00356 if architecture == "arm64" else 0.004445
            return legacy_price((cpu_units * vcpu_rate + memory_gb * mem_rate) * 730)

    def _generate_service_recommendations(
        self, service: ServiceAnalysis
    ) -> list[RightSizingRecommendation]:
        recommendations: list[RightSizingRecommendation] = []
        m = service.metrics
        running = service.running_count

        # Underutilized service
        if m.avg_cpu_utilization < 20 and m.avg_memory_utilization < 20 and running > 1:
            recommended_count = max(1, math.ceil(running / 2))
            savings = (service.monthly_cost * (running - recommended_count)) / running
            cpu_text = to_fixed(m.avg_cpu_utilization, 1)
            mem_text = to_fixed(m.avg_memory_utilization, 1)

            recommendations.append(
                RightSizingRecommendation(
                    resource_id=service.service_name,
                    resource_type="ECS Service",
                    current_configuration=(
                        f"{running} tasks ({cpu_text}% CPU, {mem_text}% Memory)"
                    ),
                    recommended_configuration=(
                        f"{recommended_count} tasks - Reduce due to low utilization"
                    ),
                    estimated_monthly_savings=savings,
                    price_source=service.price_source,
                    confidence="high",
                    reasoning=(
                        f"Service {service.service_name} is underutilized with average CPU at "
                        f"{cpu_text}% and memory at {mem_text}%. Recommend reducing from "
                        f"{running} to {recommended_count} tasks."
                    ),
                    metrics={
                        "avgCPU": m.avg_cpu_utilization,
                        "avgMemory": m.avg_memory_utilization,
                        "percentage": ((running - recommended_count) / running) * 100,
                        "averageUtilization": (m.avg_cpu_utilization + m.avg_memory_utilization)
                        / 2,
                        "peakUtilization": max(m.max_cpu_utilization, m.max_memory_utilization),
                    },
                )
            )

        # Idle service (0 tasks)
        if service.desired_count == 0 and running == 0:
            recommendations.append(
                RightSizingRecommendation(
                    resource_id=service.service_name,
                    resource_type="ECS",
                    current_configuration=(
                        f"Service: {service.service_name}, desiredCount: 0, "
                        f"status: {service.status}"
                    ),
                    recommended_configuration="Delete unused service",
                    estimated_monthly_savings=10,
                    price_source="legacy-table",
                    confidence="high",
                    reasoning=(
                        "Service has 0 desired count and is not running any tasks. Consider "
                        "deletion if no longer needed."
                    ),
                    metrics={
                        "cpuUtilization": 0,
                        "memoryUtilization": 0,
                        "networkUtilization": 0,
                        "storageUtilization": 0,
                    },
                )
            )

        # Auto-scaling recommendation
        if not service.auto_scaling.enabled and running > 3:
            recommended_min = max(1, math.floor(running / 2))
            recommendations.append(
                RightSizingRecommendation(
                    resource_id=service.service_name,
                    resource_type="ECS",
                    current_configuration=(
                        f"Service: {service.service_name}, taskCount: {running}, "
                        "autoScaling: disabled"
                    ),
                    recommended_configuration=(
                        f"Enable auto-scaling with minCapacity: {recommended_min}, "
                        f"maxCapacity: {running}, targetCPU: 70%"
                    ),
                    estimated_monthly_savings=service.monthly_cost * 0.3,
                    evidence="share",
                    price_source=service.price_source,
                    confidence="medium",
                    reasoning=(
                        "Service has multiple tasks without auto-scaling. Enable auto-scaling to "
                        "optimize costs during low-traffic periods."
                    ),
                    metrics={
                        "cpuUtilization": m.avg_cpu_utilization,
                        "memoryUtilization": m.avg_memory_utilization,
                        "averageUtilization": (m.avg_cpu_utilization + m.avg_memory_utilization)
                        / 2,
                        "peakUtilization": max(m.max_cpu_utilization, m.max_memory_utilization),
                    },
                )
            )

        return recommendations

    def _generate_task_recommendations(
        self, task: TaskAnalysis
    ) -> list[RightSizingRecommendation]:
        recommendations: list[RightSizingRecommendation] = []
        task_cpu = _parse_int(task.cpu)

        # Over-provisioned CPU
        if task_cpu > 2048 and task.metrics.avg_cpu_utilization < 30:
            recommended_cpu = max(256, math.floor(task_cpu / 2))
            savings = (task.monthly_cost * (task_cpu - recommended_cpu)) / task_cpu

            recommendations.append(
                RightSizingRecommendation(
                    resource_id=task.task_arn,
                    resource_type="ECS",
                    current_configuration=(
                        f"CPU: {task.cpu}, Memory: {task.memory}, LaunchType: {task.launch_type}"
                    ),
                    recommended_configuration=(
                        f"CPU: {recommended_cpu} - Reduce CPU allocation due to low utilization"
                    ),
                    estimated_monthly_savings=savings,
                    price_source=task.price_source,
                    confidence="medium",
                    reasoning=(
                        f"Task has {task.cpu} CPU units but avg "
                        f"{to_fixed(task.metrics.avg_cpu_utilization, 1)}% utilization. Can "
                        f"reduce to {recommended_cpu} units."
                    ),
                    metrics={
                        "cpuUtilization": task.metrics.avg_cpu_utilization,
                        "memoryUtilization": task.metrics.avg_memory_utilization,
                        "averageUtilization": task.metrics.avg_cpu_utilization,
                        "peakUtilization": task.metrics.avg_cpu_utilization * 1.5,
                    },
                )
            )

        return recommendations

    @staticmethod
    def _detect_service_waste(service: ServiceAnalysis) -> WasteDetectionResult | None:
        m = service.metrics

        # Idle service
        if service.desired_count == 0 and service.running_count == 0:
            return WasteDetectionResult(
                resource_id=service.service_name,
                resource_type="ECS_SERVICE",
                waste_type="idle",
                severity="medium",
                estimated_monthly_cost=10,
                price_source="legacy-table",
                description=(
                    f'ECS service "{service.service_name}" has 0 desired count and no running '
                    "tasks"
                ),
                recommendation=(
                    "Delete the service if no longer needed, or update service if it was scaled "
                    "down temporarily"
                ),
                auto_remediable=False,
            )

        # Underutilized service
        if (
            m.avg_cpu_utilization < 15
            and m.avg_memory_utilization < 15
            and service.running_count > 0
        ):
            return WasteDetectionResult(
                resource_id=service.service_name,
                resource_type="ECS_SERVICE",
                waste_type="oversized",
                severity="medium",
                estimated_monthly_cost=service.monthly_cost,
                price_source=service.price_source,
                description=(
                    f'ECS service "{service.service_name}" is significantly underutilized '
                    f"(CPU: {to_fixed(m.avg_cpu_utilization, 1)}%, "
                    f"Memory: {to_fixed(m.avg_memory_utilization, 1)}%)"
                ),
                recommendation=(
                    "Reduce task count, rightsize task definition (CPU/memory), or consider "
                    "consolidating with other services"
                ),
                auto_remediable=False,
            )

        return None
