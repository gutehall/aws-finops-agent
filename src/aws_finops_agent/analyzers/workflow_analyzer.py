"""Workflow Services Analyzer.

Analyzes Step Functions state machines, EventBridge rules and EventBridge archives.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.identity import is_excluded
from aws_finops_agent.models import OptimizationRecommendation
from aws_finops_agent.utils.js_number import js_str, to_fixed

logger = logging.getLogger(__name__)

sfn_client = regional_client("stepfunctions")
event_bridge_client = regional_client("events")
cloudwatch_client = regional_client("cloudwatch")

# Step Functions and EventBridge pricing data (us-east-1 list prices)
WORKFLOW_PRICING: dict[str, float] = {
    "STEP_FUNCTIONS_STATE_TRANSITION_STANDARD": 0.000025,  # $0.025 per 1,000 state transitions
    # Express bills per request and per GB-second of duration, not per transition.
    "STEP_FUNCTIONS_EXPRESS_REQUEST": 0.000001,  # $1.00 per million requests
    "STEP_FUNCTIONS_EXPRESS_GB_SECOND": 0.00001667,  # first tier, per GB-second
    "EVENTBRIDGE_REQUESTS": 0.000001,  # $1.00 per million requests
    "EVENTBRIDGE_CUSTOM_BUS_INGESTION": 0.000001,  # $1.00 per million events ingested
    "EVENTBRIDGE_THIRD_PARTY_EVENTS": 0.000002,  # $2.00 per million events from third-party SaaS
    "EVENTBRIDGE_ARCHIVE_STORAGE_GB_MONTH": 0.10,  # $0.10 per GB-month of archived events
}

StateMachineType = Literal["STANDARD", "EXPRESS"]

# Assumptions behind the state machine cost (the definition is not parsed): the number of
# state transitions per execution, and the memory Express bills (64 MB is the minimum).
# Costs built on them are graded share.
_ASSUMED_STATES_PER_EXECUTION = 5
_EXPRESS_BILLED_GB = 64 / 1024
_METRIC_WINDOW_DAYS = 7


@dataclass
class StepFunctionMetrics:
    state_machine_arn: str
    state_machine_name: str
    state_machine_type: str
    executions_started: float
    executions_succeeded: float
    executions_failed: float
    executions_aborted: float
    executions_timed_out: float
    average_execution_time: float
    state_transitions: float
    tags: dict[str, str]
    monthly_cost: float
    analysis_date: str
    # False when ExecutionsStarted had no datapoints: use unknown, not zero.
    measured: bool = True
    # False when ExecutionTime had no datapoints: duration unknown, not "very short".
    duration_measured: bool = True


@dataclass
class EventBridgeMetrics:
    rule_name: str
    rule_arn: str
    event_bus_name: str
    state: str
    invocations: float
    matched_events: float
    failed_invocations: float
    average_processing_time: float
    tags: dict[str, str]
    monthly_cost: float
    analysis_date: str
    # False when MatchedEvents had no datapoints: use unknown, not zero.
    measured: bool = True


def analyze_workflow_services() -> list[OptimizationRecommendation]:
    logger.info("Starting Step Functions and EventBridge analysis...")
    recommendations = [
        *_analyze_step_functions(),
        *_analyze_event_bridge_rules(),
        *_analyze_event_bridge_archives(),
    ]
    logger.info(
        "Generated %d workflow service optimization recommendations", len(recommendations)
    )
    return recommendations


def _analyze_step_functions() -> list[OptimizationRecommendation]:
    logger.info("Analyzing Step Functions state machines...")
    state_machines = _get_all_state_machines()
    logger.info("Found %d state machines to analyze", len(state_machines))
    recommendations: list[OptimizationRecommendation] = []
    for state_machine in state_machines:
        if not state_machine.get("stateMachineArn"):
            continue
        try:
            recommendation = _analyze_step_function(_get_step_function_metrics(state_machine))
            if recommendation:
                recommendations.append(recommendation)
        except Exception as error:
            skip_failed_resource("Workflow", state_machine.get("name"), error)
    return recommendations


def _analyze_event_bridge_rules() -> list[OptimizationRecommendation]:
    logger.info("Analyzing EventBridge rules...")
    rules = _get_all_event_bridge_rules()
    logger.info("Found %d EventBridge rules to analyze", len(rules))
    recommendations: list[OptimizationRecommendation] = []
    for rule in rules:
        if not rule.get("Name"):
            continue
        try:
            recommendation = _analyze_event_bridge_rule(_get_event_bridge_metrics(rule))
            if recommendation:
                recommendations.append(recommendation)
        except Exception as error:
            skip_failed_resource("Workflow", rule.get("Name"), error)
    return recommendations


def _analyze_event_bridge_archives() -> list[OptimizationRecommendation]:
    logger.info("Analyzing EventBridge archives...")
    archives = _get_all_event_bridge_archives()
    logger.info("Found %d EventBridge archives to analyze", len(archives))
    return [rec for archive in archives if (rec := _analyze_event_bridge_archive(archive))]


def _get_all_event_bridge_archives() -> list[dict[str, Any]]:
    archives: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"Limit": 100}
        if next_token:
            params["NextToken"] = next_token
        response = event_bridge_client.list_archives(**params)
        archives.extend(response.get("Archives") or [])
        next_token = response.get("NextToken")
        if not next_token:
            break
    return archives


def _analyze_event_bridge_archive(archive: dict[str, Any]) -> OptimizationRecommendation | None:
    """An archive with no retention (`RetentionDays` unset or 0) keeps every event forever."""
    name = archive.get("ArchiveName")
    if not name or archive.get("RetentionDays"):
        return None
    size_gb = (archive.get("SizeBytes") or 0) / (1024 * 1024 * 1024)
    monthly_cost = size_gb * WORKFLOW_PRICING["EVENTBRIDGE_ARCHIVE_STORAGE_GB_MONTH"]
    return OptimizationRecommendation(
        resource_id=name,
        resource_type="EVENTBRIDGE",
        action_type="MODIFY",
        estimated_monthly_savings=monthly_cost * 0.5,  # Assume 50% with retention
        evidence="share",
        confidence="MEDIUM",
        reasoning=(
            f"EventBridge archive has no retention and keeps events forever "
            f"({to_fixed(size_gb, 2)} GB, {js_str(archive.get('EventCount') or 0)} events "
            "stored). Set a retention period (e.g., 30 days) so old events are deleted."
        ),
        auto_executable=False,
        current_configuration={"retentionDays": "Never", "sizeGB": size_gb},
        recommended_configuration={"retentionDays": 30},
        tags={},
    )


def _get_all_state_machines() -> list[dict[str, Any]]:
    state_machines: list[dict[str, Any]] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"maxResults": 100}
        if next_token:
            params["nextToken"] = next_token
        response = sfn_client.list_state_machines(**params)
        state_machines.extend(response.get("stateMachines") or [])
        next_token = response.get("nextToken")
        if not next_token:
            break
    return state_machines


def _get_all_event_buses() -> list[str]:
    names: list[str] = []
    next_token: str | None = None
    while True:
        params: dict[str, Any] = {"Limit": 100}
        if next_token:
            params["NextToken"] = next_token
        response = event_bridge_client.list_event_buses(**params)
        names.extend(b["Name"] for b in response.get("EventBuses") or [] if b.get("Name"))
        next_token = response.get("NextToken")
        if not next_token:
            break
    return names


def _get_all_event_bridge_rules() -> list[dict[str, Any]]:
    """The rules of every event bus in the region, not only the default bus."""
    rules: list[dict[str, Any]] = []
    for bus in _get_all_event_buses() or ["default"]:
        next_token: str | None = None
        while True:
            params: dict[str, Any] = {"EventBusName": bus, "Limit": 50}
            if next_token:
                params["NextToken"] = next_token
            response = event_bridge_client.list_rules(**params)
            rules.extend(
                {**rule, "EventBusName": rule.get("EventBusName") or bus}
                for rule in response.get("Rules") or []
            )
            next_token = response.get("NextToken")
            if not next_token:
                break
    return rules


def _sum(datapoints: list[dict[str, Any]]) -> float:
    return sum(dp.get("Sum") or 0 for dp in datapoints)


def _get_step_function_metrics(state_machine: dict[str, Any]) -> StepFunctionMetrics:
    name: str = state_machine.get("name") or ""
    arn: str = state_machine["stateMachineArn"]

    details = sfn_client.describe_state_machine(stateMachineArn=arn)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    def metric(metric_name: str) -> list[dict[str, Any]]:
        return _get_step_function_metric(arn, metric_name, start_time, end_time)

    started = metric("ExecutionsStarted")
    total_started = _sum(started)
    total_succeeded = _sum(metric("ExecutionsSucceeded"))
    total_failed = _sum(metric("ExecutionsFailed"))
    total_aborted = _sum(metric("ExecutionsAborted"))
    total_timed_out = _sum(metric("ExecutionsTimedOut"))
    execution_time = metric("ExecutionTime")
    avg_execution_time = (
        sum(dp.get("Average") or 0 for dp in execution_time) / len(execution_time)
        if execution_time
        else 0
    )

    # Estimate state transitions (simplified - actual would need definition analysis)
    total_state_transitions = total_started * _ASSUMED_STATES_PER_EXECUTION
    kind: StateMachineType = "EXPRESS" if details.get("type") == "EXPRESS" else "STANDARD"
    monthly_cost = _monthly_type_cost(kind, total_started, avg_execution_time)

    return StepFunctionMetrics(
        state_machine_arn=state_machine["stateMachineArn"],
        state_machine_name=name,
        state_machine_type=details.get("type") or "STANDARD",
        executions_started=total_started,
        executions_succeeded=total_succeeded,
        executions_failed=total_failed,
        executions_aborted=total_aborted,
        executions_timed_out=total_timed_out,
        average_execution_time=avg_execution_time,
        state_transitions=total_state_transitions,
        tags={},  # Tags would need ListTagsForResource API call
        monthly_cost=monthly_cost,
        analysis_date=datetime.now(timezone.utc).isoformat(),
        measured=bool(started),
        duration_measured=bool(execution_time),
    )


def _get_event_bridge_metrics(rule: dict[str, Any]) -> EventBridgeMetrics:
    rule_name: str = rule["Name"]

    details = event_bridge_client.describe_rule(Name=rule_name)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)

    event_bus_name: str = rule.get("EventBusName") or "default"

    def metric(metric_name: str) -> list[dict[str, Any]]:
        return _get_event_bridge_metric(
            rule_name, event_bus_name, metric_name, start_time, end_time
        )

    total_invocations = _sum(metric("Invocations"))
    matched = metric("MatchedEvents")
    total_matched_events = _sum(matched)
    total_failed_invocations = _sum(metric("FailedInvocations"))

    return EventBridgeMetrics(
        rule_name=rule_name,
        rule_arn=rule.get("Arn") or "",
        event_bus_name=event_bus_name,
        state=details.get("State") or "DISABLED",
        invocations=total_invocations,
        matched_events=total_matched_events,
        failed_invocations=total_failed_invocations,
        average_processing_time=0,  # Would need X-Ray tracing for accurate measurement
        tags={},  # Would need separate API call to get tags
        # Rules are not billed: EventBridge charges for events published to a bus (and AWS
        # service events on the default bus are free), so a rule itself costs nothing.
        monthly_cost=0,
        analysis_date=datetime.now(timezone.utc).isoformat(),
        measured=bool(matched),
    )


def _get_step_function_metric(
    state_machine_arn: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/States",
        MetricName=metric_name,
        Dimensions=[{"Name": "StateMachineArn", "Value": state_machine_arn}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Sum", "Average"],
    )
    return list(response.get("Datapoints") or [])


def _get_event_bridge_metric(
    rule_name: str,
    event_bus_name: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    # Rules on a custom bus publish metrics with the EventBusName dimension as well.
    dimensions = [{"Name": "RuleName", "Value": rule_name}]
    if event_bus_name != "default":
        dimensions.insert(0, {"Name": "EventBusName", "Value": event_bus_name})
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/Events",
        MetricName=metric_name,
        Dimensions=dimensions,
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Sum", "Average"],
    )
    return list(response.get("Datapoints") or [])


def _analyze_step_function(metrics: StepFunctionMetrics) -> OptimizationRecommendation | None:
    # Skip state machines with exclusion tags
    if is_excluded(metrics.tags):
        return None

    # Dead state machine detection
    if _is_dead_state_machine(metrics):
        return OptimizationRecommendation(
            resource_id=metrics.state_machine_name,
            resource_type="STEP_FUNCTIONS",
            current_configuration={
                "stateMachineType": metrics.state_machine_type,
                "executionsStarted": metrics.executions_started,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={},
            estimated_monthly_savings=metrics.monthly_cost,
            evidence="share",
            confidence="MEDIUM",
            action_type="TERMINATE",
            reasoning=(
                f"State machine has started {js_str(metrics.executions_started)} executions in "
                "the last 7 days. Consider removing if no longer needed."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    # High failure rate detection
    if _has_high_failure_rate(metrics):
        total_executions = metrics.executions_started
        failed_executions = (
            metrics.executions_failed + metrics.executions_aborted + metrics.executions_timed_out
        )
        failure_rate = (
            to_fixed(failed_executions / total_executions * 100, 1)
            if total_executions > 0
            else "0"
        )
        return OptimizationRecommendation(
            resource_id=metrics.state_machine_name,
            resource_type="STEP_FUNCTIONS",
            current_configuration={
                "executionFailureRate": failure_rate + "%",
                "totalFailures": failed_executions,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={
                "executionFailureRate": "Target <5%",
                "errorHandling": "Review error handling and retry policies",
            },
            estimated_monthly_savings=0,  # Indirect savings through improved reliability
            confidence="MEDIUM",
            action_type="MODIFY",
            reasoning=(
                f"State machine has {failure_rate}% execution failure rate. High failure rates "
                "can increase costs through unnecessary state transitions and may indicate "
                "workflow design issues."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    # Express vs Standard type optimization
    if _should_optimize_state_machine_type(metrics):
        current_type = metrics.state_machine_type
        recommended_type: StateMachineType = "EXPRESS" if current_type == "STANDARD" else "STANDARD"
        savings = _calculate_state_machine_type_savings(metrics, recommended_type)
        if savings > 0.1:  # Only recommend if savings > $0.10/month
            return OptimizationRecommendation(
                resource_id=metrics.state_machine_name,
                resource_type="STEP_FUNCTIONS",
                current_configuration={
                    "stateMachineType": current_type,
                    "averageExecutionTime": metrics.average_execution_time,
                    "monthlyCost": metrics.monthly_cost,
                },
                recommended_configuration={"stateMachineType": recommended_type},
                estimated_monthly_savings=savings,
                evidence="share",  # assumed transitions per execution and Express memory
                confidence="MEDIUM",
                action_type="MODIFY",
                reasoning=_get_state_machine_type_optimization_reasoning(metrics, recommended_type),
                auto_executable=False,
                tags=metrics.tags,
            )

    return None


def _analyze_event_bridge_rule(metrics: EventBridgeMetrics) -> OptimizationRecommendation | None:
    # Skip rules with exclusion tags
    if is_excluded(metrics.tags):
        return None

    # Dead rule detection
    if _is_dead_rule(metrics):
        return OptimizationRecommendation(
            resource_id=metrics.rule_name,
            resource_type="EVENTBRIDGE",
            current_configuration={
                "state": metrics.state,
                "eventBusName": metrics.event_bus_name,
                "matchedEvents": metrics.matched_events,
            },
            recommended_configuration={},
            estimated_monthly_savings=0,  # rules are not billed
            confidence="MEDIUM",
            action_type="TERMINATE",
            reasoning=(
                f"EventBridge rule has matched {js_str(metrics.matched_events)} events in the "
                f"last {_METRIC_WINDOW_DAYS} days and is currently {metrics.state}. Consider "
                "removing if no longer needed."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    # Disabled but active rule detection
    if _is_disabled_but_active_rule(metrics):
        return OptimizationRecommendation(
            resource_id=metrics.rule_name,
            resource_type="EVENTBRIDGE",
            current_configuration={
                "state": metrics.state,
                "matchedEvents": metrics.matched_events,
                "invocations": metrics.invocations,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={"state": "Consider enabling or removing"},
            estimated_monthly_savings=0,  # a configuration issue, not a cost
            confidence="MEDIUM",
            action_type="MODIFY",
            reasoning=(
                f"Rule is disabled but still receiving {js_str(metrics.matched_events)} matched "
                "events. This may indicate configuration issues or the rule should be "
                "re-enabled."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    # High failure rate detection
    if _has_high_event_bridge_failure_rate(metrics):
        failure_rate = (
            to_fixed(metrics.failed_invocations / metrics.invocations * 100, 1)
            if metrics.invocations > 0
            else "0"
        )
        return OptimizationRecommendation(
            resource_id=metrics.rule_name,
            resource_type="EVENTBRIDGE",
            current_configuration={
                "invocationFailureRate": failure_rate + "%",
                "totalFailures": metrics.failed_invocations,
                "monthlyCost": metrics.monthly_cost,
            },
            recommended_configuration={
                "invocationFailureRate": "Target <5%",
                "targetConfiguration": "Review target configurations and permissions",
            },
            estimated_monthly_savings=0,  # Indirect savings through improved reliability
            confidence="MEDIUM",
            action_type="MODIFY",
            reasoning=(
                f"Rule has {failure_rate}% invocation failure rate. High failure rates may "
                "indicate target configuration issues and can impact system reliability."
            ),
            auto_executable=False,
            tags=metrics.tags,
        )

    return None


def _is_dead_state_machine(metrics: StepFunctionMetrics) -> bool:
    return metrics.measured and metrics.executions_started == 0


def _has_high_failure_rate(metrics: StepFunctionMetrics) -> bool:
    if metrics.executions_started == 0:
        return False
    failed = metrics.executions_failed + metrics.executions_aborted + metrics.executions_timed_out
    return failed / metrics.executions_started > 0.1  # More than 10% failure rate


def _should_optimize_state_machine_type(metrics: StepFunctionMetrics) -> bool:
    # Express workflows suit high-volume, short-duration workflows; Standard workflows suit
    # long-running, auditable workflows.
    if not metrics.duration_measured:
        return False
    if metrics.state_machine_type == "STANDARD":
        # Consider Express if executions are frequent and short (< 5 seconds)
        return metrics.executions_started > 100 and metrics.average_execution_time < 5000
    if metrics.state_machine_type == "EXPRESS":
        # Consider Standard if executions are long-running (> 5 minutes)
        return metrics.average_execution_time > 300000
    return False


def _monthly_type_cost(
    kind: StateMachineType, executions: float, avg_execution_ms: float
) -> float:
    """Monthly cost of the window's executions, extrapolated to 30 days. Standard bills
    state transitions (assumed per execution); Express bills requests and GB-seconds.
    """
    if kind == "STANDARD":
        window_cost = (
            executions
            * _ASSUMED_STATES_PER_EXECUTION
            * WORKFLOW_PRICING["STEP_FUNCTIONS_STATE_TRANSITION_STANDARD"]
        )
    else:
        window_cost = executions * (
            WORKFLOW_PRICING["STEP_FUNCTIONS_EXPRESS_REQUEST"]
            + (avg_execution_ms / 1000)
            * _EXPRESS_BILLED_GB
            * WORKFLOW_PRICING["STEP_FUNCTIONS_EXPRESS_GB_SECOND"]
        )
    return window_cost * (30 / _METRIC_WINDOW_DAYS)


def _calculate_state_machine_type_savings(
    metrics: StepFunctionMetrics, new_type: StateMachineType
) -> float:
    current: StateMachineType = (
        "EXPRESS" if metrics.state_machine_type == "EXPRESS" else "STANDARD"
    )
    return _monthly_type_cost(
        current, metrics.executions_started, metrics.average_execution_time
    ) - _monthly_type_cost(new_type, metrics.executions_started, metrics.average_execution_time)


def _get_state_machine_type_optimization_reasoning(
    metrics: StepFunctionMetrics, new_type: StateMachineType
) -> str:
    if new_type == "EXPRESS":
        return (
            f"State machine has {js_str(metrics.executions_started)} short executions (avg "
            f"{js_str(metrics.average_execution_time)}ms). Express workflows bill per request "
            "and duration instead of per state transition, which costs less for high-volume, "
            "short-duration workflows."
        )
    return (
        f"State machine has long-running executions (avg "
        f"{js_str(metrics.average_execution_time)}ms). Standard workflows provide better value "
        "and full execution history for longer workflows."
    )


def _is_dead_rule(metrics: EventBridgeMetrics) -> bool:
    return metrics.measured and metrics.matched_events == 0 and metrics.state == "ENABLED"


def _is_disabled_but_active_rule(metrics: EventBridgeMetrics) -> bool:
    return metrics.state == "DISABLED" and metrics.matched_events > 0


def _has_high_event_bridge_failure_rate(metrics: EventBridgeMetrics) -> bool:
    if metrics.invocations == 0:
        return False
    return metrics.failed_invocations / metrics.invocations > 0.1  # More than 10% failure rate
