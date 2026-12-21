"""API Gateway Analyzer.

Analyzes REST API stages for HTTP API migration, low-hit caches, unused stages and error
rates. HTTP and WebSocket APIs (apigatewayv2) are checked for unused stages.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.analyzers.partial_failures import skip_failed_resource
from aws_finops_agent.aws.scan_scope import regional_client, scan_region
from aws_finops_agent.config import get_config
from aws_finops_agent.identity import is_excluded
from aws_finops_agent.models import OptimizationRecommendation, PriceSource
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    combined_source,
    get_pricing_service,
    legacy_price,
)
from aws_finops_agent.utils.js_number import js_div, js_round, js_str, to_fixed

logger = logging.getLogger(__name__)

api_gateway_client = regional_client("apigateway")
api_gateway_v2_client = regional_client("apigatewayv2")
cloudwatch_client = regional_client("cloudwatch")

# Legacy API Gateway pricing data - fallback only
LEGACY_API_GATEWAY_PRICING: dict[str, float] = {
    "REST_API_REQUESTS": 0.0000035,  # $3.50 per million requests
    "HTTP_API_REQUESTS": 0.0000010,  # $1.00 per million requests
    "WEBSOCKET_REQUESTS": 0.0000012,  # $1.20 per million messages
    "CACHING_HOUR": 0.02,  # $0.02 per hour for 0.5GB cache
    "DATA_TRANSFER": 0.09,  # $0.09 per GB for first 10TB
}

PricingType = Literal["restApiRequests", "httpApiRequests", "caching", "dataTransfer"]

# Price List usage types for the dynamically priced types.
_DYNAMIC_USAGE_TYPES: dict[str, str] = {
    "restApiRequests": "ApiGatewayRequest",
    "httpApiRequests": "ApiGatewayHttpApi",
    "caching": "ApiGatewayCacheUsage:0.5GB",
}


@dataclass
class ApiGatewayMetrics:
    api_id: str
    api_name: str
    api_type: str
    stage: str
    request_count: float
    cache_hit_count: float
    cache_miss_count: float
    integration_latency: float
    latency: float
    error_count: float
    client_error_count: float
    server_error_count: float
    data_processed: float
    tags: dict[str, str]
    monthly_cost: float
    price_source: PriceSource
    analysis_date: str
    # False when the Count metric had no datapoints: traffic unknown, not zero.
    measured: bool = True


def _get_api_gateway_pricing(pricing_type: PricingType, region: str) -> PriceQuote:
    """API Gateway pricing with dynamic pricing support."""
    dynamic_enabled = get_config("ENABLE_DYNAMIC_PRICING")
    if dynamic_enabled is not None and dynamic_enabled.lower() == "true":
        try:
            if pricing_type == "dataTransfer":
                # Data transfer is typically part of general AWS data transfer pricing
                return legacy_price(LEGACY_API_GATEWAY_PRICING["DATA_TRANSFER"])
            quote = get_pricing_service().quote_on_demand_price(
                "AmazonApiGateway", _DYNAMIC_USAGE_TYPES[pricing_type], region
            )
            if pricing_type == "caching":
                # The service quotes hourly rates per month (730 h); callers want per hour.
                quote = PriceQuote(quote.price / 730, quote.source)
            logger.info(
                "Dynamic API Gateway pricing: %s in %s = $%s", pricing_type, region, quote.price
            )
            return quote
        except Exception as error:
            logger.warning("Failed to fetch dynamic API Gateway pricing, using legacy: %s", error)
            return legacy_price(_get_legacy_api_gateway_price(pricing_type))
    return legacy_price(_get_legacy_api_gateway_price(pricing_type))


def _get_legacy_api_gateway_price(pricing_type: str) -> float:
    return {
        "restApiRequests": LEGACY_API_GATEWAY_PRICING["REST_API_REQUESTS"],
        "httpApiRequests": LEGACY_API_GATEWAY_PRICING["HTTP_API_REQUESTS"],
        "caching": LEGACY_API_GATEWAY_PRICING["CACHING_HOUR"],
        "dataTransfer": LEGACY_API_GATEWAY_PRICING["DATA_TRANSFER"],
    }.get(pricing_type, 0)


def analyze_api_gateways() -> list[OptimizationRecommendation]:
    logger.info("Starting API Gateway analysis...")
    apis = _get_all_rest_apis()
    logger.info("Found %d REST APIs to analyze", len(apis))

    recommendations: list[OptimizationRecommendation] = []
    for api in apis:
        if not api.get("id"):
            continue
        try:
            for stage in _get_api_stages(api["id"]):
                metrics = _get_api_gateway_metrics(api, stage)
                recommendations.extend(_analyze_api_gateway(api, stage, metrics))
        except Exception as error:
            skip_failed_resource("API Gateway", api.get("name"), error)

    recommendations.extend(_analyze_v2_apis())

    logger.info("Generated %d API Gateway optimization recommendations", len(recommendations))
    return recommendations


def _get_all_rest_apis() -> list[dict[str, Any]]:
    apis: list[dict[str, Any]] = []
    position: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 25}
        if position:
            params["position"] = position
        response = api_gateway_client.get_rest_apis(**params)
        apis.extend(a for a in response.get("items") or [] if a.get("name"))
        position = response.get("position")
        if not position:
            break
    return apis


def _get_api_stages(api_id: str) -> list[dict[str, Any]]:
    response = api_gateway_client.get_stages(restApiId=api_id)
    return list(response.get("item") or [])


def _get_api_gateway_metrics(api: dict[str, Any], stage: dict[str, Any]) -> ApiGatewayMetrics:
    api_region = scan_region()
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    api_id: str = api["id"]
    api_name: str = api.get("name") or api_id
    stage_name: str = stage.get("stageName") or ""

    def metric(name: str) -> list[dict[str, Any]]:
        return _get_api_metric(api_name, stage_name, name, start_time, end_time)

    request_count = metric("Count")
    cache_hit_count = metric("CacheHitCount")
    cache_miss_count = metric("CacheMissCount")
    integration_latency = metric("IntegrationLatency")
    latency = metric("Latency")
    error_4xx = metric("4XXError")
    error_5xx = metric("5XXError")
    data_processed = metric("DataProcessed")

    total_requests = _sum(request_count)
    total_cache_hits = _sum(cache_hit_count)
    total_cache_misses = _sum(cache_miss_count)
    avg_integration_latency = _average(integration_latency)
    avg_latency = _average(latency)
    total_4xx = _sum(error_4xx)
    total_5xx = _sum(error_5xx)
    total_data_processed = _sum(data_processed)

    # Calculate estimated monthly cost with dynamic pricing
    rest_quote = _get_api_gateway_pricing("restApiRequests", api_region)
    caching_quote = _get_api_gateway_pricing("caching", api_region)
    transfer_quote = _get_api_gateway_pricing("dataTransfer", api_region)

    request_cost = total_requests * rest_quote.price
    caching_cost_monthly = caching_quote.price * 730 if stage.get("cacheClusterEnabled") else 0.0
    data_transfer_cost = (total_data_processed / (1024 * 1024 * 1024)) * transfer_quote.price
    monthly_cost = (request_cost + data_transfer_cost) * (30 / 7) + caching_cost_monthly

    return ApiGatewayMetrics(
        api_id=api_id,
        api_name=api.get("name") or "Unknown",
        api_type="REST",  # This analyzer focuses on REST APIs
        stage=stage_name,
        request_count=total_requests,
        cache_hit_count=total_cache_hits,
        cache_miss_count=total_cache_misses,
        integration_latency=avg_integration_latency,
        latency=avg_latency,
        error_count=total_4xx + total_5xx,
        client_error_count=total_4xx,
        server_error_count=total_5xx,
        data_processed=total_data_processed,
        tags=dict(stage.get("tags") or {}),
        monthly_cost=monthly_cost,
        price_source=combined_source(rest_quote, caching_quote, transfer_quote),
        analysis_date=datetime.now(timezone.utc).isoformat(),
        measured=bool(request_count),
    )


def _sum(datapoints: list[dict[str, Any]]) -> float:
    return sum(dp.get("Sum") or 0 for dp in datapoints)


def _average(datapoints: list[dict[str, Any]]) -> float:
    if not datapoints:
        return 0
    return sum(dp.get("Average") or 0 for dp in datapoints) / len(datapoints)


def _get_api_metric(
    api_name: str, stage: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/ApiGateway",
        MetricName=metric_name,
        Dimensions=[{"Name": "ApiName", "Value": api_name}, {"Name": "Stage", "Value": stage}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,  # 1 hour
        Statistics=["Sum", "Average", "Maximum"],
    )
    return list(response.get("Datapoints") or [])


def _analyze_api_gateway(
    api: dict[str, Any], stage: dict[str, Any], metrics: ApiGatewayMetrics
) -> list[OptimizationRecommendation]:
    api_region = scan_region()
    recommendations: list[OptimizationRecommendation] = []

    # Skip APIs with exclusion tags
    if is_excluded(metrics.tags):
        return []

    resource_id = f"{metrics.api_id}/{metrics.stage}"

    # HTTP API Migration - Check if REST API can be migrated to HTTP API (70% cheaper)
    if metrics.request_count > 0:
        migration = _check_http_api_migration(api, metrics, api_region)
        if migration:
            recommendations.append(migration)

    # Cache optimization - low cache hit ratio with caching enabled
    if _should_optimize_cache(metrics, stage):
        cache = _get_cache_optimization(metrics, stage, api_region)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="API_GATEWAY",
                current_configuration={
                    "cacheEnabled": stage.get("cacheClusterEnabled"),
                    "cacheSize": stage.get("cacheClusterSize") or "0.5",
                    "cachingCost": _get_api_gateway_pricing("caching", api_region).price * 24 * 30,
                    "monthlyCost": metrics.monthly_cost,
                },
                recommended_configuration=cache,
                estimated_monthly_savings=cache["estimatedSavings"],
                price_source=cache.get("priceSource"),
                evidence=cache.get("evidence"),
                confidence="HIGH",
                action_type=cache["action"],
                reasoning=cache["reasoning"],
                auto_executable=False,
                tags=metrics.tags,
            )
        )

    # Dead API detection - no requests in analysis period
    if _is_dead_api(metrics):
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="API_GATEWAY",
                current_configuration={
                    "requestCount": metrics.request_count,
                    "monthlyCost": metrics.monthly_cost,
                    "status": "Active but unused",
                },
                recommended_configuration={
                    "action": "Terminate API stage",
                    "reason": "No requests detected in analysis period",
                    "estimatedSavings": f"${to_fixed(metrics.monthly_cost, 2)}/month",
                },
                estimated_monthly_savings=metrics.monthly_cost,
                price_source=metrics.price_source,
                confidence="MEDIUM",
                action_type="TERMINATE",
                reasoning=(
                    f"API stage has received {js_str(metrics.request_count)} requests in the "
                    "last 7 days. Consider removing if no longer needed."
                ),
                auto_executable=False,
                tags=metrics.tags,
            )
        )

    # High error rate detection
    if _has_high_error_rate(metrics):
        total_errors = metrics.client_error_count + metrics.server_error_count
        error_rate_percent = to_fixed(total_errors / metrics.request_count * 100, 1)
        recommendations.append(
            OptimizationRecommendation(
                resource_id=resource_id,
                resource_type="API_GATEWAY",
                current_configuration={
                    "errorRate": error_rate_percent + "%",
                    "totalErrors": total_errors,
                    "monthlyCost": metrics.monthly_cost,
                },
                recommended_configuration={"errorRate": "Target <5%"},
                estimated_monthly_savings=0,  # Indirect savings through improved efficiency
                confidence="MEDIUM",
                action_type="MODIFY",
                reasoning=(
                    f"API has {error_rate_percent}% error rate. High error rates can increase "
                    "costs through retry mechanisms and poor user experience."
                ),
                auto_executable=False,
                tags=metrics.tags,
            )
        )

    return recommendations


def _should_optimize_cache(metrics: ApiGatewayMetrics, stage: dict[str, Any]) -> bool:
    # Enabling a cache is never a saving here: cached responses are still billed API
    # requests, so the cache only adds its hourly charge. Only a low-hit cache is flagged.
    # If caching is enabled but hit ratio is low, recommend disabling
    if stage.get("cacheClusterEnabled"):
        total_cache_operations = (metrics.cache_hit_count or 0) + (metrics.cache_miss_count or 0)
        if total_cache_operations > 0:
            hit_ratio = (metrics.cache_hit_count or 0) / total_cache_operations
            if hit_ratio < 0.3:  # Less than 30% hit ratio
                return True
    return False


def _get_cache_optimization(
    metrics: ApiGatewayMetrics, stage: dict[str, Any], region: str
) -> dict[str, Any]:
    """Disable a cache with a low hit ratio: saves its hourly charge."""
    caching_quote = _get_api_gateway_pricing("caching", region)
    total_cache_operations = (metrics.cache_hit_count or 0) + (metrics.cache_miss_count or 0)
    hit_ratio = (
        (metrics.cache_hit_count or 0) / total_cache_operations
        if total_cache_operations > 0
        else 0
    )
    caching_cost = caching_quote.price * 24 * 30
    return {
        "action": "MODIFY",
        "reasoning": (
            f"Cache hit ratio is {to_fixed(hit_ratio * 100, 1)}% "
            f"({js_str(metrics.cache_hit_count)} hits, {js_str(metrics.cache_miss_count)} "
            "misses). Low hit ratio makes caching inefficient."
        ),
        "estimatedSavings": caching_cost,
        "priceSource": caching_quote.source,
        "cacheEnabled": False,
    }


def _is_dead_api(metrics: ApiGatewayMetrics) -> bool:
    # Measured zero requests only: no datapoints is unknown traffic.
    return metrics.measured and metrics.request_count == 0


def _has_high_error_rate(metrics: ApiGatewayMetrics) -> bool:
    if metrics.request_count == 0:
        return False
    error_rate = (metrics.client_error_count + metrics.server_error_count) / metrics.request_count
    return error_rate > 0.1  # More than 10% error rate


def _check_http_api_migration(
    api: dict[str, Any], metrics: ApiGatewayMetrics, region: str
) -> OptimizationRecommendation | None:
    """Check if a REST API can move to HTTP API (~70% cheaper): no API keys, no
    request/response transformations, simple integrations, no usage plans.
    """
    try:
        # Check API configuration for HTTP API compatibility
        can_migrate = _is_http_api_compatible(api["id"])
        if not can_migrate["compatible"]:
            return None  # Not compatible, or compatibility unknown: no recommendation

        # Calculate cost savings
        rest_quote = _get_api_gateway_pricing("restApiRequests", region)
        http_quote = _get_api_gateway_pricing("httpApiRequests", region)

        # Monthly request estimate (extrapolate from the 7-day metrics window)
        monthly_requests = metrics.request_count * (30 / 7)

        current_monthly_cost = monthly_requests * rest_quote.price
        http_monthly_cost = monthly_requests * http_quote.price
        monthly_savings = current_monthly_cost - http_monthly_cost

        # Only recommend if savings are significant (>$5/month or >20% savings)
        if monthly_savings < 5 and js_div(monthly_savings, current_monthly_cost) < 0.2:
            return None

        percent = to_fixed(js_div(monthly_savings, current_monthly_cost) * 100, 1)
        return OptimizationRecommendation(
            resource_id=f"{metrics.api_id}/{metrics.stage}",
            resource_type="API_GATEWAY",
            current_configuration={
                "apiType": "REST API",
                "monthlyRequests": js_round(monthly_requests),
                "monthlyCost": current_monthly_cost,
                "requestPrice": rest_quote.price,
            },
            recommended_configuration={
                "apiType": "HTTP API",
                "monthlyCost": http_monthly_cost,
                "requestPrice": http_quote.price,
                "migrationNotes": can_migrate["notes"],
            },
            estimated_monthly_savings=monthly_savings,
            price_source=combined_source(rest_quote, http_quote),
            confidence=can_migrate["confidence"],
            action_type="MODIFY",
            reasoning=(
                f"Migrate to an HTTP API to save {percent}% "
                f"(${to_fixed(monthly_savings, 2)}/month). HTTP API requests cost less than "
                f"REST API requests. {can_migrate['notes']}"
            ),
            auto_executable=False,
            tags=metrics.tags,
        )
    except Exception as error:
        skip_failed_resource("API Gateway", api.get("id"), error)
        return None


def _get_resources(api_id: str) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    for page in api_gateway_client.get_paginator("get_resources").paginate(
        restApiId=api_id, PaginationConfig={"PageSize": 500}
    ):
        resources.extend(page.get("items") or [])
    return resources


def _has_usage_plan(api_id: str) -> bool:
    """Whether any usage plan (throttling or quotas per API key) includes a stage of the API."""
    for page in api_gateway_client.get_paginator("get_usage_plans").paginate(
        PaginationConfig={"PageSize": 500}
    ):
        for plan in page.get("items") or []:
            if any(stage.get("apiId") == api_id for stage in plan.get("apiStages") or []):
                return True
    return False


def _is_http_api_compatible(api_id: str) -> dict[str, Any]:
    """Whether a REST API can move to an HTTP API. Blockers are features HTTP APIs lack: API
    keys and usage plans, request validators and mapping templates. Method request
    parameters alone are not blockers (HTTP APIs pass them through). When the configuration
    cannot be read, the API counts as not compatible.
    """
    try:
        resources = _get_resources(api_id)
        has_api_keys = False
        has_validators = False
        has_mapping_templates = False
        has_parameter_mappings = False
        has_custom_authorizers = False
        method_count = 0

        for resource in resources:
            if not resource.get("id") or not resource.get("path"):
                continue
            for method_name in resource.get("resourceMethods") or {}:
                method_count += 1
                method = api_gateway_client.get_method(
                    restApiId=api_id, resourceId=resource["id"], httpMethod=method_name
                )
                if method.get("apiKeyRequired"):
                    has_api_keys = True
                if method.get("requestValidatorId"):
                    has_validators = True
                # Lambda (TOKEN/REQUEST) authorizers exist on HTTP APIs, in a new format.
                if method.get("authorizationType") == "CUSTOM" and method.get("authorizerId"):
                    has_custom_authorizers = True
                integration = method.get("methodIntegration") or {}
                if integration.get("requestTemplates") or any(
                    (response.get("responseTemplates") or {})
                    for response in (integration.get("integrationResponses") or {}).values()
                ):
                    has_mapping_templates = True
                if integration.get("requestParameters") or any(
                    (response.get("responseParameters") or {})
                    for response in (method.get("methodResponses") or {}).values()
                ):
                    has_parameter_mappings = True
        has_usage_plans = _has_usage_plan(api_id)
    except Exception as error:
        skip_failed_resource("API Gateway", api_id, error)
        return {"compatible": False, "confidence": "LOW", "notes": "Compatibility unknown."}

    blockers: list[str] = []
    warnings: list[str] = []
    if has_api_keys or has_usage_plans:
        blockers.append("API keys or usage plans are used (HTTP APIs support neither)")
    if has_validators:
        blockers.append("request validation is used (HTTP APIs do not validate requests)")
    if has_mapping_templates:
        blockers.append("mapping templates are used (HTTP APIs do not support them)")
    if has_custom_authorizers:
        warnings.append("custom authorizers must be moved to HTTP API Lambda authorizers")
    if has_parameter_mappings:
        warnings.append("parameter mappings must be rewritten for HTTP APIs")

    if blockers:
        return {
            "compatible": False,
            "confidence": "HIGH",
            "notes": f"Not compatible: {', '.join(blockers)}.",
        }
    if warnings:
        return {
            "compatible": True,
            "confidence": "MEDIUM",
            "notes": (
                f"Compatible with caveats: {', '.join(warnings)}. "
                "Review the integrations before migrating."
            ),
        }
    return {
        "compatible": True,
        "confidence": "HIGH",
        "notes": f"The API is compatible with HTTP APIs. {method_count} methods can be migrated.",
    }


def _analyze_v2_apis() -> list[OptimizationRecommendation]:
    """Unused HTTP and WebSocket APIs. REST-only features are not checked here."""
    recommendations: list[OptimizationRecommendation] = []
    for api in _get_all_v2_apis():
        api_id = api.get("ApiId")
        if not api_id:
            continue
        try:
            protocol = api.get("ProtocolType") or "HTTP"
            tags = dict(api.get("Tags") or {})
            if is_excluded(tags):
                continue
            for stage in _get_v2_stages(api_id):
                rec = _analyze_v2_stage(api, stage, protocol, tags)
                if rec:
                    recommendations.append(rec)
        except Exception as error:
            skip_failed_resource("API Gateway", api_id, error)
    return recommendations


def _get_all_v2_apis() -> list[dict[str, Any]]:
    apis: list[dict[str, Any]] = []
    for page in api_gateway_v2_client.get_paginator("get_apis").paginate():
        apis.extend(page.get("Items") or [])
    return apis


def _get_v2_stages(api_id: str) -> list[dict[str, Any]]:
    stages: list[dict[str, Any]] = []
    for page in api_gateway_v2_client.get_paginator("get_stages").paginate(ApiId=api_id):
        stages.extend(page.get("Items") or [])
    return stages


def _analyze_v2_stage(
    api: dict[str, Any], stage: dict[str, Any], protocol: str, tags: dict[str, str]
) -> OptimizationRecommendation | None:
    api_id: str = api["ApiId"]
    stage_name: str = stage.get("StageName") or ""
    metric_name = "MessageCount" if protocol == "WEBSOCKET" else "Count"
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=7)
    datapoints = _get_v2_metric(api_id, stage_name, metric_name, start_time, end_time)
    if not datapoints:
        return None  # unknown traffic, not unused
    request_count = _sum(datapoints)
    if request_count != 0:
        return None
    # Websocket list price is close to REST; HTTP uses the cheaper HTTP API rate.
    unit = (
        LEGACY_API_GATEWAY_PRICING["WEBSOCKET_REQUESTS"]
        if protocol == "WEBSOCKET"
        else _get_api_gateway_pricing("httpApiRequests", scan_region()).price
    )
    monthly_cost = request_count * unit * (30 / 7)
    kind = "WebSocket" if protocol == "WEBSOCKET" else "HTTP"
    return OptimizationRecommendation(
        resource_id=f"{api_id}/{stage_name}",
        resource_type="API_GATEWAY",
        current_configuration={
            "apiType": f"{kind} API",
            "requestCount": request_count,
            "monthlyCost": monthly_cost,
            "status": "Active but unused",
        },
        recommended_configuration={
            "action": "Terminate API stage",
            "reason": "No requests detected in analysis period",
        },
        estimated_monthly_savings=monthly_cost,
        price_source="legacy-table",
        confidence="MEDIUM",
        action_type="TERMINATE",
        reasoning=(
            f"{kind} API stage has received {js_str(request_count)} requests in the last 7 "
            "days. Consider removing if no longer needed."
        ),
        auto_executable=False,
        tags=tags,
    )


def _get_v2_metric(
    api_id: str, stage: str, metric_name: str, start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    response = cloudwatch_client.get_metric_statistics(
        Namespace="AWS/ApiGateway",
        MetricName=metric_name,
        Dimensions=[{"Name": "ApiId", "Value": api_id}, {"Name": "Stage", "Value": stage}],
        StartTime=start_time,
        EndTime=end_time,
        Period=3600,
        Statistics=["Sum"],
    )
    return list(response.get("Datapoints") or [])
