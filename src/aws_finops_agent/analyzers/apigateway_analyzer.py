"""API Gateway Analyzer.

Analyzes REST API stages for HTTP API migration, caching, unused stages and error rates.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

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
cloudwatch_client = regional_client("cloudwatch")

# Legacy API Gateway pricing data - fallback only
LEGACY_API_GATEWAY_PRICING: dict[str, float] = {
    "REST_API_REQUESTS": 0.0000035,  # $3.50 per million requests
    "HTTP_API_REQUESTS": 0.0000010,  # $1.00 per million requests
    "WEBSOCKET_REQUESTS": 0.0000012,  # $1.20 per million requests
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
        except Exception:
            logger.exception("Error analyzing API Gateway %s", api.get("name"))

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
    try:
        response = api_gateway_client.get_stages(restApiId=api_id)
        return list(response.get("item") or [])
    except Exception:
        logger.exception("Could not get stages for API %s", api_id)
        return []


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
                confidence="HIGH",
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
    # If caching is disabled and requests are high, recommend enabling
    if not stage.get("cacheClusterEnabled") and metrics.request_count > 1000:
        return True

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
    if not stage.get("cacheClusterEnabled"):
        # Recommend enabling cache with dynamic pricing
        caching_quote = _get_api_gateway_pricing("caching", region)
        request_quote = _get_api_gateway_pricing("restApiRequests", region)
        caching_cost = caching_quote.price * 24 * 30  # Monthly cost
        # request_count is a 7-day sum; extrapolate to a month like the cache cost.
        monthly_requests = metrics.request_count * (30 / 7)
        potential_savings = monthly_requests * 0.3 * request_quote.price * 2  # 30% hit rate

        if potential_savings > caching_cost:
            return {
                "action": "MODIFY",
                "reasoning": (
                    f"High request volume ({js_str(metrics.request_count)} requests) could "
                    "benefit from caching. Estimated 30% cache hit rate would save on backend "
                    "calls."
                ),
                "estimatedSavings": potential_savings - caching_cost,
                "priceSource": combined_source(caching_quote, request_quote),
                "evidence": "share",
                "cacheEnabled": True,
                "cacheSize": "0.5",
            }
    else:
        # Recommend disabling cache due to low hit ratio with dynamic pricing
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

    return {"action": "MODIFY", "reasoning": "No optimization needed", "estimatedSavings": 0}


def _is_dead_api(metrics: ApiGatewayMetrics) -> bool:
    return metrics.request_count == 0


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
            return None  # Not compatible, skip recommendation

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
                f"Migrera till HTTP API för att spara {percent}% "
                f"(${to_fixed(monthly_savings, 2)}/månad). HTTP API är ~70% billigare än REST "
                f"API och stöder dina nuvarande integrationsmönster. {can_migrate['notes']}"
            ),
            auto_executable=False,
            tags=metrics.tags,
        )
    except Exception:
        logger.exception("Error checking HTTP API migration for %s", api.get("id"))
        return None


def _is_http_api_compatible(api_id: str) -> dict[str, Any]:
    """Whether a REST API is compatible with HTTP API migration."""
    try:
        # Get all resources for the API
        resources_response = api_gateway_client.get_resources(restApiId=api_id, limit=500)
        resources = resources_response.get("items") or []

        has_api_keys = False
        has_request_transformations = False
        has_response_transformations = False
        has_custom_authorizers = False
        has_complex_integrations = False
        method_count = 0

        # Check each resource and method
        for resource in resources:
            if not resource.get("id") or not resource.get("path"):
                continue
            for method_name in resource.get("resourceMethods") or {}:
                method_count += 1
                try:
                    method = api_gateway_client.get_method(
                        restApiId=api_id, resourceId=resource["id"], httpMethod=method_name
                    )

                    # Check for API keys
                    if method.get("apiKeyRequired"):
                        has_api_keys = True

                    # Check authorization type (IAM is supported, CUSTOM might not be)
                    if method.get("authorizationType") == "CUSTOM" and method.get("authorizerId"):
                        has_custom_authorizers = True

                    # Check for request/response transformations
                    request_parameters = method.get("requestParameters") or {}
                    if any(
                        key.startswith("integration.request.") or key.startswith("method.request.")
                        for key in request_parameters
                    ):
                        has_request_transformations = True

                    for response in (method.get("methodResponses") or {}).values():
                        if response.get("responseParameters"):
                            has_response_transformations = True
                            break

                    # Check integration type. HTTP API supports AWS, AWS_PROXY, HTTP,
                    # HTTP_PROXY and MOCK; VPC_LINK integrations may require special handling.
                    integration = method.get("methodIntegration")
                    if integration:
                        integration_type = integration.get("type")
                        if integration_type and "VPC" in str(integration_type):
                            connection_type = integration.get("connectionType")
                            if connection_type and connection_type != "VPC_LINK":
                                has_complex_integrations = True
                except Exception:
                    # Skip if we can't get method details
                    logger.warning(
                        "Could not get method %s for resource %s", method_name, resource["id"]
                    )

        # Build compatibility assessment
        blockers: list[str] = []
        warnings: list[str] = []
        if has_api_keys:
            blockers.append("API Keys används (HTTP API stöder inte API Keys)")
        if has_request_transformations or has_response_transformations:
            blockers.append(
                "Request/Response transformations används "
                "(HTTP API har begränsad transformation support)"
            )
        if has_custom_authorizers:
            warnings.append("Custom authorizers kan behöva migreras till Lambda authorizers")
        if has_complex_integrations:
            warnings.append("Vissa integrationsmönster kan behöva justeras")

        if blockers:
            return {
                "compatible": False,
                "confidence": "HIGH",
                "notes": f"Ej kompatibel: {', '.join(blockers)}",
            }
        if warnings:
            return {
                "compatible": True,
                "confidence": "MEDIUM",
                "notes": (
                    f"Kompatibel med varningar: {', '.join(warnings)}. "
                    "Granska integrationsmönster innan migrering."
                ),
            }
        return {
            "compatible": True,
            "confidence": "HIGH",
            "notes": f"API är kompatibel med HTTP API. {method_count} metoder kan migreras.",
        }
    except Exception:
        logger.exception("Error checking HTTP API compatibility")
        # If we can't check, assume compatible but with low confidence
        return {
            "compatible": True,
            "confidence": "LOW",
            "notes": (
                "Kunde inte verifiera fullständig kompatibilitet. "
                "Granska API-konfigurationen manuellt."
            ),
        }
