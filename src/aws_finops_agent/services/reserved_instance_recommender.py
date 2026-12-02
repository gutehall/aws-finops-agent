"""Reserved Instance Recommender.

Analyses usage patterns and recommends Reserved Instances (RIs) for EC2 instances.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import regional_client
from aws_finops_agent.models import PriceSource
from aws_finops_agent.services.aws_pricing_service import (
    PriceQuote,
    RIPaymentOption,
    RITerm,
    combined_source,
    get_pricing_service,
)
from aws_finops_agent.utils.js_number import js_div, parse_float, to_fixed

logger = logging.getLogger(__name__)

RIType = Literal["Standard", "Convertible"]
Level = Literal["HIGH", "MEDIUM", "LOW"]


@dataclass
class RIRecommendation:
    resource_id: str
    resource_type: str
    instance_type: str
    region: str
    current_monthly_cost: float
    recommended_ri_type: RIType
    recommended_term: RITerm
    recommended_payment_option: RIPaymentOption
    estimated_monthly_cost: float
    estimated_monthly_savings: float
    savings_percentage: float
    confidence: Level
    reasoning: str
    utilization_threshold: float  # Minimum utilisation % to recommend an RI
    # `legacy-table` when the on-demand price or the RI options came from estimates.
    price_source: PriceSource


@dataclass
class RIOption:
    ri_type: RIType
    term: RITerm
    payment_option: RIPaymentOption
    monthly_cost: float
    upfront_cost: float
    # Set by `_find_best_ri_option`.
    monthly_savings: float = 0.0
    savings_percentage: float = 0.0


@dataclass
class Utilization:
    avg_utilization: float
    min_utilization: float
    max_utilization: float
    hours_running: int


class ReservedInstanceRecommender:
    def __init__(self, region: str = "us-east-1") -> None:
        self.region = region
        self._ec2 = regional_client("ec2")
        self._cloudwatch = regional_client("cloudwatch")
        self._pricing = get_pricing_service()
        # Source of the options from the last _get_ri_options call (one recommender per lookup).
        self._options_source: PriceSource = "price-list"

    def recommend_reserved_instances(
        self,
        instance_id: str,
        instance_type: str,
        region: str,
        min_utilization_percent: float = 70,
        min_monthly_cost: float = 50,
    ) -> RIRecommendation | None:
        """An RI recommendation for one instance, or None when not worth it or unpriced."""
        try:
            utilization = self._get_instance_utilization(instance_id, 30)
            if utilization.avg_utilization < min_utilization_percent:
                return None

            on_demand_quote = self._pricing.quote_on_demand_price(
                "AmazonEC2", instance_type, region
            )
            on_demand_monthly = on_demand_quote.price
            if on_demand_monthly < min_monthly_cost:
                return None

            ri_options = self._get_ri_options(instance_type, region)
            if not ri_options:
                logger.warning("No RI offerings found for %s in %s", instance_type, region)
                return None

            best = self._find_best_ri_option(
                ri_options, on_demand_monthly, utilization.avg_utilization
            )
            if best is None or best.savings_percentage < 20:
                return None  # Not worth it below 20% savings

            return RIRecommendation(
                resource_id=instance_id,
                resource_type="EC2",
                instance_type=instance_type,
                region=region,
                current_monthly_cost=on_demand_monthly,
                recommended_ri_type=best.ri_type,
                recommended_term=best.term,
                recommended_payment_option=best.payment_option,
                estimated_monthly_cost=best.monthly_cost,
                estimated_monthly_savings=best.monthly_savings,
                savings_percentage=best.savings_percentage,
                confidence=self._calculate_confidence(utilization, best.savings_percentage),
                reasoning=self._generate_reasoning(utilization, best),
                utilization_threshold=min_utilization_percent,
                price_source=combined_source(
                    on_demand_quote, PriceQuote(0, self._options_source)
                ),
            )
        except Exception as error:
            logger.error("Error generating RI recommendation for %s: %r", instance_id, error)
            return None

    def _get_instance_utilization(self, instance_id: str, days: int) -> Utilization:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=days)
        cpu_metrics = self._get_metric(instance_id, "CPUUtilization", start_time, end_time)

        cpu_values = [dp.get("Average") or 0 for dp in cpu_metrics]
        avg = sum(cpu_values) / len(cpu_values) if cpu_values else 0.0
        min_val = min(cpu_values) if cpu_values else 0.0
        max_val = max(cpu_values) if cpu_values else 0.0
        timestamps = [dp["Timestamp"] for dp in cpu_metrics if isinstance(dp.get("Timestamp"), datetime)]
        if len(timestamps) >= 2:
            span_hours = int((max(timestamps) - min(timestamps)).total_seconds() // 3600) + 1
            hours_running = max(len(cpu_metrics), span_hours)
        else:
            hours_running = len(cpu_metrics)
        return Utilization(
            avg_utilization=avg,
            min_utilization=min_val,
            max_utilization=max_val,
            hours_running=hours_running,
        )

    def _get_ri_options(self, instance_type: str, region: str) -> list[RIOption]:
        offering_type_map: dict[str, RIPaymentOption] = {
            "No Upfront": "no-upfront",
            "Partial Upfront": "partial-upfront",
            "All Upfront": "all-upfront",
        }
        try:
            offerings: list[dict[str, Any]] = []
            next_token: str | None = None
            while True:
                params: dict[str, Any] = {
                    "InstanceType": instance_type,
                    "ProductDescription": "Linux/UNIX",
                    "MaxResults": 100,
                }
                if next_token:
                    params["NextToken"] = next_token
                response = self._ec2.describe_reserved_instances_offerings(**params)
                offerings.extend(response.get("ReservedInstancesOfferings") or [])
                next_token = response.get("NextToken")
                if not next_token:
                    break

            options: list[RIOption] = []
            for offering in offerings:
                if (
                    not offering.get("ReservedInstancesOfferingId")
                    or offering.get("FixedPrice") is None
                    or offering.get("UsagePrice") is None
                ):
                    continue
                upfront = parse_float(offering.get("FixedPrice"))
                hourly = parse_float(offering.get("UsagePrice"))
                if upfront <= 0 and hourly <= 0:
                    continue
                duration = offering.get("Duration")
                term_years = math.floor(duration / (365 * 24 * 60 * 60)) if duration else 1
                term: RITerm = "3yr" if term_years >= 3 else "1yr"
                ri_type: RIType = (
                    "Convertible" if offering.get("OfferingClass") == "convertible" else "Standard"
                )
                raw_offering_type = offering.get("OfferingType") or ""
                if raw_offering_type in offering_type_map:
                    payment_option = offering_type_map[raw_offering_type]
                elif upfront == 0:
                    payment_option = "no-upfront"
                elif hourly == 0:
                    payment_option = "all-upfront"
                else:
                    payment_option = "partial-upfront"
                monthly = js_div(upfront, term_years * 12) + hourly * 730
                options.append(
                    RIOption(
                        ri_type=ri_type,
                        term=term,
                        payment_option=payment_option,
                        monthly_cost=monthly,
                        upfront_cost=upfront,
                    )
                )
            self._options_source = "price-list"
            return options
        except Exception as error:
            logger.error("Error fetching RI options for %s: %r", instance_type, error)
            # Estimated options from typical savings.
            self._options_source = "legacy-table"
            return self._get_estimated_ri_options(instance_type)

    def _get_estimated_ri_options(self, instance_type: str) -> list[RIOption]:
        on_demand = self._pricing.get_on_demand_price("AmazonEC2", instance_type, self.region)
        return [
            # ~42% savings
            RIOption("Standard", "1yr", "no-upfront", on_demand * 0.58, 0),
            # ~55% savings
            RIOption("Standard", "3yr", "no-upfront", on_demand * 0.45, 0),
            # ~50% savings, 6 months upfront
            RIOption("Standard", "1yr", "all-upfront", on_demand * 0.50, on_demand * 6),
            # ~62% savings, 18 months upfront
            RIOption("Standard", "3yr", "all-upfront", on_demand * 0.38, on_demand * 18),
        ]

    @staticmethod
    def _find_best_ri_option(
        options: list[RIOption], on_demand_monthly: float, utilization: float
    ) -> RIOption | None:
        best: RIOption | None = None
        best_score = 0.0
        for option in options:
            monthly_savings = on_demand_monthly - option.monthly_cost
            savings_percentage = js_div(monthly_savings, on_demand_monthly) * 100
            # Prefer 3yr only when utilisation is high, and no-upfront payment.
            term_score = 1.2 if option.term == "3yr" and utilization > 85 else 1.0
            payment_score = 1.1 if option.payment_option == "no-upfront" else 1.0
            score = savings_percentage * term_score * payment_score
            if score > best_score and savings_percentage > 20:
                best_score = score
                best = replace(
                    option, monthly_savings=monthly_savings, savings_percentage=savings_percentage
                )
        return best

    @staticmethod
    def _calculate_confidence(utilization: Utilization, savings_percentage: float) -> Level:
        if (
            utilization.avg_utilization > 85
            and utilization.min_utilization > 70
            and savings_percentage > 40
        ):
            return "HIGH"
        if utilization.avg_utilization > 70 and savings_percentage > 30:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _generate_reasoning(utilization: Utilization, option: RIOption) -> str:
        term_note = (
            "3-year term offers better savings for stable workloads."
            if option.term == "3yr"
            else "1-year term provides flexibility."
        )
        return (
            "Instance has consistent high utilization "
            f"(avg {to_fixed(utilization.avg_utilization, 1)}%, "
            f"min {to_fixed(utilization.min_utilization, 1)}%). "
            f"A {option.term} {option.ri_type} Reserved Instance with {option.payment_option} "
            "payment would save "
            f"${to_fixed(option.monthly_savings, 2)}/month "
            f"({to_fixed(option.savings_percentage, 1)}% savings). "
            f"{term_note}"
        )

    def _get_metric(
        self, instance_id: str, metric_name: str, start_time: datetime, end_time: datetime
    ) -> list[dict[str, Any]]:
        try:
            response = self._cloudwatch.get_metric_statistics(
                Namespace="AWS/EC2",
                MetricName=metric_name,
                Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
                StartTime=start_time,
                EndTime=end_time,
                Period=3600,  # 1 hour
                Statistics=["Average", "Minimum", "Maximum"],
            )
            return list(response.get("Datapoints") or [])
        except Exception as error:
            logger.warning("Error getting metric %s for %s: %r", metric_name, instance_id, error)
            return []


def get_ri_recommendations(
    instance_id: str, instance_type: str, region: str
) -> RIRecommendation | None:
    """An RI recommendation for one instance with the default thresholds."""
    return ReservedInstanceRecommender(region).recommend_reserved_instances(
        instance_id, instance_type, region
    )
