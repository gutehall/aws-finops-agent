"""Data Transfer Optimization Service.

Aggregates data transfer costs from Cost Explorer (by USAGE_TYPE_GROUP and REGION) across
all services. Data transfer is not a separate service in AWS: it appears under each service
(EC2, S3, CloudFront, ...) with usage types like "DataTransfer-Out-Bytes",
"Region to Region (Out)" or "Inter-Availability Zone".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import global_client
from aws_finops_agent.utils.js_number import js_truthy, parse_float


class _SingleAccountCostExplorer:
    """Cost Explorer for the profile's own account only; the scan never assumes roles into
    other accounts.
    """

    def __init__(self) -> None:
        self._client = global_client("ce")

    def get_cost_and_usage(self, **params: Any) -> list[dict[str, Any]]:
        merged_by_time: list[dict[str, Any]] = []
        next_token: str | None = None
        last_result: dict[str, Any] = {}
        while True:
            req = dict(params)
            if next_token:
                req["NextPageToken"] = next_token
            page = dict(self._client.get_cost_and_usage(**req))
            last_result = page
            for period_entry in page.get("ResultsByTime") or []:
                groups = list(period_entry.get("Groups") or [])
                if merged_by_time and merged_by_time[-1].get("TimePeriod") == period_entry.get(
                    "TimePeriod"
                ):
                    merged_by_time[-1].setdefault("Groups", []).extend(groups)
                else:
                    merged_by_time.append(dict(period_entry, Groups=groups))
            next_token = page.get("NextPageToken")
            if not next_token:
                break
        last_result["ResultsByTime"] = merged_by_time
        last_result["accountId"] = "current"
        return [last_result]


@dataclass
class DataTransferCostBreakdown:
    total: float = 0.0
    by_usage_type_group: dict[str, float] = field(default_factory=dict)
    cross_region_cost: float = 0.0
    inter_az_cost: float = 0.0
    internet_out_cost: float = 0.0
    s3_egress_cost: float = 0.0
    cloud_front_origin_cost: float = 0.0
    nat_cost: float = 0.0
    other_data_transfer_cost: float = 0.0
    by_region: dict[str, float] = field(default_factory=dict)


@dataclass
class DataTransferCostResponse:
    breakdown: DataTransferCostBreakdown
    # {"start": "YYYY-MM-DD", "end": "YYYY-MM-DD"}, end exclusive.
    time_period: dict[str, str]
    account_id: str | None = None


# Keywords that mark data transfer usage in Cost Explorer USAGE_TYPE_GROUP.
DATA_TRANSFER_KEYWORDS = (
    "data transfer",
    "datatransfer",
    "data-transfer",
    "region to region",
    "region-to-region",
    "inter-availability zone",
    "inter-az",
    "interavailability",
    "internet out",
    "internet (out)",
    "bytes out",
    "egress",
    "nat gateway",
    "natgateway",
    "cloudfront",
    "origin",
    "transfer out",
    "transfer in",
    "availability zone",
    "data out",
    "data in",
)

Category = Literal[
    "crossRegion", "interAZ", "internetOut", "s3Egress", "cloudFrontOrigin", "nat", "other"
]


def is_data_transfer_usage_type(key: Any) -> bool:
    if not key or not isinstance(key, str):
        return False
    lower = key.lower()
    if any(k in lower for k in DATA_TRANSFER_KEYWORDS):
        return True
    # Narrow fallback: genuine data-transfer terms only (avoid matching generic "region"/"zone"/"data").
    return (
        "transfer" in lower
        or "bytes" in lower
        or ("data" in lower and ("out" in lower or "in" in lower))
        or "internet" in lower
        or "nat" in lower
        or "cloudfront" in lower
        or "egress" in lower
    )


def categorize_usage_type(key: str) -> Category:
    lower = key.lower()
    if "region to region" in lower or "region-to-region" in lower or "cross-region" in lower:
        return "crossRegion"
    if "inter-availability" in lower or "inter-az" in lower or "interavailability" in lower:
        return "interAZ"
    if "internet out" in lower or "internet-out" in lower or "bytes out" in lower:
        return "internetOut"
    if "s3" in lower and ("transfer" in lower or "egress" in lower):
        return "s3Egress"
    if "cloudfront" in lower and ("origin" in lower or "fetch" in lower):
        return "cloudFrontOrigin"
    if "nat" in lower or "natgateway" in lower:
        return "nat"
    return "other"


def last_month_time_period(now: datetime | None = None) -> dict[str, str]:
    """The last full calendar month in UTC; `end` is the first day of the current month."""
    now = now or datetime.now(timezone.utc)
    now = now.astimezone(timezone.utc) if now.tzinfo else now
    end = date(now.year, now.month, 1)
    start = date(now.year - 1, 12, 1) if now.month == 1 else date(now.year, now.month - 1, 1)
    return {"start": start.isoformat(), "end": end.isoformat()}


def _amount(group: dict[str, Any]) -> float:
    raw = ((group.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount")
    value = parse_float("0" if raw is None else raw)
    return value if js_truthy(value) else 0.0


def _key(group: dict[str, Any], position: int) -> str:
    keys = group.get("Keys") or []
    value = keys[position] if len(keys) > position else None
    return "" if value is None else value


def _first_groups(result: dict[str, Any]) -> list[dict[str, Any]]:
    by_time = result.get("ResultsByTime") or []
    if not by_time:
        return []
    return list((by_time[0] or {}).get("Groups") or [])


class DataTransferOptimizationService:
    def __init__(self, region: str | None = None) -> None:
        self._region = region
        self._cost_explorer = _SingleAccountCostExplorer()

    def get_data_transfer_cost_breakdown(
        self, account_id: str | None = None, *, now: datetime | None = None
    ) -> DataTransferCostResponse:
        """Data transfer cost breakdown for the last full month.

        With `account_id` only that account's data (`self` matches the profile's own
        account); otherwise every result is aggregated. When initialized with `region`,
        scopes Cost Explorer results to that region.
        """
        period = last_month_time_period(now)
        time_period = {"Start": period["start"], "End": period["end"]}
        region_filter: dict[str, Any] = (
            {"Filter": {"Dimensions": {"Key": "REGION", "Values": [self._region]}}}
            if self._region
            else {}
        )

        # All services: data transfer appears under several (S3, EC2, CloudFront, ...).
        results_by_usage_type = self._cost_explorer.get_cost_and_usage(
            TimePeriod=time_period,
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"}],
            **region_filter,
        )
        results_by_region = self._cost_explorer.get_cost_and_usage(
            TimePeriod=time_period,
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[
                {"Type": "DIMENSION", "Key": "REGION"},
                {"Type": "DIMENSION", "Key": "USAGE_TYPE_GROUP"},
            ],
            **region_filter,
        )

        def matches(result: dict[str, Any]) -> bool:
            result_id = result.get("accountId")
            return result_id == account_id or (account_id == "self" and result_id == "current")

        if account_id is not None:
            results_by_usage_type = [r for r in results_by_usage_type if matches(r)]
            results_by_region = [r for r in results_by_region if matches(r)]

        breakdown = self._aggregate_breakdown(results_by_usage_type, results_by_region)
        if account_id is None and len(results_by_usage_type) == 1:
            account_id = results_by_usage_type[0].get("accountId")
        return DataTransferCostResponse(
            breakdown=breakdown, account_id=account_id, time_period=period
        )

    @staticmethod
    def _aggregate_breakdown(
        results_by_usage_type: list[dict[str, Any]], results_by_region: list[dict[str, Any]]
    ) -> DataTransferCostBreakdown:
        out = DataTransferCostBreakdown()

        for result in results_by_usage_type:
            for group in _first_groups(result):
                key = _key(group, 0)
                amount = _amount(group)
                if amount <= 0:
                    continue
                if not is_data_transfer_usage_type(key):
                    continue
                out.by_usage_type_group[key] = out.by_usage_type_group.get(key, 0) + amount
                category = categorize_usage_type(key)
                if category == "crossRegion":
                    out.cross_region_cost += amount
                elif category == "interAZ":
                    out.inter_az_cost += amount
                elif category == "internetOut":
                    out.internet_out_cost += amount
                elif category == "s3Egress":
                    out.s3_egress_cost += amount
                elif category == "cloudFrontOrigin":
                    out.cloud_front_origin_cost += amount
                elif category == "nat":
                    out.nat_cost += amount
                else:
                    out.other_data_transfer_cost += amount

        for result in results_by_region:
            for group in _first_groups(result):
                region = _key(group, 0)
                usage_type_key = _key(group, 1)
                amount = _amount(group)
                if region and amount > 0 and usage_type_key and is_data_transfer_usage_type(
                    usage_type_key
                ):
                    out.by_region[region] = out.by_region.get(region, 0) + amount

        out.total = (
            out.cross_region_cost
            + out.inter_az_cost
            + out.internet_out_cost
            + out.s3_egress_cost
            + out.cloud_front_origin_cost
            + out.nat_cost
            + out.other_data_transfer_cost
        )
        return out

    def get_cross_region_transfer_cost(self, account_id: str | None = None) -> float:
        """Cross-region transfer cost for the last month."""
        return self.get_data_transfer_cost_breakdown(account_id).breakdown.cross_region_cost

    def get_inter_az_transfer_cost(self, account_id: str | None = None) -> float:
        """Inter-AZ transfer cost for the last month."""
        return self.get_data_transfer_cost_breakdown(account_id).breakdown.inter_az_cost
