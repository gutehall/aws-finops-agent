"""List every billed service in the account from Cost Explorer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.config import DEFAULT_DAYS
from aws_finops_agent.models import BilledService, Inventory, RegionalSpend
from aws_finops_agent.service_mappings import get_service_mapping


@dataclass
class _GroupTotal:
    keys: list[str]
    cost: float = 0.0
    usage: float = 0.0
    usage_unit: str | None = None
    usage_seen: bool = False
    usage_mixed: bool = False
    currency: str = "USD"


def cost_window(days: int = DEFAULT_DAYS, now: datetime | None = None) -> tuple[str, str]:
    """The Cost Explorer window as (start, end) dates: `days` days back from today (UTC)."""
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError(f"days must be a positive integer, got {days}")
    if now is None:
        now = datetime.now(UTC)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    return _iso_date(now - timedelta(days=days)), _iso_date(now)


def discover_services(
    ctx: ScanContext, days: int = DEFAULT_DAYS, now: datetime | None = None
) -> Inventory:
    """List every billed service in the account from Cost Explorer.

    Cost Explorer is the only cost source; services without an analyzer stay in the inventory.
    """
    start, end = cost_window(days, now)
    base: dict[str, Any] = {
        "TimePeriod": {"Start": start, "End": end},
        "Granularity": "MONTHLY",
        "Metrics": ["BlendedCost", "UsageQuantity"],
    }

    by_service = _sum_groups(ctx, {**base, "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}]})
    by_service_region = _sum_groups(
        ctx,
        {
            **base,
            "GroupBy": [
                {"Type": "DIMENSION", "Key": "SERVICE"},
                {"Type": "DIMENSION", "Key": "REGION"},
            ],
        },
    )

    services: list[BilledService] = []
    for t in by_service:
        if t.cost <= 0:
            continue
        service_name = t.keys[0] if t.keys else "Unknown"
        mapping = get_service_mapping(service_name)
        services.append(
            BilledService(
                service_name=service_name,
                aws_service_code=mapping.aws_service_code if mapping else "unknown",
                spend=t.cost,
                monthly_cost=t.cost * 30 / days,
                usage_quantity=0.0 if t.usage_mixed else t.usage,
                currency=t.currency,
                has_analyzer=mapping.has_analyzer if mapping else False,
            )
        )
    services.sort(key=lambda s: -s.spend)

    by_region = [
        RegionalSpend(
            service_name=t.keys[0] if t.keys else "Unknown",
            region=(t.keys[1] if len(t.keys) > 1 else "") or "global",
            spend=t.cost,
        )
        for t in by_service_region
        if t.cost > 0
    ]
    by_region.sort(key=lambda r: -r.spend)

    total = 0.0
    for s in services:
        total += s.spend
    return Inventory(
        start=start,
        end=end,
        days=days,
        currency=services[0].currency if services else "USD",
        total_spend=total,
        services=services,
        by_region=by_region,
    )


def _sum_groups(ctx: ScanContext, request: dict[str, Any]) -> list[_GroupTotal]:
    """Follow NextPageToken and sum every group across every ResultsByTime bucket."""
    totals: dict[tuple[str, ...], _GroupTotal] = {}
    token: str | None = None
    while True:
        params = {**request, "NextPageToken": token} if token else request
        page = ctx.cost_explorer().get_cost_and_usage(**params)
        for bucket in page.get("ResultsByTime") or []:
            for group in bucket.get("Groups") or []:
                keys = list(group.get("Keys") or [])
                entry = totals.setdefault(tuple(keys), _GroupTotal(keys=keys))
                metrics = group.get("Metrics") or {}
                blended = metrics.get("BlendedCost") or {}
                entry.cost += _amount(blended.get("Amount"))
                usage_metric = metrics.get("UsageQuantity") or {}
                usage_unit = usage_metric.get("Unit")
                amount = _amount(usage_metric.get("Amount"))
                if not entry.usage_seen:
                    entry.usage_unit = usage_unit
                    entry.usage += amount
                    entry.usage_seen = True
                elif usage_unit != entry.usage_unit:
                    # Mixed units cannot form one total; the report never shows usage.
                    entry.usage_mixed = True
                    entry.usage = 0.0
                elif not entry.usage_mixed:
                    entry.usage += amount
                unit = blended.get("Unit")
                entry.currency = unit if unit is not None else entry.currency
        token = page.get("NextPageToken")
        if not token:
            return list(totals.values())


_FLOAT_PREFIX = re.compile(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")


def _amount(value: str | None) -> float:
    """parseFloat semantics: the leading number of the string; 0 when absent or not finite."""
    match = _FLOAT_PREFIX.match((value if value is not None else "0").lstrip())
    if not match:
        return 0.0
    n = float(match.group(0).replace("Infinity", "inf"))
    return n if math.isfinite(n) else 0.0


def _iso_date(date: datetime) -> str:
    return date.astimezone(UTC).strftime("%Y-%m-%d")
