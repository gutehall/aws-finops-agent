"""AWS Pricing Service.

Fetches prices from the AWS Price List API with an embedded fallback. Quotes are cached in
memory for the process (L1) and, unless disabled, in a local SQLite file with a TTL (L2), so
repeat scans do not ask the Price List API again. Only live quotes are written to disk; the
cache is transport, so a cached live quote keeps its `price-list` source.

Environment:
    FINOPS_AGENT_PRICE_CACHE             `0`, `false`, `off` or `no` keeps prices in memory only
    FINOPS_AGENT_PRICE_CACHE_PATH        SQLite file (default
                                         `$XDG_CACHE_HOME/aws-finops-agent/prices.sqlite`,
                                         `~/.cache/...` when XDG_CACHE_HOME is unset)
    FINOPS_AGENT_PRICE_CACHE_TTL_HOURS   hours a stored quote stays fresh (default 24)
"""

from __future__ import annotations

import json
import logging
import math
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from aws_finops_agent.aws.scan_scope import current_scan_context, global_client
from aws_finops_agent.data.fallback_pricing import FARGATE, REGIONS
from aws_finops_agent.models import PriceSource
from aws_finops_agent.utils.js_number import parse_float

logger = logging.getLogger(__name__)

RITerm = Literal["1yr", "3yr"]
RIPaymentOption = Literal["no-upfront", "partial-upfront", "all-upfront"]
FargatePricingType = Literal["vcpu", "memory"]
FargateArchitecture = Literal["x86_64", "arm64"]


@dataclass(frozen=True)
class PricingRequest:
    service_code: str
    instance_type: str
    region: str


@dataclass(frozen=True)
class PriceQuote:
    """A price and where it came from: the Price List API (or spot history), or a table."""

    price: float
    source: PriceSource


def list_price(price: float) -> PriceQuote:
    return PriceQuote(price, "price-list")


def legacy_price(price: float) -> PriceQuote:
    return PriceQuote(price, "legacy-table")


def combined_source(*quotes: PriceQuote) -> PriceSource:
    """`legacy-table` if any input came from an embedded table, else `price-list`."""
    return "legacy-table" if any(q.source == "legacy-table" for q in quotes) else "price-list"


DEFAULT_PRICE_CACHE_TTL_HOURS = 24.0
# An expired quote is still preferred over the embedded table when AWS fails, up to this age.
MAX_STALE_PRICE_SECONDS = 30 * 24 * 3600
# Bump when a key's query or the meaning of its stored price changes, so old rows are ignored.
_STORE_KEY_VERSION = "v1"
_DISABLED = {"0", "false", "off", "no"}


@dataclass(frozen=True)
class PriceCacheConfig:
    """Where the persistent price cache lives and how long a quote stays fresh."""

    path: str
    ttl_seconds: float


def price_cache_config(env: dict[str, str] | None = None) -> PriceCacheConfig | None:
    """The persistent cache settings from the environment, or None when it is disabled."""
    env = dict(os.environ) if env is None else env
    if env.get("FINOPS_AGENT_PRICE_CACHE", "").strip().lower() in _DISABLED:
        return None
    xdg = env.get("XDG_CACHE_HOME") or ""
    path = env.get("FINOPS_AGENT_PRICE_CACHE_PATH") or os.path.join(
        xdg if os.path.isabs(xdg) else os.path.expanduser("~/.cache"),
        "aws-finops-agent",
        "prices.sqlite",
    )
    hours = parse_float(env.get("FINOPS_AGENT_PRICE_CACHE_TTL_HOURS") or "")
    if not (math.isfinite(hours) and hours >= 0):
        hours = DEFAULT_PRICE_CACHE_TTL_HOURS
    return PriceCacheConfig(path=path, ttl_seconds=hours * 3600)


class _PriceStore:
    """Live quotes in SQLite (`key`, `price`, `fetched_at`). Each call opens its own
    connection, so worker threads never share one. A file that cannot be opened or written
    is logged once and the scan carries on with the memory cache only.
    """

    _warned: set[str] = set()
    _warned_lock = threading.Lock()

    def __init__(self, config: PriceCacheConfig) -> None:
        self.config = config

    def _connect(self) -> sqlite3.Connection:
        directory = os.path.dirname(self.config.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        connection = sqlite3.connect(self.config.path, timeout=5)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS prices"
                " (key TEXT PRIMARY KEY, price REAL NOT NULL, fetched_at REAL NOT NULL)"
            )
        except BaseException:
            connection.close()
            raise
        return connection

    def _failed(self, error: Exception) -> None:
        with self._warned_lock:
            first = self.config.path not in self._warned
            self._warned.add(self.config.path)
        if first:
            logger.warning(
                "Price cache unavailable, using memory only %s",
                {"path": self.config.path, "error": repr(error)},
            )

    def get(self, key: str) -> tuple[float, bool] | None:
        """The stored price and whether it is still fresh, or None when there is none or it
        is too old to use even as a stale fallback. A time in the future counts as stale.
        """
        try:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT price, fetched_at FROM prices WHERE key = ?",
                    (f"{_STORE_KEY_VERSION}|{key}",),
                ).fetchone()
            finally:
                connection.close()
        except (sqlite3.Error, OSError) as error:
            self._failed(error)
            return None
        if row is None:
            return None
        price, age = float(row[0]), time.time() - float(row[1])
        if age > MAX_STALE_PRICE_SECONDS:
            return None
        return price, 0 <= age < self.config.ttl_seconds

    def put(self, key: str, price: float) -> None:
        try:
            connection = self._connect()
            try:
                with connection:
                    connection.execute(
                        "INSERT OR REPLACE INTO prices (key, price, fetched_at) VALUES (?, ?, ?)",
                        (f"{_STORE_KEY_VERSION}|{key}", price, time.time()),
                    )
            finally:
                connection.close()
        except (sqlite3.Error, OSError) as error:
            self._failed(error)

    def clear(self) -> None:
        if not os.path.exists(self.config.path):
            return
        try:
            connection = self._connect()
            try:
                with connection:
                    connection.execute("DELETE FROM prices")
            finally:
                connection.close()
        except (sqlite3.Error, OSError) as error:
            self._failed(error)


def _price_store() -> _PriceStore | None:
    config = price_cache_config()
    return _PriceStore(config) if config is not None else None


def _resolve_quote(
    key: str, fetch: Callable[[], float], fallback: Callable[[Exception], PriceQuote]
) -> PriceQuote:
    """A fresh stored quote, else a live one (stored), else a stale stored one, else
    `fallback`. Only live quotes are stored; fallbacks are retried on the next run.
    """
    store = _price_store()
    stored = store.get(key) if store is not None else None
    if stored is not None and stored[1]:
        logger.info("Price cache hit %s", {"key": key})
        return list_price(stored[0])
    try:
        price = fetch()
    except Exception as error:
        if stored is not None:
            logger.warning(
                "Using expired cached price %s",
                {"key": key, "price": stored[0], "error": repr(error)},
            )
            return list_price(stored[0])
        return fallback(error)
    if store is not None:
        logger.info("Price cache miss, stored live price %s", {"key": key})
        store.put(key, price)
    return list_price(price)


# Process-level price cache keyed by the full query. Failures are cached too, so a key
# that cannot be priced is not retried for every resource. A Future per key lets threads
# asking for the same key at once share one lookup.
_price_cache: dict[str, Future[PriceQuote]] = {}
_price_cache_lock = threading.Lock()


def _cached_quote(
    key: str, fetch: Callable[[], float], fallback: Callable[[Exception], PriceQuote]
) -> PriceQuote:
    with _price_cache_lock:
        entry = _price_cache.get(key)
        owner = entry is None
        if entry is None:
            entry = Future()
            _price_cache[key] = entry
    if owner:
        try:
            entry.set_result(_resolve_quote(key, fetch, fallback))
        except Exception as error:
            entry.set_exception(error)
        except BaseException as error:
            # Interrupted, not failed: do not cache it.
            with _price_cache_lock:
                _price_cache.pop(key, None)
            entry.set_exception(error)
            raise
    return entry.result()


def clear_price_cache() -> None:
    """Forget every cached price, in memory and in the persistent cache file (tests)."""
    with _price_cache_lock:
        _price_cache.clear()
    store = _price_store()
    if store is not None:
        store.clear()


def _first_key(mapping: dict[str, Any]) -> str:
    """`Object.keys(mapping)[0]`; raises when the mapping is empty."""
    return next(iter(mapping.keys()))


_REGION_NAMES: dict[str, str] = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "eu-west-1": "EU (Ireland)",
    "eu-west-2": "EU (London)",
    "eu-west-3": "EU (Paris)",
    "eu-central-1": "EU (Frankfurt)",
    "eu-central-2": "Europe (Zurich)",
    "eu-north-1": "EU (Stockholm)",
    "eu-south-1": "EU (Milan)",
    "eu-south-2": "Europe (Spain)",
    "ap-east-1": "Asia Pacific (Hong Kong)",
    "ap-northeast-1": "Asia Pacific (Tokyo)",
    "ap-northeast-2": "Asia Pacific (Seoul)",
    "ap-northeast-3": "Asia Pacific (Osaka)",
    "ap-southeast-1": "Asia Pacific (Singapore)",
    "ap-southeast-2": "Asia Pacific (Sydney)",
    "ap-southeast-3": "Asia Pacific (Jakarta)",
    "ap-southeast-4": "Asia Pacific (Melbourne)",
    "ap-southeast-5": "Asia Pacific (Malaysia)",
    "ap-southeast-7": "Asia Pacific (Thailand)",
    "ap-south-1": "Asia Pacific (Mumbai)",
    "ap-south-2": "Asia Pacific (Hyderabad)",
    "sa-east-1": "South America (Sao Paulo)",
    "ca-central-1": "Canada (Central)",
    "ca-west-1": "Canada West (Calgary)",
    "me-south-1": "Middle East (Bahrain)",
    "me-central-1": "Middle East (UAE)",
    "af-south-1": "Africa (Cape Town)",
    "il-central-1": "Israel (Tel Aviv)",
    "mx-central-1": "Mexico (Central)",
}

_SERVICE_CODES: dict[str, str] = {
    "AmazonEC2": "AmazonEC2",
    "AmazonRDS": "AmazonRDS",
    "AmazonS3": "AmazonS3",
    "AmazonSQS": "AWSQueueService",
    "AWSLambda": "AWSLambda",
}

_FALLBACK_SERVICE_KEYS: dict[str, str] = {
    "AmazonEC2": "ec2",
    "AmazonRDS": "rds",
    "AmazonS3": "s3",
    "AWSLambda": "lambda",
    "EBS": "ebs",
}

_RI_PAYMENT_OPTIONS: dict[str, str] = {
    "no-upfront": "No Upfront",
    "partial-upfront": "Partial Upfront",
    "all-upfront": "All Upfront",
}


def _term_match(field: str, value: str) -> dict[str, str]:
    return {"Type": "TERM_MATCH", "Field": field, "Value": value}


# EC2 `PlatformDetails` -> Price List `operatingSystem` (the part before " with SQL Server").
_EC2_OPERATING_SYSTEMS: dict[str, str] = {
    "Linux/UNIX": "Linux",
    "Windows": "Windows",
    "Red Hat Enterprise Linux": "RHEL",
    "Red Hat Enterprise Linux with HA": "Red Hat Enterprise Linux with HA",
    "SUSE Linux": "SUSE",
    "Ubuntu Pro": "Ubuntu Pro",
    "Linux": "Linux",
}
_SQL_SERVER_EDITIONS: dict[str, str] = {
    "Standard": "SQL Std", "Enterprise": "SQL Ent", "Web": "SQL Web",
}


def ec2_price_attributes(instance: Mapping[str, Any]) -> dict[str, str] | None:
    """Price List overrides for an instance's OS, licensed software and tenancy.

    {} for Linux on shared tenancy (the default filters). None when the platform or tenancy
    has no known Price List mapping (e.g. dedicated hosts, which bill per host).
    """
    details = instance.get("PlatformDetails") or (
        "Windows" if (instance.get("Platform") or "").lower() == "windows" else "Linux/UNIX"
    )
    base, _, sql = details.partition(" with SQL Server ")
    os_name = _EC2_OPERATING_SYSTEMS.get(base)
    edition = _SQL_SERVER_EDITIONS.get(sql) if sql else "NA"
    tenancy = {"default": "Shared", "dedicated": "Dedicated"}.get(
        (instance.get("Placement") or {}).get("Tenancy") or "default"
    )
    if os_name is None or edition is None or tenancy is None:
        return None
    attrs: dict[str, str] = {}
    if os_name != "Linux":
        attrs["operatingSystem"] = os_name
    if edition != "NA":
        attrs["preInstalledSw"] = edition
    if os_name == "Windows":
        attrs["licenseModel"] = "No License required"  # Windows license is in the price
    if tenancy != "Shared":
        attrs["tenancy"] = tenancy
    return attrs


# RDS `Engine` -> Price List (`databaseEngine`, `databaseEdition` or None).
_RDS_ENGINES: dict[str, tuple[str, str | None]] = {
    "mysql": ("MySQL", None),
    "postgres": ("PostgreSQL", None),
    "mariadb": ("MariaDB", None),
    "oracle-ee": ("Oracle", "Enterprise"),
    "oracle-ee-cdb": ("Oracle", "Enterprise"),
    "oracle-se2": ("Oracle", "Standard Two"),
    "oracle-se2-cdb": ("Oracle", "Standard Two"),
    "sqlserver-ee": ("SQL Server", "Enterprise"),
    "sqlserver-se": ("SQL Server", "Standard"),
    "sqlserver-ex": ("SQL Server", "Express"),
    "sqlserver-web": ("SQL Server", "Web"),
}
_RDS_LICENSES: dict[str, str] = {
    "license-included": "License included",
    "bring-your-own-license": "Bring your own license",
    "general-public-license": "No license required",
    "postgresql-license": "No license required",
}


def rds_price_attributes(instance: Mapping[str, Any]) -> dict[str, str] | None:
    """Price List overrides for an RDS instance's engine, edition and license model (per
    instance, Single-AZ: callers double for Multi-AZ). {} for MySQL without a license; None
    when the engine or license has no known mapping.
    """
    engine = _RDS_ENGINES.get((instance.get("Engine") or "").lower())
    license_model = instance.get("LicenseModel")
    license_name = _RDS_LICENSES.get(license_model) if license_model else "No license required"
    if engine is None or license_name is None:
        return None
    database_engine, edition = engine
    attrs: dict[str, str] = {}
    if database_engine != "MySQL":
        attrs["databaseEngine"] = database_engine
    if edition:
        attrs["databaseEdition"] = edition
    if license_name != "No license required":
        attrs["licenseModel"] = license_name
    return attrs


class PricingError(Exception):
    """No price from the Price List API nor from the embedded tables."""


class AWSPricingService:
    """Prices from the Price List API and DescribeSpotPriceHistory, else embedded tables.

    Prices are cached in the process-level cache above, backed by the persistent cache.
    """

    def __init__(self) -> None:
        # The Price List API is only available in us-east-1.
        self._pricing = global_client("pricing")

    # ------------------------------------------------------------------ on-demand

    def get_on_demand_price(self, service_code: str, instance_type: str, region: str) -> float:
        """Monthly (730 h) on-demand price."""
        return self.quote_on_demand_price(service_code, instance_type, region).price

    def quote_on_demand_price(
        self,
        service_code: str,
        instance_type: str,
        region: str,
        attributes: Mapping[str, str] | None = None,
    ) -> PriceQuote:
        """On-demand price with its source: the Price List API (or its cached quote), else
        the embedded fallback table. Raises PricingError when neither has a price.

        `attributes` are Price List fields that replace or add to the default filters, e.g.
        `ec2_price_attributes` / `rds_price_attributes`. Without them the key is unchanged,
        so cached default (Linux shared, MySQL Single-AZ) quotes stay valid. The embedded
        tables only hold those defaults, so a fallback for other attributes understates.
        """
        attrs = dict(sorted((attributes or {}).items()))

        def fallback(error: Exception) -> PriceQuote:
            logger.warning(
                "Error fetching pricing %s",
                {"serviceCode": service_code, "instanceType": instance_type,
                 "region": region, "error": repr(error)},
            )
            fallback_price = self._get_fallback_price(service_code, instance_type, region)
            if fallback_price > 0:
                logger.warning(
                    "Using fallback pricing %s",
                    {"serviceCode": service_code, "instanceType": instance_type,
                     "region": region, "price": fallback_price},
                )
                return legacy_price(fallback_price)
            raise PricingError(
                f"Unable to determine pricing for {service_code} {instance_type} in {region}"
            ) from error

        key = f"ondemand|{service_code}|{instance_type}|{region}"
        if attrs:
            key += "|" + ",".join(f"{k}={v}" for k, v in attrs.items())
        return _cached_quote(
            key,
            (lambda: self._fetch_price_from_api(service_code, instance_type, region, attrs))
            if attrs
            else (lambda: self._fetch_price_from_api(service_code, instance_type, region)),
            fallback,
        )

    # ------------------------------------------------------------------ spot

    def get_spot_price(
        self, instance_type: str, region: str, availability_zone: str | None = None
    ) -> float:
        """Median spot price of the last 24 h from DescribeSpotPriceHistory, as monthly."""
        return self.quote_spot_price(instance_type, region, availability_zone).price

    def quote_spot_price(
        self, instance_type: str, region: str, availability_zone: str | None = None
    ) -> PriceQuote:
        def fallback(error: Exception) -> PriceQuote:
            logger.warning(
                "Error fetching spot pricing %s",
                {"instanceType": instance_type, "region": region, "error": repr(error)},
            )
            on_demand = self.get_on_demand_price("AmazonEC2", instance_type, region)
            fallback_price = on_demand * 0.3
            logger.warning(
                "Using spot fallback pricing %s",
                {"instanceType": instance_type, "region": region, "price": fallback_price},
            )
            return legacy_price(fallback_price)

        return _cached_quote(
            f"spot|{instance_type}|{region}|{availability_zone or ''}",
            lambda: self._fetch_spot_price_from_api(instance_type, region, availability_zone),
            fallback,
        )

    # ------------------------------------------------------------------ reserved

    def get_ri_pricing(
        self, instance_type: str, region: str, term: RITerm, payment_option: RIPaymentOption
    ) -> float:
        """Effective monthly Reserved Instance price (upfront spread over the term + hourly)."""
        return self.quote_ri_pricing(instance_type, region, term, payment_option).price

    def quote_ri_pricing(
        self, instance_type: str, region: str, term: RITerm, payment_option: RIPaymentOption
    ) -> PriceQuote:
        def fallback(error: Exception) -> PriceQuote:
            logger.warning(
                "Error fetching RI pricing %s",
                {"instanceType": instance_type, "region": region, "term": term,
                 "paymentOption": payment_option, "error": repr(error)},
            )
            on_demand = self.get_on_demand_price("AmazonEC2", instance_type, region)
            fallback_price = on_demand * self._get_ri_fallback_discount(term, payment_option)
            logger.warning(
                "Using RI fallback pricing %s",
                {"instanceType": instance_type, "region": region, "term": term,
                 "paymentOption": payment_option, "price": fallback_price},
            )
            return legacy_price(fallback_price)

        return _cached_quote(
            f"ri|{instance_type}|{region}|{term}|{payment_option}",
            lambda: self._fetch_ri_price_from_api(instance_type, region, term, payment_option),
            fallback,
        )

    # ------------------------------------------------------------------ batch

    def get_batch_prices(self, requests: list[PricingRequest]) -> dict[str, float]:
        """On-demand prices keyed `serviceCode:instanceType:region`; 0 when unpriced."""
        results: dict[str, float] = {}
        for req in requests:
            key = f"{req.service_code}:{req.instance_type}:{req.region}"
            try:
                results[key] = self.get_on_demand_price(
                    req.service_code, req.instance_type, req.region
                )
            except Exception:
                logger.exception("Error in batch pricing %s", {"request": req})
                results[key] = 0
        return results

    # ------------------------------------------------------------------ Fargate

    def get_fargate_price(
        self,
        pricing_type: FargatePricingType,
        region: str,
        architecture: FargateArchitecture = "x86_64",
    ) -> float:
        """Fargate rate per hour (NOT monthly) for vCPU or memory; callers multiply by
        task hours. arm64 (Graviton2) is about 20% cheaper than x86_64.
        """
        return self.quote_fargate_price(pricing_type, region, architecture).price

    def quote_fargate_price(
        self,
        pricing_type: FargatePricingType,
        region: str,
        architecture: FargateArchitecture = "x86_64",
    ) -> PriceQuote:
        def fallback(error: Exception) -> PriceQuote:
            logger.warning(
                "Falling back to embedded Fargate pricing %s",
                {"pricingType": pricing_type, "region": region,
                 "architecture": architecture, "error": repr(error)},
            )
            return legacy_price(
                self._get_fargate_fallback_price(pricing_type, region, architecture)
            )

        return _cached_quote(
            f"fargate|{pricing_type}|{region}|{architecture}",
            lambda: self._fetch_fargate_price_from_api(pricing_type, region, architecture),
            fallback,
        )

    def _fetch_fargate_price_from_api(
        self, pricing_type: FargatePricingType, region: str, architecture: FargateArchitecture
    ) -> float:
        """Raw $/hr from the Price List API (NOT multiplied by 730)."""
        region_name = self._get_region_name(region)
        is_arm = architecture == "arm64"
        # Fargate rates carry no attribute naming them, only a usage type with a region
        # prefix (`EU-Fargate-vCPU-Hours:perCPU`, `USE1-Fargate-ARM-GB-Hours`). Fetch the
        # per-vCPU or per-GB products of the region (ECS on EC2, Windows, ARM, x86) and
        # pick the one whose usage type ends in the wanted suffix.
        if pricing_type == "vcpu":
            attribute = _term_match("cputype", "perCPU")
            suffix = "-Fargate-ARM-vCPU-Hours:perCPU" if is_arm else "-Fargate-vCPU-Hours:perCPU"
        else:
            attribute = _term_match("memorytype", "perGB")
            suffix = "-Fargate-ARM-GB-Hours" if is_arm else "-Fargate-GB-Hours"
        response = self._pricing.get_products(
            ServiceCode="AmazonECS",
            Filters=[attribute, _term_match("location", region_name)],
            MaxResults=20,
        )
        product = next(
            (
                item
                for item in map(json.loads, response.get("PriceList") or [])
                if ((item.get("product") or {}).get("attributes") or {})
                .get("usagetype", "")
                .endswith(suffix)
            ),
            None,
        )
        if product is None:
            raise PricingError(
                f"No Fargate pricing found for {pricing_type} {architecture} in {region}"
            )
        terms = (product.get("terms") or {}).get("OnDemand")
        if not terms:
            raise PricingError("No OnDemand terms in Fargate pricing response")
        price_dimensions = terms[_first_key(terms)]["priceDimensions"]
        hourly_rate = parse_float(price_dimensions[_first_key(price_dimensions)]["pricePerUnit"]["USD"])
        if hourly_rate <= 0:
            raise PricingError("Invalid Fargate pricing: zero or negative rate")
        logger.info(
            "Fetched Fargate pricing from API %s",
            {"pricingType": pricing_type, "region": region, "architecture": architecture,
             "hourlyRate": hourly_rate},
        )
        return hourly_rate

    @staticmethod
    def _get_fargate_fallback_price(
        pricing_type: FargatePricingType, region: str, architecture: FargateArchitecture
    ) -> float:
        """Embedded Fargate rates per hour from fallback_pricing.FARGATE."""
        is_arm = architecture == "arm64"
        if pricing_type == "vcpu":
            key = "vcpuPerHourArm64" if is_arm else "vcpuPerHour"
        else:
            key = "memoryGBPerHourArm64" if is_arm else "memoryGBPerHour"
        region_table = FARGATE.get(region) or FARGATE["us-east-1"]
        return region_table[key]

    # ------------------------------------------------------------------ Price List

    def _fetch_price_from_api(
        self,
        service_code: str,
        instance_type: str,
        region: str,
        attributes: Mapping[str, str] | None = None,
    ) -> float:
        aws_service_code = _SERVICE_CODES.get(service_code) or service_code
        filters = self._build_pricing_filters(aws_service_code, instance_type, region)
        if attributes:
            fields = {f["Field"] for f in filters}
            filters = [
                _term_match(f["Field"], attributes[f["Field"]]) if f["Field"] in attributes else f
                for f in filters
            ] + [_term_match(k, v) for k, v in attributes.items() if k not in fields]
        response = self._pricing.get_products(
            ServiceCode=aws_service_code, Filters=filters, MaxResults=10
        )
        price_list = response.get("PriceList") or []
        if aws_service_code == "AmazonS3":
            # Keep the stored-bytes rate: a class can also list a staging rate
            # (`EU-TimedStorage-GDA-Staging`, priced like Standard) under the same volumeType.
            price_list = [
                item
                for item in price_list
                if ((json.loads(item).get("product") or {}).get("attributes") or {})
                .get("usagetype", "")
                .endswith("ByteHrs")
            ]
        if not price_list:
            raise PricingError(f"No pricing data found for {instance_type} in {region}")
        price = self._parse_pricing_data(price_list[0], service_code)
        logger.info(
            "Fetched pricing from API %s",
            {"serviceCode": service_code, "instanceType": instance_type, "region": region,
             "price": price},
        )
        return price

    def _build_pricing_filters(
        self, service_code: str, instance_type: str, region: str
    ) -> list[dict[str, str]]:
        region_name = self._get_region_name(region)
        if service_code == "AmazonEC2":
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
                _term_match("operatingSystem", "Linux"),
                _term_match("tenancy", "Shared"),
                _term_match("capacitystatus", "Used"),
                _term_match("preInstalledSw", "NA"),
            ]
        if service_code == "AmazonRDS":
            # MySQL Single-AZ as baseline: close enough for cost estimation across engines.
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
                _term_match("databaseEngine", "MySQL"),
                _term_match("deploymentOption", "Single-AZ"),
                _term_match("licenseModel", "No license required"),
            ]
        if service_code == "AmazonElastiCache":
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
                _term_match("locationType", "AWS Region"),
            ]
        if service_code == "AmazonES":
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
            ]
        if service_code == "AmazonRedshift":
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
                _term_match("productFamily", "Compute Instance"),
            ]
        if service_code == "AmazonSageMaker":
            return [
                _term_match("instanceType", instance_type),
                _term_match("location", region_name),
            ]
        if service_code == "AmazonS3":
            # S3's `storageClass` is a family ("General Purpose", "Archive"); `volumeType`
            # names the class ("Standard", "Amazon Glacier").
            return [
                _term_match("location", region_name),
                _term_match("volumeType", instance_type),
                _term_match("productFamily", "Storage"),
            ]
        if service_code == "AmazonEFS":
            return [
                _term_match("location", region_name),
                _term_match("storageClass", instance_type),
                _term_match("productFamily", "Storage"),
            ]
        if service_code == "AWSQueueService":
            return [
                _term_match("location", region_name),
                _term_match("queueType", instance_type),
            ]
        if service_code == "AmazonApiGateway":
            # Usage types carry a region prefix (`EU-ApiGatewayRequest`), so match on the
            # operation, or on the cache size for `ApiGatewayCacheUsage:<size>GB`.
            cache_prefix = "ApiGatewayCacheUsage:"
            if instance_type.startswith(cache_prefix):
                size = instance_type[len(cache_prefix):].removesuffix("GB")
                return [
                    _term_match("location", region_name),
                    _term_match("cacheMemorySizeGb", size),
                ]
            return [
                _term_match("location", region_name),
                _term_match("operation", instance_type),
            ]
        if service_code == "AWSLambda":
            return [
                _term_match("location", region_name),
                _term_match("group", instance_type),
            ]
        return [_term_match("location", region_name)]

    @staticmethod
    def _parse_pricing_data(price_item: str, service_code: str) -> float:
        """On-demand price of the first term and its lowest tier (the dimension with the
        smallest `beginRange`, e.g. S3's first 50 TB); hourly rates scaled by 730 h.
        """
        try:
            product = json.loads(price_item)
            terms = (product.get("terms") or {}).get("OnDemand")
            if not terms:
                raise PricingError("No OnDemand terms found")
            term = terms[_first_key(terms)]
            price_dimensions = term["priceDimensions"]
            dimension = min(
                price_dimensions.values(),
                key=lambda dim: parse_float(dim.get("beginRange") or "0"),
            )
            price_per_unit = parse_float(dimension["pricePerUnit"]["USD"])
            unit = (dimension.get("unit") or "").lower()
            if unit and (
                "mo" in unit
                or "month" in unit
                or "request" in unit
                or unit in ("gb", "quantity")
            ):
                return price_per_unit
            return price_per_unit * 730
        except Exception as error:
            logger.error("Error parsing pricing data: %r", error)
            raise PricingError("Failed to parse pricing data") from error

    # ------------------------------------------------------------------ spot history

    def _fetch_spot_price_from_api(
        self, instance_type: str, region: str, availability_zone: str | None
    ) -> float:
        """Median of the last 24 h of spot prices, as monthly (730 h)."""
        ctx = current_scan_context()
        ec2 = ctx.regional_client("ec2") if region == ctx.region else ctx.global_client("ec2", region)
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=24)
        params: dict[str, Any] = {
            "InstanceTypes": [instance_type],
            "ProductDescriptions": ["Linux/UNIX"],
            "StartTime": start_time,
            "EndTime": end_time,
            "MaxResults": 500,
        }
        if availability_zone:
            params["Filters"] = [{"Name": "availability-zone", "Values": [availability_zone]}]
        response = ec2.describe_spot_price_history(**params)
        spot_prices = response.get("SpotPriceHistory") or []
        if not spot_prices:
            raise PricingError(f"No spot price data found for {instance_type} in {region}")

        prices = [parse_float(sp.get("SpotPrice") or "0") for sp in spot_prices]
        prices = [p for p in prices if p > 0]
        if not prices:
            raise PricingError(f"No valid spot prices for {instance_type} in {region}")

        prices.sort()
        n = len(prices)
        median_hourly = (prices[n // 2 - 1] + prices[n // 2]) / 2 if n % 2 == 0 else prices[n // 2]
        monthly_price = median_hourly * 730
        logger.info(
            "Fetched spot pricing from API %s",
            {"instanceType": instance_type, "region": region, "monthlyPrice": monthly_price},
        )
        return monthly_price

    # ------------------------------------------------------------------ RI

    def _fetch_ri_price_from_api(
        self, instance_type: str, region: str, term: RITerm, payment_option: RIPaymentOption
    ) -> float:
        region_name = self._get_region_name(region)
        term_years = 3 if term == "3yr" else 1
        aws_payment_option = _RI_PAYMENT_OPTIONS[payment_option]
        filters = [
            _term_match("termType", "Reserved"),
            _term_match("instanceType", instance_type),
            _term_match("location", region_name),
            _term_match("operatingSystem", "Linux"),
            _term_match("tenancy", "Shared"),
            _term_match("term", str(term_years)),
            _term_match("purchaseOption", aws_payment_option),
        ]
        response = self._pricing.get_products(
            ServiceCode="AmazonEC2", Filters=filters, MaxResults=10
        )
        price_list = response.get("PriceList") or []
        if not price_list:
            raise PricingError(
                f"No RI pricing found for {instance_type} in {region} ({term}, {payment_option})"
            )
        monthly_price = self._parse_ri_pricing_data(price_list[0], term_years)
        logger.info(
            "Fetched RI pricing from API %s",
            {"instanceType": instance_type, "region": region, "term": term,
             "paymentOption": payment_option, "monthlyPrice": monthly_price},
        )
        return monthly_price

    @staticmethod
    def _parse_ri_pricing_data(price_item: str, term_years: int) -> float:
        """Upfront spread over the term plus the hourly rate times 730, per month."""
        product = json.loads(price_item)
        terms = (product.get("terms") or {}).get("Reserved")
        if terms is None:
            raise PricingError("No Reserved terms found")

        upfront_amount = 0.0
        hourly_rate = 0.0
        term = terms.get(next(iter(terms), None))
        price_dimensions = (term or {}).get("priceDimensions") or {}
        for dim in price_dimensions.values():
            unit = (dim.get("unit") or "").lower()
            price = parse_float((dim.get("pricePerUnit") or {}).get("USD") or "0")
            if "upfront" in unit or unit == "quantity":
                upfront_amount += price
            elif "hr" in unit or unit == "hrs":
                hourly_rate = price

        monthly_upfront = upfront_amount / (term_years * 12) if term_years > 0 else 0
        monthly_price = monthly_upfront + hourly_rate * 730
        if monthly_price <= 0:
            raise PricingError("Invalid RI pricing: zero or negative monthly cost")
        return monthly_price

    @staticmethod
    def _get_ri_fallback_discount(term: RITerm, payment_option: RIPaymentOption) -> float:
        """RI price as a share of on-demand when the API fails (see the RI recommender)."""
        if term == "1yr":
            if payment_option == "no-upfront":
                return 0.58
            if payment_option == "partial-upfront":
                return 0.54
            return 0.50  # all-upfront
        if payment_option == "no-upfront":
            return 0.45
        if payment_option == "partial-upfront":
            return 0.40
        return 0.38  # all-upfront

    @staticmethod
    def _get_fallback_price(service_code: str, instance_type: str, region: str) -> float:
        """Price from the embedded table: the region, else us-east-1, else 0."""
        try:
            service_key = _FALLBACK_SERVICE_KEYS.get(service_code)
            if not service_key:
                return 0
            regions = REGIONS
            region_price = (regions.get(region) or {}).get(service_key, {}).get(instance_type)
            if region_price:
                return float(region_price)
            default_price = (regions.get("us-east-1") or {}).get(service_key, {}).get(instance_type)
            if default_price:
                logger.warning(
                    "Using us-east-1 fallback pricing %s",
                    {"serviceCode": service_code, "instanceType": instance_type,
                     "requestedRegion": region},
                )
                return float(default_price)
            logger.warning(
                "No fallback pricing found %s",
                {"serviceCode": service_code, "instanceType": instance_type, "region": region},
            )
            return 0
        except Exception as error:
            logger.error("Error loading fallback pricing: %r", error)
            return 0

    @staticmethod
    def _get_region_name(region_code: str) -> str:
        """Region code to the location name the Price List API filters on."""
        return _REGION_NAMES.get(region_code) or region_code


_instance: AWSPricingService | None = None
_instance_lock = threading.Lock()


def get_pricing_service() -> AWSPricingService:
    """The shared service. Its client handle follows the current scan."""
    global _instance
    with _instance_lock:
        if _instance is None:
            _instance = AWSPricingService()
        return _instance
