"""Persistent (SQLite) price cache: L2 behind the in-memory cache, credential-free."""

from contextlib import closing
import os
import sqlite3
import time

import pytest

from aws_finops_agent.services import aws_pricing_service
from aws_finops_agent.services.aws_pricing_service import (
    DEFAULT_PRICE_CACHE_TTL_HOURS,
    AWSPricingService,
    PricingError,
    clear_price_cache,
    price_cache_config,
)

pytestmark = pytest.mark.usefixtures("aws_env")


class FakePricing(AWSPricingService):
    """Counts Price List calls; `price` None makes the call fail."""

    def __init__(self, price: float | None = 73.0) -> None:
        super().__init__()
        self.price = price
        self.calls = 0

    def _fetch_price_from_api(self, service_code, instance_type, region):
        self.calls += 1
        if self.price is None:
            raise PricingError("Price List down")
        return self.price

    def _fetch_spot_price_from_api(self, instance_type, region, availability_zone=None):
        self.calls += 1
        if self.price is None:
            raise PricingError("no spot history")
        return self.price / 3


@pytest.fixture
def cache_path(monkeypatch, tmp_path):
    path = tmp_path / "cache" / "prices.sqlite"
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE", "on")
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_PATH", str(path))
    yield path
    clear_price_cache()


def new_run():
    """A later CLI run: the process cache is gone, the SQLite file is not."""
    with aws_pricing_service._price_cache_lock:
        aws_pricing_service._price_cache.clear()


def age(path, hours):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE prices SET fetched_at = ?", (time.time() - hours * 3600,))


def test_second_run_with_a_warm_cache_does_not_call_the_price_list_api(cache_path):
    first = FakePricing()
    assert first.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1").price == 73.0
    assert first.quote_spot_price("m5.large", "eu-west-1").price == pytest.approx(73.0 / 3)
    assert first.calls == 2
    assert cache_path.exists()

    new_run()
    second = FakePricing(price=999.0)
    quote = second.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    spot = second.quote_spot_price("m5.large", "eu-west-1")

    assert second.calls == 0
    assert (quote.price, quote.source) == (73.0, "price-list")
    assert (spot.price, spot.source) == (pytest.approx(73.0 / 3), "price-list")


def test_an_expired_quote_is_refreshed_from_aws(cache_path, monkeypatch):
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_TTL_HOURS", "6")
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    age(cache_path, 7)

    new_run()
    fresh = FakePricing(price=80.0)
    assert fresh.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1") == 80.0
    assert fresh.calls == 1

    new_run()
    assert FakePricing(price=1.0).get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1") == 80.0


def test_an_expired_quote_beats_the_embedded_table_when_aws_fails(cache_path, caplog):
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    age(cache_path, DEFAULT_PRICE_CACHE_TTL_HOURS + 1)

    new_run()
    down = FakePricing(price=None)
    quote = down.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")

    assert down.calls == 1
    assert (quote.price, quote.source) == (73.0, "price-list")
    assert "Using expired cached price" in caplog.text


def test_embedded_fallbacks_are_not_stored(cache_path):
    down = FakePricing(price=None)
    assert down.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1").source == "legacy-table"

    new_run()
    live = FakePricing(price=50.0)
    assert live.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1").price == 50.0
    assert live.calls == 1


def test_disabled_cache_keeps_prices_in_memory_only(monkeypatch, tmp_path):
    path = tmp_path / "prices.sqlite"
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE", "off")
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_PATH", str(path))
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")

    new_run()
    again = FakePricing()
    again.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")

    assert again.calls == 1
    assert not path.exists()
    clear_price_cache()


def test_clear_price_cache_empties_the_file(cache_path):
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    clear_price_cache()

    again = FakePricing()
    again.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    assert again.calls == 1


def test_an_unusable_cache_file_falls_back_to_memory(cache_path, monkeypatch, tmp_path, caplog):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_PATH", str(blocker / "prices.sqlite"))
    aws_pricing_service._PriceStore._warned.clear()

    pricing = FakePricing()
    assert pricing.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1") == 73.0
    assert "Price cache unavailable" in caplog.text


def test_config_defaults_and_overrides(tmp_path):
    config = price_cache_config({"XDG_CACHE_HOME": str(tmp_path)})
    assert config is not None
    assert config.path == str(tmp_path / "aws-finops-agent" / "prices.sqlite")
    assert config.ttl_seconds == DEFAULT_PRICE_CACHE_TTL_HOURS * 3600

    custom = price_cache_config(
        {"FINOPS_AGENT_PRICE_CACHE_PATH": "/x/p.sqlite", "FINOPS_AGENT_PRICE_CACHE_TTL_HOURS": "2"}
    )
    assert custom == aws_pricing_service.PriceCacheConfig("/x/p.sqlite", 7200)
    assert price_cache_config({"FINOPS_AGENT_PRICE_CACHE_TTL_HOURS": "nope"}).ttl_seconds == 86400
    for off in ("0", "false", "OFF", "no"):
        assert price_cache_config({"FINOPS_AGENT_PRICE_CACHE": off}) is None


def test_same_live_quote_gives_the_same_amount_with_or_without_the_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_PATH", str(tmp_path / "p.sqlite"))
    amounts = []
    for setting in ("off", "on", "on"):
        monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE", setting)
        new_run()
        amounts.append(FakePricing(price=61.32).quote_on_demand_price("AmazonEC2", "t3.large", "eu-west-1"))
    assert len(set(amounts)) == 1
    clear_price_cache()


def test_a_quote_older_than_the_stale_limit_is_not_used(cache_path):
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    age(cache_path, aws_pricing_service.MAX_STALE_PRICE_SECONDS / 3600 + 1)

    new_run()
    quote = FakePricing(price=None).quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    assert quote.source == "legacy-table"


def test_a_quote_dated_in_the_future_is_refreshed(cache_path):
    FakePricing().get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    age(cache_path, -2)

    new_run()
    again = FakePricing(price=80.0)
    assert again.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1") == 80.0
    assert again.calls == 1


def test_relative_xdg_cache_home_is_ignored():
    config = price_cache_config({"XDG_CACHE_HOME": "relative/dir"})
    assert config is not None and os.path.isabs(config.path)


def test_default_quotes_keep_their_persistent_key(cache_path):
    FakePricing().quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
    with closing(sqlite3.connect(cache_path)) as db:
        keys = [row[0] for row in db.execute("SELECT key FROM prices")]
    # Unchanged by the OS/engine attributes: existing cache files stay valid.
    assert keys == ["v1|ondemand|AmazonEC2|m5.large|eu-west-1"]
