import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from botocore.stub import ANY, Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import scan_scope
from aws_finops_agent.services import aws_pricing_service
from aws_finops_agent.services.aws_pricing_service import (
    AWSPricingService,
    PriceQuote,
    PricingError,
    PricingRequest,
    clear_price_cache,
    combined_source,
    ec2_price_attributes,
    legacy_price,
    list_price,
    rds_price_attributes,
)

pytestmark = pytest.mark.usefixtures("aws_env")


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_price_cache()
    yield
    clear_price_cache()


def product(usd_per_hour: str) -> str:
    """A Price List product with one on-demand hourly dimension."""
    return json.dumps(
        {"terms": {"OnDemand": {"t1": {"priceDimensions": {"d1": {"pricePerUnit": {"USD": usd_per_hour}}}}}}}
    )


def ri_product(upfront: str, hourly: str) -> str:
    return json.dumps(
        {
            "terms": {
                "Reserved": {
                    "t1": {
                        "priceDimensions": {
                            "u": {"unit": "Quantity", "pricePerUnit": {"USD": upfront}},
                            "h": {"unit": "Hrs", "pricePerUnit": {"USD": hourly}},
                        }
                    }
                }
            }
        }
    )


class TestOnDemand:
    def test_returns_a_live_price_as_price_list_and_serves_repeats_from_the_cache(self):
        ctx = ScanContext(region="eu-west-1")
        pricing = AWSPricingService()
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response(
                "get_products",
                {"PriceList": [product("0.1")]},
                {
                    "ServiceCode": "AmazonEC2",
                    "Filters": [
                        {"Type": "TERM_MATCH", "Field": "instanceType", "Value": "m5.large"},
                        {"Type": "TERM_MATCH", "Field": "location", "Value": "EU (Ireland)"},
                        {"Type": "TERM_MATCH", "Field": "operatingSystem", "Value": "Linux"},
                        {"Type": "TERM_MATCH", "Field": "tenancy", "Value": "Shared"},
                        {"Type": "TERM_MATCH", "Field": "capacitystatus", "Value": "Used"},
                        {"Type": "TERM_MATCH", "Field": "preInstalledSw", "Value": "NA"},
                    ],
                    "MaxResults": 10,
                },
            )
            first = pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
            second = pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
            stub.assert_no_pending_responses()

        assert first == PriceQuote(0.1 * 730, "price-list")
        assert second == first

    def test_caches_per_full_query(self):
        ctx = ScanContext(region="eu-west-1")
        pricing = AWSPricingService()
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            for _ in range(3):
                stub.add_response("get_products", {"PriceList": [product("0.1")]})
            pricing.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
            pricing.get_on_demand_price("AmazonEC2", "m5.large", "eu-north-1")
            pricing.get_on_demand_price("AmazonEC2", "m5.xlarge", "eu-west-1")
            # A fourth distinct query would hit the stub with nothing queued; none is made.
            pricing.get_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
            stub.assert_no_pending_responses()

    def test_falls_back_to_the_embedded_table_as_legacy_table_when_the_call_fails(self):
        ctx = ScanContext(region="us-east-1")
        pricing = AWSPricingService()
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_client_error("get_products", "ThrottlingException", "throttled")
            quotes = [
                pricing.quote_on_demand_price("AmazonEC2", "t3.micro", "us-east-1"),
                pricing.quote_on_demand_price("AmazonEC2", "t3.micro", "us-east-1"),
            ]
            stub.assert_no_pending_responses()

        assert quotes[0] == PriceQuote(7.592, "legacy-table")
        assert quotes[1] == quotes[0]

    def test_falls_back_to_us_east_1_when_the_region_has_no_table_entry(self):
        ctx = ScanContext(region="eu-north-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_client_error("get_products", "ThrottlingException")
            quote = AWSPricingService().quote_on_demand_price("AmazonRDS", "db.t3.micro", "eu-north-1")
        assert quote == PriceQuote(11.315, "legacy-table")

    def test_fails_an_unresolvable_price_once_and_does_not_retry_it(self):
        ctx = ScanContext(region="eu-west-1")
        pricing = AWSPricingService()
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response("get_products", {"PriceList": []})
            for _ in range(2):
                with pytest.raises(PricingError, match="Unable to determine pricing"):
                    pricing.get_on_demand_price("AmazonES", "r6g.large.search", "eu-west-1")
            stub.assert_no_pending_responses()

    def test_concurrent_requests_for_one_key_share_a_single_lookup(self, monkeypatch):
        pricing = AWSPricingService()
        calls = 0
        gate = threading.Event()

        def fetch(service_code, instance_type, region):
            nonlocal calls
            calls += 1
            gate.wait(1)
            return 50.0

        monkeypatch.setattr(pricing, "_fetch_price_from_api", fetch)
        with ThreadPoolExecutor(4) as pool:
            futures = [
                pool.submit(pricing.get_on_demand_price, "AmazonEC2", "m5.large", "eu-west-1")
                for _ in range(4)
            ]
            gate.set()
            assert [f.result() for f in futures] == [50.0] * 4
        assert calls == 1

    def test_batch_prices_key_by_service_type_and_region_and_zero_when_unpriced(self):
        ctx = ScanContext(region="us-east-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response("get_products", {"PriceList": [product("0.2")]})
            stub.add_response("get_products", {"PriceList": []})
            prices = AWSPricingService().get_batch_prices(
                [
                    PricingRequest("AmazonEC2", "m5.large", "us-east-1"),
                    PricingRequest("AmazonES", "x", "us-east-1"),
                ]
            )
        assert prices == {"AmazonEC2:m5.large:us-east-1": 0.2 * 730, "AmazonES:x:us-east-1": 0}


class TestSpot:
    def test_prices_spot_from_describe_spot_price_history_and_caches_it(self):
        ctx = ScanContext(region="eu-west-1")
        pricing = AWSPricingService()
        with Stubber(ctx.ec2()) as stub, scan_scope(ctx):
            stub.add_response(
                "describe_spot_price_history",
                {"SpotPriceHistory": [{"SpotPrice": "0.02"}, {"SpotPrice": "0.04"}]},
                {
                    "InstanceTypes": ["m5.large"],
                    "ProductDescriptions": ["Linux/UNIX"],
                    "StartTime": ANY,
                    "EndTime": ANY,
                    "MaxResults": 500,
                },
            )
            quotes = [
                pricing.quote_spot_price("m5.large", "eu-west-1"),
                pricing.quote_spot_price("m5.large", "eu-west-1"),
            ]
            stub.assert_no_pending_responses()

        assert quotes[0].source == "price-list"
        assert quotes[0].price == pytest.approx(0.03 * 730)
        assert quotes[1] == quotes[0]

    def test_other_region_uses_a_pinned_client_and_falls_back_to_30_percent_of_on_demand(self):
        ctx = ScanContext(region="eu-west-1")
        with (
            Stubber(ctx.global_client("ec2", "us-east-1")) as ec2,
            Stubber(ctx.pricing()) as price,
            scan_scope(ctx),
        ):
            ec2.add_response("describe_spot_price_history", {"SpotPriceHistory": []})
            price.add_client_error("get_products", "ThrottlingException")
            quote = AWSPricingService().quote_spot_price("t3.micro", "us-east-1")
        assert quote == PriceQuote(7.592 * 0.3, "legacy-table")


class TestReserved:
    def test_spreads_upfront_over_the_term_and_adds_hourly(self):
        ctx = ScanContext(region="us-east-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response("get_products", {"PriceList": [ri_product("360", "0.01")]})
            quote = AWSPricingService().quote_ri_pricing("m5.large", "us-east-1", "3yr", "partial-upfront")
        assert quote == PriceQuote(360 / 36 + 0.01 * 730, "price-list")

    def test_falls_back_to_the_discounted_on_demand_price(self):
        ctx = ScanContext(region="us-east-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response("get_products", {"PriceList": []})  # RI lookup
            stub.add_response("get_products", {"PriceList": []})  # on-demand lookup
            quote = AWSPricingService().quote_ri_pricing("m5.large", "us-east-1", "1yr", "no-upfront")
        assert quote == PriceQuote(70.08 * 0.58, "legacy-table")


class TestFargate:
    def test_live_rate_is_hourly_and_picks_the_product_by_usage_type(self):
        def fargate(usagetype: str, usd: str) -> str:
            item = json.loads(product(usd))
            item["product"] = {"attributes": {"usagetype": usagetype}}
            return json.dumps(item)

        ctx = ScanContext(region="us-east-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_response(
                "get_products",
                {"PriceList": [
                    fargate("USE1-ECS-EC2-vCPU-Hours", "0.01"),
                    fargate("USE1-Fargate-Windows-vCPU-Hours:perCPU", "0.09"),
                    fargate("USE1-Fargate-ARM-vCPU-Hours:perCPU", "0.03238"),
                    fargate("USE1-Fargate-vCPU-Hours:perCPU", "0.04048"),
                ]},
                {
                    "ServiceCode": "AmazonECS",
                    "Filters": [
                        {"Type": "TERM_MATCH", "Field": "cputype", "Value": "perCPU"},
                        {"Type": "TERM_MATCH", "Field": "location", "Value": "US East (N. Virginia)"},
                    ],
                    "MaxResults": 20,
                },
            )
            assert AWSPricingService().quote_fargate_price("vcpu", "us-east-1") == PriceQuote(
                0.04048, "price-list"
            )

    def test_fallback_uses_the_region_else_us_east_1(self):
        ctx = ScanContext(region="us-east-1")
        with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
            stub.add_client_error("get_products", "ThrottlingException")
            stub.add_client_error("get_products", "ThrottlingException")
            service = AWSPricingService()
            arm = service.quote_fargate_price("memory", "eu-west-1", "arm64")
            unknown = service.quote_fargate_price("vcpu", "sa-east-1")
        assert arm == PriceQuote(0.003920, "legacy-table")
        assert unknown == PriceQuote(0.04048, "legacy-table")


def test_combined_source_is_legacy_when_any_input_is():
    assert combined_source(list_price(1), list_price(2)) == "price-list"
    assert combined_source(list_price(1), legacy_price(2)) == "legacy-table"


def test_get_pricing_service_is_a_singleton():
    assert aws_pricing_service.get_pricing_service() is aws_pricing_service.get_pricing_service()


def _filters(**fields: str) -> list[dict[str, str]]:
    return [{"Type": "TERM_MATCH", "Field": f, "Value": v} for f, v in fields.items()]


@pytest.mark.parametrize(
    ("service_code", "instance_type", "expected"),
    [
        # Field names and values as the Price List API has them (checked against the
        # eu-west-1 offer files).
        ("AmazonS3", "Standard",
         _filters(location="EU (Ireland)", volumeType="Standard", productFamily="Storage")),
        ("AWSQueueService", "Standard",
         _filters(location="EU (Ireland)", queueType="Standard")),
        ("AWSQueueService", "FIFO (first-in, first-out)",
         _filters(location="EU (Ireland)", queueType="FIFO (first-in, first-out)")),
        ("AmazonApiGateway", "ApiGatewayRequest",
         _filters(location="EU (Ireland)", operation="ApiGatewayRequest")),
        ("AmazonApiGateway", "ApiGatewayHttpApi",
         _filters(location="EU (Ireland)", operation="ApiGatewayHttpApi")),
        ("AmazonApiGateway", "ApiGatewayCacheUsage:0.5GB",
         _filters(location="EU (Ireland)", cacheMemorySizeGb="0.5")),
    ],
)
def test_pricing_filters_match_price_list_attributes(service_code, instance_type, expected):
    ctx = ScanContext(region="eu-west-1")
    with scan_scope(ctx):
        service = AWSPricingService()
    assert service._build_pricing_filters(service_code, instance_type, "eu-west-1") == expected


def test_sqs_is_queried_under_its_price_list_service_code():
    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
        stub.add_response(
            "get_products",
            {"PriceList": [product("0.0000004")]},
            {"ServiceCode": "AWSQueueService", "Filters": ANY, "MaxResults": 10},
        )
        AWSPricingService().quote_on_demand_price("AmazonSQS", "Standard", "eu-west-1")
        stub.assert_no_pending_responses()


def test_tiered_price_uses_the_first_tier():
    tiers = {
        "top": {"unit": "GB-Mo", "beginRange": "512000", "pricePerUnit": {"USD": "0.021"}},
        "first": {"unit": "GB-Mo", "beginRange": "0", "pricePerUnit": {"USD": "0.023"}},
        "mid": {"unit": "GB-Mo", "beginRange": "51200", "pricePerUnit": {"USD": "0.022"}},
    }
    item = json.dumps({"terms": {"OnDemand": {"t1": {"priceDimensions": tiers}}}})
    assert AWSPricingService._parse_pricing_data(item, "AmazonS3") == 0.023


def test_s3_ignores_a_staging_rate_listed_under_the_same_class():
    def s3(usagetype: str, usd: str) -> str:
        dimension = {"unit": "GB-Mo", "pricePerUnit": {"USD": usd}}
        return json.dumps({
            "product": {"attributes": {"usagetype": usagetype}},
            "terms": {"OnDemand": {"t1": {"priceDimensions": {"d1": dimension}}}},
        })

    ctx = ScanContext(region="eu-west-1")
    with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
        stub.add_response("get_products", {"PriceList": [s3("EU-TimedStorage-GDA-Staging", "0.021")]})
        stub.add_response("get_products", {"PriceList": [s3("EU-TimedStorage-GlacierByteHrs", "0.0036")]})
        service = AWSPricingService()
        with pytest.raises(PricingError):
            service.quote_on_demand_price("AmazonS3", "Glacier Deep Archive", "eu-west-1")
        glacier = service.quote_on_demand_price("AmazonS3", "Amazon Glacier", "eu-west-1")
    assert glacier == PriceQuote(0.0036, "price-list")


def test_price_attributes_replace_and_extend_the_default_filters():
    ctx = ScanContext(region="eu-west-1")
    pricing = AWSPricingService()
    windows = {"operatingSystem": "Windows", "licenseModel": "No License required",
               "tenancy": "Dedicated"}
    sql_server = {"databaseEngine": "SQL Server", "databaseEdition": "Standard",
                  "licenseModel": "License included"}
    with Stubber(ctx.pricing()) as stub, scan_scope(ctx):
        stub.add_response("get_products", {"PriceList": [product("0.1")]}, {
            "ServiceCode": "AmazonEC2", "MaxResults": 10,
            "Filters": _filters(instanceType="m5.large", location="EU (Ireland)",
                                operatingSystem="Linux", tenancy="Shared",
                                capacitystatus="Used", preInstalledSw="NA"),
        })
        stub.add_response("get_products", {"PriceList": [product("0.2")]}, {
            "ServiceCode": "AmazonEC2", "MaxResults": 10,
            "Filters": _filters(instanceType="m5.large", location="EU (Ireland)",
                                operatingSystem="Windows", tenancy="Dedicated",
                                capacitystatus="Used", preInstalledSw="NA",
                                licenseModel="No License required"),
        })
        stub.add_response("get_products", {"PriceList": [product("0.5")]}, {
            "ServiceCode": "AmazonRDS", "MaxResults": 10,
            "Filters": _filters(instanceType="db.m5.large", location="EU (Ireland)",
                                databaseEngine="SQL Server", deploymentOption="Single-AZ",
                                licenseModel="License included", databaseEdition="Standard"),
        })
        linux = pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1")
        # Each attribute set is its own cache entry; {} is the default query.
        win = pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1", windows)
        assert pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1", {}) == linux
        assert pricing.quote_on_demand_price("AmazonEC2", "m5.large", "eu-west-1", windows) == win
        sql = pricing.quote_on_demand_price("AmazonRDS", "db.m5.large", "eu-west-1", sql_server)
        stub.assert_no_pending_responses()
    assert (linux.price, win.price, sql.price) == (
        pytest.approx(73), pytest.approx(146), pytest.approx(365),
    )


@pytest.mark.parametrize(("instance", "expected"), [
    ({"PlatformDetails": "Linux/UNIX"}, {}),
    ({}, {}),
    ({"Platform": "windows"}, {"operatingSystem": "Windows",
                                "licenseModel": "No License required"}),
    ({"PlatformDetails": "Windows with SQL Server Enterprise"},
     {"operatingSystem": "Windows", "preInstalledSw": "SQL Ent",
      "licenseModel": "No License required"}),
    ({"PlatformDetails": "Red Hat Enterprise Linux", "Placement": {"Tenancy": "dedicated"}},
     {"operatingSystem": "RHEL", "tenancy": "Dedicated"}),
    ({"PlatformDetails": "Linux/UNIX", "Placement": {"Tenancy": "host"}}, None),
    ({"PlatformDetails": "Something New"}, None),
])
def test_ec2_price_attributes(instance, expected):
    assert ec2_price_attributes(instance) == expected


@pytest.mark.parametrize(("instance", "expected"), [
    ({"Engine": "mysql", "LicenseModel": "general-public-license"}, {}),
    ({"Engine": "postgres", "LicenseModel": "postgresql-license"},
     {"databaseEngine": "PostgreSQL"}),
    ({"Engine": "sqlserver-se", "LicenseModel": "license-included"},
     {"databaseEngine": "SQL Server", "databaseEdition": "Standard",
      "licenseModel": "License included"}),
    ({"Engine": "oracle-ee", "LicenseModel": "bring-your-own-license"},
     {"databaseEngine": "Oracle", "databaseEdition": "Enterprise",
      "licenseModel": "Bring your own license"}),
    ({"Engine": "db2-se", "LicenseModel": "marketplace-license"}, None),
])
def test_rds_price_attributes(instance, expected):
    assert rds_price_attributes(instance) == expected
