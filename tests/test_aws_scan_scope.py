import contextvars
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import pytest
from botocore.stub import Stubber

from aws_finops_agent.aws.context import ScanContext
from aws_finops_agent.aws.scan_scope import (
    global_client,
    maybe_scan_context,
    regional_client,
    scan_region,
    scan_scope,
    with_scan_context,
)

pytestmark = pytest.mark.usefixtures("aws_env")


class TestGenericGetters:
    def test_regional_clients_cached_per_service_and_dropped_on_use(self):
        ctx = ScanContext(region="eu-west-1")
        first = ctx.regional_client("ec2")
        assert ctx.regional_client("ec2") is first
        assert ctx.ec2() is first
        assert ctx.regional_client("cloudwatch") is not first

        with mock.patch.object(first, "close") as close:
            ctx.use("eu-north-1")
        close.assert_called_once_with()
        assert ctx.regional_client("ec2").meta.region_name == "eu-north-1"

    def test_global_clients_pinned_to_us_east_1_or_the_given_region_across_use(self):
        ctx = ScanContext(region="eu-west-1")
        pricing = ctx.global_client("pricing")
        spot = ctx.global_client("ec2", "ap-south-1")
        ctx.use("eu-north-1")
        assert ctx.pricing() is pricing
        assert ctx.global_client("ec2", "ap-south-1") is spot
        assert pricing.meta.region_name == "us-east-1"
        assert spot.meta.region_name == "ap-south-1"


ec2 = regional_client("ec2")
pricing = global_client("pricing")


class TestClientHandles:
    def test_forward_to_the_clients_of_the_scan_they_run_in(self):
        ctx = ScanContext(region="eu-west-1")
        with Stubber(ctx.ec2()) as ec2_stub, Stubber(ctx.pricing()) as price_stub:
            ec2_stub.add_response("describe_instances", {"Reservations": []})
            price_stub.add_response("get_products", {"PriceList": []}, {"ServiceCode": "AmazonEC2"})

            def run():
                assert scan_region() == "eu-west-1"
                assert ec2.describe_instances() == {"Reservations": []}
                pricing.get_products(ServiceCode="AmazonEC2")
                return "done"

            assert with_scan_context(ctx, run) == "done"
            ec2_stub.assert_no_pending_responses()
            price_stub.assert_no_pending_responses()

    def test_resolve_the_region_at_call_time(self):
        ctx = ScanContext(region="eu-west-1")
        with scan_scope(ctx):
            assert ec2.meta.region_name == "eu-west-1"
            ctx.use("eu-north-1")
            assert ec2.meta.region_name == "eu-north-1"
            assert pricing.meta.region_name == "us-east-1"
            assert global_client("ec2", "ap-south-1").meta.region_name == "ap-south-1"
        assert maybe_scan_context() is None

    def test_follow_the_scan_into_worker_threads_that_copy_the_context(self):
        ctx = ScanContext(region="eu-west-1")
        with scan_scope(ctx), ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(contextvars.copy_context().run, scan_region) for _ in range(2)]
            assert [f.result() for f in futures] == ["eu-west-1", "eu-west-1"]

    def test_fail_outside_a_scan(self):
        with pytest.raises(RuntimeError, match="No ScanContext"):
            scan_region()
        with pytest.raises(RuntimeError, match="No ScanContext"):
            ec2.describe_instances()
