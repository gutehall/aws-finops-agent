import pytest

from aws_finops_agent.services.right_sizing_service import (
    InstanceTypeInfo,
    RightSizingService,
    UtilizationMetrics,
    right_size_resource,
)


def metrics(**overrides) -> UtilizationMetrics:
    values = dict(
        avg_cpu=10.0, max_cpu=20.0, min_cpu=5.0, avg_memory=15.0, max_memory=25.0,
        min_memory=10.0, sample_count=600, time_range_days=14,
    )
    values.update(overrides)
    return UtilizationMetrics(**values)


SIZES = [
    InstanceTypeInfo(v_cpus=2, memory_gb=4, network_performance="low", cost_per_month=30,
                     instance_type="m5.large"),
    InstanceTypeInfo(v_cpus=8, memory_gb=32, network_performance="high", cost_per_month=200,
                     instance_type="m5.2xlarge"),
    InstanceTypeInfo(v_cpus=32, memory_gb=128, network_performance="high", cost_per_month=800,
                     instance_type="m5.8xlarge"),
]


# Changed on purpose: the current size is matched by instance type only (matching a number
# against vCPU, memory or cost could pick the wrong row); the cluster and family-migration
# helpers were dead code and are removed.


def test_compute_recommends_the_cheapest_size_that_fits():
    rec = right_size_resource("m5.2xlarge", metrics(max_cpu=1.0, max_memory=1.0), SIZES)
    assert rec is not None
    assert rec.current_size == "m5.2xlarge"
    assert rec.recommended_size == "m5.large"
    assert rec.estimated_savings == 170
    assert rec.estimated_savings_percentage == pytest.approx(85)
    assert rec.risk_level == "HIGH"  # cuts CPU by 75%
    assert rec.reasoning == (
        "Current instance m5.2xlarge (8 vCPU, 32GB) is oversized. Average CPU: 10.0%, Max: "
        "1.0%. Average Memory: 15.0%, Max: 1.0%. Recommended: m5.large (2 vCPU, 4GB) "
        "instance would save $170.00/month (85.0% savings)."
    )


def test_compute_returns_none_for_unknown_or_already_cheapest():
    assert right_size_resource("m5.4xlarge", metrics(), SIZES) is None
    assert right_size_resource("m5.large", metrics(max_cpu=1.0, max_memory=1.0), SIZES) is None
    unnamed = [InstanceTypeInfo(v_cpus=8, memory_gb=32, network_performance="", cost_per_month=8)]
    assert right_size_resource("", metrics(), unnamed) is None


def test_the_cluster_and_family_helpers_are_gone():
    assert not hasattr(RightSizingService, "right_size_cluster")
    assert not hasattr(RightSizingService, "suggest_instance_family_migration")
