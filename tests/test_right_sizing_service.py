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
    InstanceTypeInfo(v_cpus=2, memory_gb=4, network_performance="low", cost_per_month=30),
    InstanceTypeInfo(v_cpus=8, memory_gb=32, network_performance="high", cost_per_month=200),
    InstanceTypeInfo(v_cpus=32, memory_gb=128, network_performance="high", cost_per_month=800),
]


def test_compute_recommends_the_cheapest_size_that_fits():
    rec = right_size_resource(8, metrics(max_cpu=1.0, max_memory=1.0), SIZES)
    assert rec is not None
    assert rec.current_size == 8
    assert rec.recommended_size == 2
    assert rec.estimated_savings == 170
    assert rec.estimated_savings_percentage == pytest.approx(85)
    assert rec.risk_level == "HIGH"  # cuts CPU by 75%
    assert rec.reasoning == (
        "Current instance (8 vCPU, 32GB) is oversized. Average CPU: 10.0%, Max: 1.0%. "
        "Average Memory: 15.0%, Max: 1.0%. Recommended: 2 vCPU, 4GB instance would save "
        "$170.00/month (85.0% savings)."
    )


def test_compute_returns_none_for_unknown_or_already_cheapest():
    assert right_size_resource("8", metrics(), SIZES) is None  # string never equals a number
    assert right_size_resource(2, metrics(max_cpu=1.0, max_memory=1.0), SIZES) is None


def test_cluster_downsizes_with_30_percent_headroom():
    rec = RightSizingService().right_size_cluster(10, metrics(max_cpu=30.0, max_memory=20.0), 50)
    # ceil(10 * 0.3 * 1.3) = 4, ceil(10 * 0.2 * 1.3) = 3 -> max(4, 3) = 4 nodes.
    assert rec is not None
    assert (rec.recommended_size, rec.estimated_savings) == (4, 300)
    assert rec.confidence == "LOW" and rec.risk_level == "HIGH"
    assert rec.reasoning.startswith("Cluster is oversized with 10 nodes. ")
    assert "Right-sizing to 4 nodes would save 60.0% while maintaining" in rec.reasoning


def test_cluster_skips_small_savings_and_respects_bounds():
    service = RightSizingService()
    assert service.right_size_cluster(2, metrics(max_cpu=30.0, max_memory=30.0), 5) is None
    assert service.right_size_cluster(10, metrics(max_cpu=95.0, max_memory=95.0), 50) is None
    rec = service.right_size_cluster(10, metrics(max_cpu=1.0, max_memory=1.0), 50, min_nodes=4)
    assert rec is not None and rec.recommended_size == 4


def test_family_migration():
    service = RightSizingService()
    assert service.suggest_instance_family_migration("m", metrics(avg_cpu=80, avg_memory=20), ["c"]) == "c"
    assert service.suggest_instance_family_migration("m", metrics(avg_cpu=20, avg_memory=80), ["r"]) == "r"
    assert service.suggest_instance_family_migration("c", metrics(), ["m"]) == "m"
    assert service.suggest_instance_family_migration("c", metrics(), []) is None
