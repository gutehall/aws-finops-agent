import pytest

from aws_finops_agent.config import get_config


def test_reads_the_local_table():
    assert get_config("ENABLE_DYNAMIC_PRICING") == "true"
    assert get_config("EC2_METRICS_WINDOW_DAYS") == "30"


@pytest.mark.parametrize(
    "key", ["ECR_STALE_IMAGE_DAYS", "OPTIMIZATION_TABLE_NAME", "toString", "__class__", ""]
)
def test_returns_none_for_any_other_key(key):
    assert get_config(key) is None
