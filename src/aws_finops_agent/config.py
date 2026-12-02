"""Scan configuration.

The single owner of the values the analyzers read through `get_config`. The scan
reads this local table and never calls SSM Parameter Store or Secrets Manager.
Also holds the scan-wide defaults that the CLI, discovery, and the analyzer
registry share.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

# Cost Explorer window in days when --days is not given.
DEFAULT_DAYS = 30
# Analyzers in flight at once when --concurrency is not given.
DEFAULT_CONCURRENCY = 4

_CONFIG: Mapping[str, str] = MappingProxyType(
    {
        "ENABLE_DYNAMIC_PRICING": "true",
        "EC2_METRICS_WINDOW_DAYS": "30",
    }
)


def get_config(key: str) -> str | None:
    """The configured value for `key`, or None for any key not in the table."""
    return _CONFIG.get(key)
