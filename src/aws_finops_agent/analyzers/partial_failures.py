"""Per-resource AWS failures: skip that resource, keep a warning, never invent a finding.

Listing calls still raise. A collector is installed by class `analyze()`, the function
adapter, and `EcsAnalyzer`; `skip_failed_resource` then records a warning and returns so
the rest of the analyzer can continue. Without a collector the error is re-raised.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

logger = logging.getLogger(__name__)

_warnings: ContextVar[list[str] | None] = ContextVar("partial_aws_warnings", default=None)


def _error_message(error: BaseException) -> str:
    from aws_finops_agent.analyzers.function_adapter import error_message

    return error_message(error)


@contextmanager
def collect_partial_warnings() -> Iterator[list[str]]:
    """Collect per-resource skip warnings. Nested calls append to the outer collector."""
    parent = _warnings.get()
    if parent is not None:
        yield parent
        return
    bucket: list[str] = []
    token = _warnings.set(bucket)
    try:
        yield bucket
    finally:
        _warnings.reset(token)


def skip_failed_resource(service: str, resource: object, error: BaseException) -> None:
    """Log a per-resource AWS error. Record a warning when collecting; otherwise re-raise."""
    logger.exception("Error analyzing %s %s", service, resource)
    bucket = _warnings.get()
    if bucket is None:
        raise error
    bucket.append(f"{service}: skipped {resource} after AWS error: {_error_message(error)}")
