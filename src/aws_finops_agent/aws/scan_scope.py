"""The ScanContext a piece of analyzer code runs under, and client handles that follow it.

Analyzers declare handles at module level, e.g. `ec2 = regional_client("ec2")`, and call
`ec2.describe_instances()`. Each call resolves the client from the ScanContext set by
`scan_scope()` / `with_scan_context()`, held in a ContextVar. Worker threads see it when
they run in a copy of the caller's context (`contextvars.copy_context().run(...)`).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from aws_finops_agent.aws.context import ScanContext

T = TypeVar("T")

_scope: ContextVar[ScanContext | None] = ContextVar("scan_context", default=None)


@contextmanager
def scan_scope(ctx: ScanContext) -> Iterator[ScanContext]:
    """Make `ctx` the ScanContext for every client handle used inside the `with` block."""
    token = _scope.set(ctx)
    try:
        yield ctx
    finally:
        _scope.reset(token)


def with_scan_context(ctx: ScanContext, fn: Callable[[], T]) -> T:
    """Run `fn` with `ctx` as the ScanContext for every client handle it touches."""
    with scan_scope(ctx):
        return fn()


def current_scan_context() -> ScanContext:
    ctx = _scope.get()
    if ctx is None:
        raise RuntimeError("No ScanContext: analyzer code must run inside with_scan_context()")
    return ctx


def maybe_scan_context() -> ScanContext | None:
    """The current ScanContext, or None outside a scan."""
    return _scope.get()


def scan_region() -> str:
    """The active scan region (replaces reading AWS_REGION in analyzer code)."""
    return current_scan_context().region


class ClientHandle:
    """Forwards attribute access to the client the current scan resolves at call time."""

    __slots__ = ("_resolve", "_label")

    def __init__(self, resolve: Callable[[], Any], label: str) -> None:
        self._resolve = resolve
        self._label = label

    def __getattr__(self, name: str) -> Any:
        return getattr(self._resolve(), name)

    def __repr__(self) -> str:
        return f"<ClientHandle {self._label}>"


def regional_client(service: str) -> ClientHandle:
    """A handle that forwards to `ctx.regional_client(service)` of the current scan."""
    return ClientHandle(lambda: current_scan_context().regional_client(service), service)


def global_client(service: str, region: str | None = None) -> ClientHandle:
    """A handle that forwards to `ctx.global_client(service, region)` of the current scan."""

    def resolve() -> Any:
        ctx = current_scan_context()
        return ctx.global_client(service) if region is None else ctx.global_client(service, region)

    label = service if region is None else f"{service}@{region}"
    return ClientHandle(resolve, label)
