"""The stdio MCP server: `aws-finops-agent-mcp`, from the `mcp` extra.

The MCP SDK is imported in build_server(), so this module (and INSTRUCTIONS) imports without
it. Stdout is the JSON-RPC stream: logs go to stderr, and scan progress goes out as MCP
progress notifications. Nothing here imports aws_finops_agent.cli or its progress display.
"""

import logging
import sys
import threading
from typing import TYPE_CHECKING, Annotated, Any

from aws_finops_agent import __version__
from aws_finops_agent.config import DEFAULT_CONCURRENCY, DEFAULT_DAYS
from aws_finops_agent.mcp import tools

if TYPE_CHECKING:
    from mcp.server.mcpserver import Context, MCPServer

INSTRUCTIONS = """\
aws-finops-agent scans one AWS account read-only for cost savings, from Cost Explorer and \
the per-service analyzers, with the user's own AWS profile.

- Call scan_account before you claim the account has no savings. Do not judge from memory or \
from the console.
- Cite resource_id and service_name from the result for every finding you mention.
- Zero findings is not all clear. Read regions, service_filter, min_savings, llm, and \
services_without_analyzer in the notes before you treat a zero as clean: other regions were \
not scanned, a service filter skips the other services, min_savings drops small findings, \
and billed services without an analyzer are not checked at all. Also read summary.warnings \
and the services rows for analyzers that failed.
- scan_account returns a short list. Call get_finding with the id for the full reasoning, \
the current and recommended configuration, and the tags.
- The tools are read-only and change nothing in the account. Never say or imply that a \
remediation ran: the user applies every change.
- get_analyzer and list_analyzers look up which services an analyzer covers.
"""

_STATE = tools.ScanState()


async def _scan(ctx: "Context", **kwargs: Any) -> dict[str, Any]:
    import anyio
    import anyio.from_thread
    import anyio.lowlevel
    import anyio.to_thread
    from mcp.server.mcpserver.exceptions import ToolError

    cancel = threading.Event()
    # Analyzers report from their own pool threads, not anyio's: pass the loop token.
    token = anyio.lowlevel.current_token()
    step_lock = threading.Lock()
    step = 0

    def progress(message: str) -> None:
        nonlocal step
        # Held while sending, so notifications from analyzer threads go out in step order.
        with step_lock:
            step += 1
            anyio.from_thread.run(ctx.report_progress, step, None, message, token=token)

    def work() -> dict[str, Any]:
        return tools.scan_account(_STATE, progress=progress, cancelled=cancel.is_set, **kwargs)

    try:
        return await anyio.to_thread.run_sync(work, abandon_on_cancel=True)
    except anyio.get_cancelled_exc_class():
        cancel.set()  # the worker stops at its next progress step; no result is returned
        raise
    except tools.ToolError as exc:
        raise ToolError(str(exc)) from None
    except Exception as exc:  # unexpected: traceback to stderr, a short message to the model
        logging.getLogger(__name__).exception("scan_account failed")
        raise ToolError(f"scan_account failed: {type(exc).__name__}: {exc}") from None


def build_server() -> "MCPServer":
    """The server with its tools. Imports the MCP SDK."""
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
    from pydantic import Field

    server = MCPServer(name="aws-finops-agent", version=__version__, instructions=INSTRUCTIONS)

    Profile = Annotated[str | None, Field(description="AWS profile from the shared config. Default: AWS_PROFILE or the default credential chain.")]  # noqa: E501
    Regions = Annotated[list[str] | None, Field(description="Regions to scan, such as [\"eu-west-1\"]. Default: the profile's region, else eu-west-1.")]  # noqa: E501
    Days = Annotated[int, Field(description="Cost Explorer window in days.", ge=1)]
    Service = Annotated[str | None, Field(description="Analyze only this Cost Explorer service, such as \"Amazon Simple Storage Service\".")]  # noqa: E501
    MinSavings = Annotated[float, Field(description="Leave out findings below this monthly amount.", ge=0)]  # noqa: E501
    Concurrency = Annotated[int, Field(description="Analyzers in flight at once.", ge=1, le=tools.MAX_CONCURRENCY)]  # noqa: E501
    UseLlm = Annotated[bool, Field(description="Label findings with the local model (Ollama or OpenAI-compatible). Off by default; never changes findings or amounts.")]  # noqa: E501
    Limit = Annotated[int, Field(description="Most findings in the short list.", ge=1, le=tools.MAX_LIMIT)]  # noqa: E501
    Refresh = Annotated[bool, Field(description="Skip the session cache and scan again. Default false.")]  # noqa: E501
    read_only = {"read_only_hint": True, "destructive_hint": False, "idempotent_hint": True}

    @server.tool(annotations=ToolAnnotations(
        title="Scan the AWS account for savings", open_world_hint=True, **read_only,
    ))
    async def scan_account(
        ctx: Context, profile: Profile = None, regions: Regions = None, days: Days = DEFAULT_DAYS,
        service: Service = None, min_savings: MinSavings = 0,
        concurrency: Concurrency = DEFAULT_CONCURRENCY, use_llm: UseLlm = False,
        limit: Limit = tools.DEFAULT_LIMIT, refresh: Refresh = False,
    ) -> dict[str, Any]:
        """Scan one AWS account read-only: Cost Explorer spend, then the analyzers for the
        billed services. Writes no report file and changes nothing in the account. Returns the
        summary (spend, savings totals), service rows, notes that say what a zero means, and a
        short finding list (id, resource_id, service_name, monthly_savings). Call get_finding
        for one in full. The same arguments, account and window return the cached scan unless
        refresh is true. A second scan while one is running returns scan in progress."""
        return await _scan(
            ctx, profile=profile, regions=regions, days=days, service=service,
            min_savings=min_savings, concurrency=concurrency, use_llm=use_llm, limit=limit,
            refresh=refresh,
        )

    @server.tool(annotations=ToolAnnotations(
        title="Get one finding", open_world_hint=False, **read_only,
    ))
    def get_finding(
        id: Annotated[str, Field(description="Finding id from the short list, such as f_0123456789ab.")],  # noqa: E501
        resource_id: Annotated[str | None, Field(description="resource_id from the short list, when ids collide.")] = None,  # noqa: E501
        region: Annotated[str | None, Field(description="region from the short list, when ids collide.")] = None,  # noqa: E501
    ) -> dict[str, Any]:
        """One finding from the last scan in this session, in full: reasoning, current and
        recommended configuration, tags, price source, and the model verdict if any. Does not
        scan."""
        try:
            return tools.get_finding(_STATE, id, resource_id, region)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(annotations=ToolAnnotations(
        title="Get a service's analyzer", open_world_hint=False, **read_only,
    ))
    def get_analyzer(
        key: Annotated[str, Field(description="Friendly name (EC2), Cost Explorer name, or service code (ec2).")],  # noqa: E501
    ) -> dict[str, Any]:
        """A service's mapping (Cost Explorer name, code, category) and whether an analyzer
        covers it: scope (regional or global), kind, and what it checks."""
        try:
            return tools.get_analyzer(key)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(annotations=ToolAnnotations(
        title="List services and analyzers", open_world_hint=False, **read_only,
    ))
    def list_analyzers(
        category: Annotated[str | None, Field(description="compute, storage, database, networking, analytics, or other.")] = None,  # noqa: E501
        prefix: Annotated[str | None, Field(description="Friendly or Cost Explorer name prefix, such as Amazon E.")] = None,  # noqa: E501
        has_analyzer: Annotated[bool | None, Field(description="true: only covered services; false: only uncovered ones.")] = None,  # noqa: E501
        limit: Annotated[int, Field(ge=1, le=tools.LIST_ANALYZERS_MAX)] = tools.LIST_ANALYZERS_LIMIT,  # noqa: E501
    ) -> dict[str, Any]:
        """Compact service rows (id, cost_explorer_name, category, has_analyzer). Needs
        category, prefix, or has_analyzer."""
        try:
            return tools.list_analyzers(category, prefix, has_analyzer, limit)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    return server


def main() -> None:
    """Run the server on stdio."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        server = build_server()
    except ImportError as exc:
        print(
            "aws-finops-agent-mcp needs the mcp extra: pip install 'aws-finops-agent[mcp]' "
            f"({exc})",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    server.run("stdio")


if __name__ == "__main__":
    main()
