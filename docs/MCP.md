# MCP server for editors

`aws-finops-agent-mcp` is a local [Model Context Protocol](https://modelcontextprotocol.io) server on stdio. Cursor, Kiro, Claude Code and VS Code start it as a command. The editor's agent can then scan one AWS account for cost savings and read the findings, in the same process, without the CLI's console output or report files.

It is an optional extra, so a normal install does not pull in the MCP SDK:

```bash
pip install "aws-finops-agent[mcp]"
```

To work on the scanner, install it from a checkout with `pip install -e ".[mcp]"`.

If the editor's `PATH` does not include the environment `aws-finops-agent-mcp` was installed into, run it with `uvx`. `uvx` installs it into its own cached environment:

```bash
uvx --from 'aws-finops-agent[mcp]' aws-finops-agent-mcp
```

In the snippets below, use `"command": "uvx"` with `"args": ["--from", "aws-finops-agent[mcp]", "aws-finops-agent-mcp"]` for the same effect.

## Editor setup

Each snippet is a project file. Nothing here writes to `~/.cursor`, `~/.kiro` or other user config. Copy a snippet yourself.

`env.AWS_PROFILE` is optional. Without it, the server uses the default credential chain, and `scan_account` can still take a `profile` argument.

### Cursor: `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "aws-finops-agent": {
      "command": "aws-finops-agent-mcp",
      "env": { "AWS_PROFILE": "prod" }
    }
  }
}
```

### Kiro: `.kiro/settings/mcp.json`

```json
{
  "mcpServers": {
    "aws-finops-agent": {
      "command": "aws-finops-agent-mcp",
      "env": { "AWS_PROFILE": "prod" }
    }
  }
}
```

### Claude Code: `.mcp.json`

```json
{
  "mcpServers": {
    "aws-finops-agent": {
      "command": "aws-finops-agent-mcp",
      "env": { "AWS_PROFILE": "prod" }
    }
  }
}
```

Or add it from the command line:

```bash
claude mcp add aws-finops-agent --env AWS_PROFILE=prod -- aws-finops-agent-mcp
```

### VS Code (Copilot): `.vscode/mcp.json`

VS Code uses the key `servers`, not `mcpServers`, and needs `type`:

```json
{
  "servers": {
    "aws-finops-agent": {
      "type": "stdio",
      "command": "aws-finops-agent-mcp",
      "env": { "AWS_PROFILE": "prod" }
    }
  }
}
```

## Credentials

- **Read-only.** The scan makes the same read-only calls as the CLI. Grant the profile [`iam/read-only-policy.json`](../iam/read-only-policy.json); see [Permissions and what is read](../README.md#permissions-and-what-is-read).
- **No MFA prompt.** The server has no terminal, so it cannot ask for an MFA code. Use SSO (`aws sso login`) or credentials that are already refreshed. A profile that needs an MFA code, an expired SSO token, a missing profile, or no credentials at all returns an error that says so, not a traceback.

## Tools

| Tool | What it does |
|------|--------------|
| `scan_account` | Scans the account: Cost Explorer spend, then the analyzers for the billed services. Returns the summary, the service rows, the notes below, and a short finding list. Marked read-only; it calls AWS. |
| `get_finding` | One finding from the last scan in this session, in full: reasoning, current and recommended configuration, name, tags, price source, and the model verdict if any. Takes the `id` from the short list, and `resource_id` and `region` if two findings share an id. Does not scan again. |
| `get_analyzer` | One service by friendly name (`EC2`), Cost Explorer name, or service code (`ec2`): its category, whether an analyzer covers it, and the analyzer's scope (regional or global), kind, and what it checks. |
| `list_analyzers` | Compact service rows (id, Cost Explorer name, category, has_analyzer). Needs `category`, `prefix` or `has_analyzer`. An unfiltered call is an error, not a dump of every service. |

### `scan_account` defaults

- **No report file.** The scan writes no HTML or JSON. Use the CLI for the report.
- **No LLM.** The model review is off unless `use_llm: true`. With it, the local model (Ollama or OpenAI-compatible, configured as for the CLI) labels findings; it never changes findings, amounts or totals.
- **Regions.** `regions` defaults to the profile's region, else `eu-west-1`.

The other arguments match the CLI flags: `profile`, `days` (Cost Explorer window, default 30), `service` (one Cost Explorer service name), `min_savings` (leave out findings below this monthly amount), and `concurrency` (analyzers in flight, at most 32). `limit` caps the short list (default 40, at most 200). `refresh` defaults to false; true skips the session cache and scans again. A tag policy in `finops-policy.json` in the server's working directory, or in the `FINOPS_*` environment variables, applies as in the CLI.

Each short finding has `id`, `kind` (`waste`, `right-size` or `governance`), `priority`, `service_name`, `resource_id`, `resource_type`, `region`, `monthly_savings`, `evidence` (`priced`, `rate`, `share`, or `null` when ungraded) and `commitment`, plus `waste_type` and `severity` for waste, `confidence` for right-size, and `missing_tags` for governance.

The scan is cached for the session. The same arguments, the same account (checked with `sts:GetCallerIdentity`) and the same Cost Explorer window return the cached scan, with `cached: true`. A different region, service, floor, concurrency, profile or account scans again. Pass `refresh: true` to skip the session cache and scan again. A concurrent `scan_account` returns a scan-in-progress error instead of waiting. Progress goes to the editor as MCP progress notifications. A cancelled call stops at the next step, returns nothing, and is not cached.

### What a zero means

Each result carries the notes that keep zero findings from reading as all clear:

- `regions`: the regions scanned. Other regions were not.
- `service_filter`: the one service analyzed, or null for all of them.
- `min_savings`: findings below this monthly amount were left out.
- `llm`: whether the model review ran (`status`, and the CLI's status `line`).
- `services_without_analyzer`: billed services no analyzer checks, highest spend first.
- `total_findings`, `returned`, `truncated`: how many findings there are, how many are in the short list, and how many are left out by `limit`.
- `cached`: whether this is the session's earlier scan.

Also read `summary.warnings` and the `services` rows: an analyzer that failed (for example, access denied) shows `analyzer: "failed"` with its error.

The server also sends instructions on initialize. They tell the model to call `scan_account` before saying the account has no savings, to cite `resource_id` and the service, to read those notes before treating a zero as clean, to call `get_finding` for the reasoning, and never to imply that a remediation ran.

## Limits

- The tools are read-only and change nothing in the account. Every remediation is up to you.
- Logs go to stderr; stdout is the protocol stream.
