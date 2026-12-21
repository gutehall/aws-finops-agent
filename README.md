# aws-finops-agent

A local command-line tool that scans one AWS account and writes a self-contained HTML report of cost savings. No SaaS, and no access granted to a third party.

- **Local:** runs on your machine with your own AWS profile. Nothing is sent anywhere except AWS, and your own model server if you set one up.
- **Read-only:** calls only Describe, Get, List and BatchGet APIs, and never changes your account.
- **Open source:** MIT licensed.

```bash
pip install "aws-finops-agent==2.0.3"
aws-finops-agent --profile prod --out report.html --open
```

## Install

Needs Python 3.11 or newer. Releases are on [GitHub](https://github.com/gutehall/aws-finops-agent/releases/latest) and [PyPI](https://pypi.org/project/aws-finops-agent/).

```bash
pipx install aws-finops-agent                                          # isolated command
pip install "aws-finops-agent==2.0.3"                                  # in a venv
pip install "git+https://github.com/gutehall/aws-finops-agent@v2.0.3"  # from the tag, without PyPI
```

## Usage

```bash
aws-finops-agent --profile prod --regions eu-west-1,eu-north-1 --days 30 --min-savings 5
aws-finops-agent --profile prod --service "Amazon Simple Storage Service" --no-llm
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile` | default credential chain | AWS profile, including SSO and `credential_process` profiles. |
| `--regions` | profile's `region`, else `eu-west-1` | Comma-separated regions. Global analyzers (S3, CloudFront, Route 53, Support) run once per scan. Cost Explorer and Price List are always called in `us-east-1`. |
| `--days` | `30` | Cost Explorer window. |
| `--service` | all | Analyze one Cost Explorer service, named as in the report's Spend view. |
| `--min-savings` | `0` | Leave out findings below this monthly amount. Tag policy governance rows are always kept. |
| `--concurrency` | `4` | Analyzers run at once, max 32. Highest-spend services start first. |
| `--out` | `aws-finops-report.html` | HTML report path. The parent directory must exist and be writable. |
| `--json <file>` | | Also write the result, including the model's labels, as JSON. The parent directory must exist and be writable. |
| `--open` | | Open the report when the scan finishes. |
| `--no-llm` | | Skip the local model review. |
| `--version`, `--help` | | Print the version or the usage, then exit. |

The report is a single HTML file with inline CSS and script, no external loads, and the Content Security Policy `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`. Every section shows with JavaScript off. It has a **Summary**, a filterable **Findings** view, and a **Spend** view listing every billed service and whether an analyzer ran.

Each finding carries an evidence grade: **priced** (a measured quantity times a live Price List quote), **rate card** (a measured quantity times an embedded unit price), **assumed share** (an assumed fraction of a service or feature cost), or **ungraded**. The Summary headline is actionable savings, priced plus rate card. The line under it splits the full estimate into the four grades. In `--json`, `savings.total` is the waste and right-size savings with each resource counted once at its largest finding (an idle instance's Graviton or resize saving does not add on top of removing it; every finding still shows), `savings.actionable` is the headline, and `savings.byEvidence` holds the four grades; each finding has `evidence`. A saving that switches off or narrows a security control starts with "Security trade-off" and is graded assumed share, so it stays out of the headline.

## Limitations

- **One account per run.** The tool never assumes a role. Run it once per account profile.
- **Cost Explorer is required.** It is the only cost source, so it must be enabled and the profile needs `ce:GetCostAndUsage`.
- **Self-hosted models only.** The optional model review uses Ollama or an OpenAI-compatible server you run.
- **Recommendations, not remediation.** Savings are estimates from list prices. You decide what to act on.
- **No metric data is not idle.** A resource whose CloudWatch metrics are missing or cannot be read gets no idle, unused or oversized finding. EKS utilization findings need Container Insights on the cluster.
- **Tag policy checks findings only.** A required-tag governance row is added only for a resource that already has a finding. The scan does not judge tags on every resource in the account.

## Permissions and what is read

Attach [`iam/read-only-policy.json`](https://github.com/gutehall/aws-finops-agent/blob/main/iam/read-only-policy.json) to the role or user behind your profile. It lists every action the scan calls, plus `ce:GetCostForecast`, `timestream:DescribeEndpoints` (Timestream endpoint discovery) and `ecs:ListTagsForResource` (ECS tags). Tests fail if the code and the policy disagree, or if the source calls anything but `describe_*`, `get_*`, `list_*` or `batch_get_*`.

```bash
aws iam create-policy --policy-name aws-finops-agent-read-only \
  --policy-document file://iam/read-only-policy.json
```

The scan reads Cost Explorer spend, Price List and spot prices, each analyzed service's resources, Savings Plans coverage, tags, and the account id. A denied listing call turns that analyzer into a warning; the others continue. A denied call on one resource skips that resource and adds a warning. Resources tagged `CostOptimization=disabled` are left out. If the tag lookup fails, the report warns that exclusion tags may not be applied.

## More

- [docs/CONFIGURATION.md](https://github.com/gutehall/aws-finops-agent/blob/main/docs/CONFIGURATION.md): tag policy, price sources and cache, local model review.
- [docs/MCP.md](https://github.com/gutehall/aws-finops-agent/blob/main/docs/MCP.md): `aws-finops-agent-mcp`, a local stdio MCP server for Cursor, Kiro, Claude Code and VS Code. Install with `pip install "aws-finops-agent[mcp]"`.
- [CONTRIBUTING.md](https://github.com/gutehall/aws-finops-agent/blob/main/CONTRIBUTING.md), [CHANGELOG.md](https://github.com/gutehall/aws-finops-agent/blob/main/CHANGELOG.md), [CODE_OF_CONDUCT.md](https://github.com/gutehall/aws-finops-agent/blob/main/CODE_OF_CONDUCT.md), [SECURITY.md](https://github.com/gutehall/aws-finops-agent/blob/main/SECURITY.md) (report security issues privately).

## License

[MIT](https://github.com/gutehall/aws-finops-agent/blob/main/LICENSE)
