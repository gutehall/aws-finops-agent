# aws-finops-agent

A local command-line tool that scans one AWS account and writes a self-contained HTML report of cost savings. No SaaS, and no access granted to a third party.

- **Local:** runs on your machine with your own AWS profile. Nothing is sent anywhere except AWS, and your own model server if you set one up.
- **Read-only:** calls only Describe, Get, List and BatchGet APIs, and never changes your account.
- **Open source:** MIT licensed.

```bash
pip install "aws-finops-agent==1.0.1"
aws-finops-agent --profile prod --out report.html --open
```

## Install

Needs Python 3.11 or newer. Releases are on [GitHub](https://github.com/gutehall/aws-finops-agent/releases/latest) and [PyPI](https://pypi.org/project/aws-finops-agent/).

```bash
pipx install aws-finops-agent                                          # isolated command
pip install "aws-finops-agent==1.0.1"                                  # in a venv
pip install "git+https://github.com/gutehall/aws-finops-agent@v1.0.1"  # from the tag, without PyPI
```

## Usage

```bash
aws-finops-agent --profile prod --regions eu-west-1,eu-north-1 --days 30 --min-savings 5
aws-finops-agent --profile prod --service "Amazon Simple Storage Service" --no-llm
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile` | default credential chain | AWS profile, including SSO and `credential_process` profiles. |
| `--regions` | profile's `region`, else `eu-west-1` | Comma-separated regions. Global analyzers (S3, CloudFront, Route 53, Support) run once per scan. |
| `--days` | `30` | Cost Explorer window. |
| `--service` | all | Analyze one Cost Explorer service, named as in the report's Spend view. |
| `--min-savings` | none | Leave out findings below this monthly amount. |
| `--concurrency` | `4` | Analyzers run at once, max 32. Highest-spend services start first. |
| `--out` | `aws-finops-report.html` | HTML report path. |
| `--json <file>` | | Also write the result as JSON. |
| `--open` | | Open the report when the scan finishes. |
| `--no-llm` | | Skip the local model review. |

The report is a single HTML file with no external loads, readable with JavaScript off. It has a **Summary**, a filterable **Findings** view, and a **Spend** view listing every billed service and whether an analyzer ran.

## Limitations

- **One account per run.** The tool never assumes a role. Run it once per account profile.
- **Cost Explorer is required.** It is the only cost source.
- **Self-hosted models only.** The optional model review uses Ollama or an OpenAI-compatible server you run.
- **Recommendations, not remediation.** Savings are estimates from list prices. You decide what to act on.

## Permissions and what is read

Attach [`iam/read-only-policy.json`](https://github.com/gutehall/aws-finops-agent/blob/main/iam/read-only-policy.json) to the role or user behind your profile. It lists every action the scan calls; tests fail if the code and the policy disagree, or if the source calls anything but `describe_*`, `get_*`, `list_*` or `batch_get_*`.

```bash
aws iam create-policy --policy-name aws-finops-agent-read-only \
  --policy-document file://iam/read-only-policy.json
```

The scan reads Cost Explorer spend, Price List and spot prices, each analyzed service's resources, Savings Plans coverage, tags, and the account id. A denied call turns that analyzer into a warning; the others continue. Resources tagged `CostOptimization=disabled` are left out.

## More

- [docs/CONFIGURATION.md](https://github.com/gutehall/aws-finops-agent/blob/main/docs/CONFIGURATION.md): tag policy, price sources and cache, local model review.
- [docs/MCP.md](https://github.com/gutehall/aws-finops-agent/blob/main/docs/MCP.md): `aws-finops-agent-mcp`, a local stdio MCP server for Cursor, Kiro, Claude Code and VS Code.
- [CONTRIBUTING.md](https://github.com/gutehall/aws-finops-agent/blob/main/CONTRIBUTING.md), [CHANGELOG.md](https://github.com/gutehall/aws-finops-agent/blob/main/CHANGELOG.md), [SECURITY.md](https://github.com/gutehall/aws-finops-agent/blob/main/SECURITY.md) (report security issues privately).

## License

[MIT](https://github.com/gutehall/aws-finops-agent/blob/main/LICENSE)
