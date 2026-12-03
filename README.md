# aws-finops-agent

A local command-line tool that scans one AWS account and writes a self-contained HTML report of cost savings. It is for engineers and FinOps teams who want a cost review they can run themselves, without a SaaS product or access granted to a third party.

- **Local:** it runs on your machine with your own AWS profile. Nothing is sent anywhere except AWS, and your own model server if you set one up.
- **Read-only:** it calls only Describe, Get, List and BatchGet APIs, and never changes your account.
- **Open source:** MIT licensed. See [LICENSE](LICENSE).

```bash
aws-finops-agent --profile prod --out report.html --open
```

## Limitations

- **One account per run.** The tool never assumes a role. To scan another account, run it with that account's profile.
- **Cost Explorer is required.** It is the only cost source, so Cost Explorer must be enabled in the account, and the profile needs `ce:GetCostAndUsage`.
- **Self-hosted models only.** The optional model review uses Ollama or an OpenAI-compatible server you run. There is no cloud model provider.
- **Recommendations, not remediation.** The report tells you what to change. It never changes anything, and you decide what to act on. Savings are estimates from list prices.

## Install

You need Python 3.11 or newer. Releases are listed on the [latest GitHub release](https://github.com/gutehall/aws-finops-agent/releases/latest) page and published to [PyPI](https://pypi.org/project/aws-finops-agent/).

In a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "aws-finops-agent==1.0.0"
aws-finops-agent --version
```

Activate the venv, or put `.venv/bin` on your PATH, to run `aws-finops-agent` directly.

As an isolated command with [pipx](https://pipx.pypa.io/):

```bash
pipx install aws-finops-agent
```

From the release tag on GitHub, without PyPI:

```bash
pip install "git+https://github.com/gutehall/aws-finops-agent@v1.0.0"
```

## Choosing a profile and regions

```bash
aws-finops-agent --profile prod
aws-finops-agent --profile prod --regions eu-west-1,eu-north-1 --days 30 --min-savings 5
aws-finops-agent --profile prod --service "Amazon Simple Storage Service"
aws-finops-agent --profile prod --no-llm
```

- **`--profile`**: reads credentials for that profile from `~/.aws/config` and `~/.aws/credentials`, including SSO and `credential_process` profiles. Without it, the default credential chain is used: environment variables, `AWS_PROFILE`, then instance or container roles.
- **`--regions`**: the regions to scan. The default is the profile's `region` in the shared config, otherwise `eu-west-1`. Regional analyzers run once in each region. Global ones (S3, CloudFront, Route 53, Support) run once per scan. Cost Explorer and the Price List API are always called in `us-east-1`.
- **`--days`**: the Cost Explorer window. The default is 30.
- **`--service`**: analyze only one Cost Explorer service. Use the exact name the report's Spend view shows.
- **`--min-savings`**: findings below this monthly amount are left out of the report and the totals. The summary states the floor. Governance rows from the [tag policy](#tag-policy-optional) are $0 by design and are always kept.
- **`--concurrency`**: how many analyzers run at once. The default is 4 and the maximum is 32. The highest-spend services start first.
- **`--out`**: the HTML report path. The default is `aws-finops-report.html`.
- **`--json <file>`**: also write the same result, including the model's labels, as JSON.
- **`--open`**: open the report in your browser when the scan finishes.

The tool never assumes a role into another account. To scan another account, run it with that account's profile.

## Permissions and what is read

The scan only calls Describe, Get and List APIs. It never creates, changes, tags or deletes anything. The test suite fails if the source calls a method that does not start with `describe_`, `get_`, `list_` or `batch_get_`, creates an SSM, Secrets Manager, DynamoDB, SNS or Athena client, or mentions `put_item` or `assume_role`.

[`iam/read-only-policy.json`](iam/read-only-policy.json) lists every action the scan calls, plus `ce:GetCostForecast`, `timestream:DescribeEndpoints` (used by the Timestream SDK for endpoint discovery) and `ecs:ListTagsForResource` (for reading ECS tags). A test fails if the policy misses an action the source calls, or grants one it does not. Attach it to the role or user behind your profile:

```bash
aws iam create-policy --policy-name aws-finops-agent-read-only \
  --policy-document file://iam/read-only-policy.json
```

The scan reads:

- **Cost Explorer** (`ce:GetCostAndUsage`): every billed service, and the spend per service and region over the window. Cost Explorer is the only cost source; Athena and CUR are not used.
- **Price List** (`pricing:GetProducts`) and **EC2 spot price history** (`ec2:DescribeSpotPriceHistory`): live unit prices.
- **The analyzers**: the Describe, Get and List calls for each service that has spend and an analyzer, such as EC2, EBS, RDS, S3, ELB, NAT gateways, Lambda, ECS, EKS, ElastiCache, OpenSearch and SageMaker. A billed service with no analyzer is still listed with its spend.
- **Savings Plans** (`savingsplans:DescribeSavingsPlans`): existing coverage, so an EC2 reservation is not suggested twice.
- **Tagging** (`tag:GetResources`): fills in the name and tags of a finding when its analyzer did not record them.
- **STS** (`sts:GetCallerIdentity`): the account id.

If a call is denied, that analyzer's result becomes a warning and the other analyzers continue.

Resources tagged `CostOptimization=disabled` are left out of the report.

## Tag policy (optional)

A tag policy adds two checks. Both are off by default, and without a policy the report is unchanged.

- **Required tags:** each resource behind a finding that lacks a required tag key, or has it with a blank value, gets one **governance** row listing the missing keys.
- **Non-prod environments:** findings whose environment tag holds a non-prod value are marked (for example **Environment: dev (non-prod)**) and listed after the prod and untagged findings.

Put the policy in `finops-policy.json` in the directory you run the scan from. All keys are optional:

```json
{
  "requiredTags": ["Owner", "CostCenter"],
  "environmentTag": "Environment",
  "nonProdValues": ["dev", "test", "sandbox"]
}
```

Environment variables override the file, field by field, when they are set and not blank:

| Variable | Meaning |
| --- | --- |
| `FINOPS_POLICY_FILE` | Read this file instead of `./finops-policy.json`. |
| `FINOPS_REQUIRED_TAGS` | Required tag keys, comma-separated, e.g. `Owner,CostCenter`. |
| `FINOPS_ENVIRONMENT_TAG` | The tag key that names the environment. The default is `Environment`. |
| `FINOPS_NON_PROD_VALUES` | Environment values that mark non-prod, comma-separated. Matched without regard to case. |

- Only `./finops-policy.json` in the working directory, or the path in `FINOPS_POLICY_FILE`, is read. Home and parent directories are never searched.
- An invalid file (unreadable, not JSON, an unknown key, or a wrong type) is ignored entirely, with a warning. An invalid environment variable is ignored on its own, with a warning.
- Governance rows have $0 savings and are never counted in the totals. `--min-savings` does not drop them.
- A resource whose tags could not be read is not judged. Resources tagged `CostOptimization=disabled` are still left out.
- Non-prod marking only changes the order of the findings. Savings and totals stay the same.

## How prices are sourced

- **Live prices:** each analyzer prices resources from the AWS Price List API, and from spot price history for spot prices. These findings show **Price source: AWS Price List API (live)**.
- **Price cache:** live on-demand, spot, Reserved Instance and Fargate quotes are kept in memory for the run and in a local SQLite file across runs, so a repeat scan does not ask the Price List API again for a price it already has. A cached live quote still shows as live: the cache only stores it, it is not a third price source. Embedded fallback figures are never stored. When a stored quote has expired and the Price List call fails, the expired quote is used (with a warning) before the embedded table, if it is no more than 30 days old. `LOG_LEVEL=info` logs each cache hit and miss.

  | Setting | Default | Meaning |
  | --- | --- | --- |
  | `FINOPS_AGENT_PRICE_CACHE` | on | `0`, `false`, `off` or `no` keeps prices in memory only, as before. |
  | `FINOPS_AGENT_PRICE_CACHE_PATH` | `$XDG_CACHE_HOME/aws-finops-agent/prices.sqlite` (`~/.cache/...` when unset) | The cache file. Delete it to clear the cache. |
  | `FINOPS_AGENT_PRICE_CACHE_TTL_HOURS` | `24` | Hours a stored quote stays fresh before it is fetched again. |
- **When the Price List call fails:** the analyzer uses its embedded figures instead. These are mostly a table of published list prices, but some are estimates: a spot price is taken as 30% of on-demand, and a reservation as a fixed discount. Those findings show **Published list figure (embedded table)**, so treat them as approximate.
- **When neither has a price:** the price stays at zero, and a recommendation with no savings is left out.
- **Commitments:** reservation and Savings Plan recommendations are totalled separately and never added to waste.

## Local model review (optional)

When a local model is available, it labels each finding `confirm`, `false_positive` or `unsure`, with one short reason. It can also suggest which billed services without an analyzer deserve a later look; these show as **Unverified notes**. The model never changes a finding, a dollar amount or the totals, so `--no-llm` produces the same savings.

Only self-hosted models are used. There is no cloud provider and no API key.

| Setting | Default | Meaning |
| --- | --- | --- |
| *(none set)* | | Ask `http://localhost:11434/api/tags` once with a 1 s timeout, then pick the best pulled chat model (see below). If nothing answers, the model is skipped. |
| `LLM_PROVIDER` | `ollama` | `ollama` or `selfhosted`. Any other value makes no call. |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | `http://localhost:11434`, auto | Another Ollama server or model. `OLLAMA_MODEL` always wins over auto-selection. With only `OLLAMA_HOST` set, the model is `llama3:8b`. |
| `LLM_BASE_URL`, `LLM_MODEL` | | An OpenAI-compatible server (vLLM, llama.cpp, LM Studio). The URL ends before `/chat/completions`. |
| `LLM_TIMEOUT_S` | `300` | Seconds allowed per request. |
| `OLLAMA_NUM_CTX` | per review | Context size. Unset, each review picks one of 8192, 16384, 24576 or 32768 tokens from its largest prompt. Set, it is used as is. Either way it is capped at what the model reports. |
| `OLLAMA_CONCURRENCY` | `1` | Model calls that may run at once. Match the server's `OLLAMA_NUM_PARALLEL`. |
| `OLLAMA_TEMPERATURE` | `0` | Sampling temperature, 0 to 2. 0 gives the same answer for the same findings. |
| `OLLAMA_THINK` | `false` | `true` lets a thinking model (for example `qwen3`) reason before it answers. Off, it answers directly, which is faster. |
| `OLLAMA_KEEP_ALIVE` | `10m` | How long Ollama keeps the model loaded after the last call. |
| `LOG_LEVEL` | `warn` | `info` also prints Ollama's token counts and time for each call, and price cache hits and misses. |

At most five batches of findings are sent, highest savings first. Account data goes inside data markers and is treated as data, never as instructions.

### How Ollama is used

- **Model choice.** Embedding models are skipped, by name and by the capabilities `/api/show` reports. Of the rest, a model trained on at least 16384 tokens of context comes first. Then these families, in order: `qwen2.5-coder`, `qwen3`, `qwen2.5`, `llama3.3` / `llama3.1`, `gemma3`, `mistral-nemo`. `/api/show` is asked once per model and run.
- **Structured output.** Each call sends a JSON Schema as Ollama's `format`, so the reply has the expected keys and verdict values. An older Ollama that rejects a schema gets `"format": "json"` instead. The reply is still checked before it is used.
- **One context size per review.** All calls in a review send the same `num_ctx`, so Ollama does not reload the model between calls.
- **Short context.** A model with 8192 tokens of context or less gets smaller batches. The terminal then prints a yellow hint, and a longer-context model will review more findings.

### Recommended models

| Memory for the model | Model |
| --- | --- |
| 8 GB | `qwen2.5-coder:7b` or `qwen3:8b` |
| 16 GB | `qwen2.5-coder:14b` or `qwen3:14b` |
| 32 GB or more | `qwen2.5-coder:32b` or `qwen3:32b` |

`llama3:8b` still works, but its 8192-token context means smaller batches.

On the Ollama server, these settings make reviews faster and use less memory: `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, and `OLLAMA_NUM_PARALLEL` set to the same value as `OLLAMA_CONCURRENCY`. They are server settings, not settings of this tool.

## The report

When the scan finishes, the terminal prints:

- the account id
- the spend in the window
- the estimated monthly savings
- the top five items
- with a tag policy, how many resources miss required tags
- one LLM status line
- the report path

Open the report with `--open`, or open the file in any browser:

```bash
xdg-open aws-finops-report.html   # Linux
open aws-finops-report.html       # macOS
```

The report is a single HTML file. CSS and script are inline, nothing is loaded from outside, and the Content Security Policy is `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`. The file can be shared or archived on its own, and every section still shows with JavaScript off. It has three views:

- **Summary:** spend and savings cards, spend bars by service and region, and the top recommendations and waste.
- **Findings:** one card per recommendation or waste item, filterable by kind and priority. With a [tag policy](#tag-policy-optional), resources missing required tags also get a **Governance** card and filter. Each card shows the resource id, name, tags, region, configuration, savings, confidence, reasoning, price source and any model verdict.
- **Spend:** every billed service, its cost for the window, and whether an analyzer ran. Warnings are listed first.

## Editor integration (MCP)

`aws-finops-agent-mcp` is a local MCP server on stdio. Cursor, Kiro, Claude Code and VS Code can run a read-only scan and read the findings, without writing a report file. It is an optional extra: `pip install "aws-finops-agent[mcp]"`. See [docs/MCP.md](docs/MCP.md) for the editor setup and the tools.

## Contributing

Bug reports, analyzer requests and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the dev setup and checks, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Changes per release are in [CHANGELOG.md](CHANGELOG.md).

Report security issues privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

[MIT](LICENSE)
