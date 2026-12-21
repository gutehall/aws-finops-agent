# Configuration

Optional settings for `aws-finops-agent`. The [README](../README.md) covers install, flags and permissions.

- [Tag policy](#tag-policy)
- [How prices are sourced](#how-prices-are-sourced)
- [Local model review](#local-model-review)

## Tag policy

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
  | `FINOPS_AGENT_PRICE_CACHE` | on | `0`, `false`, `off` or `no` keeps prices in memory only. |
  | `FINOPS_AGENT_PRICE_CACHE_PATH` | `$XDG_CACHE_HOME/aws-finops-agent/prices.sqlite` (`~/.cache/...` when unset) | The cache file. Delete it to clear the cache. |
  | `FINOPS_AGENT_PRICE_CACHE_TTL_HOURS` | `24` | Hours a stored quote stays fresh before it is fetched again. |
- **When the Price List call fails:** the analyzer uses its embedded figures instead. These are mostly a table of published list prices, but some are estimates: a spot price is taken as 30% of on-demand, and a reservation as a fixed discount. Those findings show **Published list figure (embedded table)**, so treat them as approximate.
- **When neither has a price:** the price stays at zero, and a recommendation with no savings is left out.
- **Commitments:** reservation and Savings Plan recommendations are totalled separately and never added to waste.

## Services and metrics the analyzers rely on

- **`EC2 - Other`:** Cost Explorer bills EBS volumes and snapshots, NAT gateways, Elastic IPs and data transfer on this line. The NAT gateway and EBS analyzers both run for it, and the Spend row shows `ran` only when both did.
- **Bedrock Marketplace models:** Cost Explorer names such as `Claude Sonnet 4.5 (Amazon Bedrock Edition)` are covered by the Bedrock analyzer. Inference profile ids (`eu.anthropic.claude-...`) are priced as their base model.
- **Security Hub:** an older version of a standard enabled next to a newer one (CIS 1.2.0 next to CIS 3.0.0) is flagged for disabling. Its savings count the active control findings no other enabled standard shares, at one $0.001 security check per finding per day, so they are graded as an estimate. Member accounts that are `Removed`, `Resigned`, `Deleted` or `AccountSuspended` are listed for cleanup at $0. A region where Security Hub is not enabled is skipped.
- **No data is not zero use:** an idle, unused, oversized or TERMINATE finding needs metric datapoints that show low use. A metric that returns no datapoints or fails to load gives no such finding for that resource.
- **EKS:** CPU, memory and pod counts come from Container Insights (`node_cpu_utilization`, `node_memory_utilization`, `node_number_of_running_pods`). Without Container Insights on a cluster there are no idle, oversized, consolidation or node-type findings for it. Nodegroups that already run on Spot get no Spot recommendation.
- **ECS and Fargate:** tasks run by an ECS service belong to the ECS analyzer. Its count, task-size and auto-scaling alternatives share the id `cluster/service`, so the totals count only the largest. The Fargate analyzer covers standalone tasks, which have no per-task metrics.
- **SageMaker endpoints:** invocations come from `AWS/SageMaker` and CPU from `/aws/sagemaker/Endpoints`, both per `EndpointName` and `VariantName`. Instance types come from the endpoint config.
- **Route 53:** query counts use `DNSQueries` in us-east-1, for public hosted zones only.
- **Prices by platform:** EC2 quotes use the instance's operating system, pre-installed SQL Server and tenancy; RDS quotes use the engine, edition and license model. A platform or engine the scan cannot map is priced as Linux or MySQL and graded rate card.
- **Reserved Instances and Savings Plans:** an instance qualifies for a Reserved Instance when it ran at least 90% of the last 30 days, whatever its CPU. When any Savings Plan may cover it, or the Savings Plan lookup fails, no Reserved Instance is recommended.
- **S3 Standard-IA:** this recommendation needs the bucket's request rate, from the CloudWatch `AllRequests` metric of a request-metrics configuration with the id `EntireBucket` (the id the S3 console gives a whole-bucket filter). Without it the rate is unknown and no Standard-IA recommendation is made.
- **API Gateway:** REST APIs are checked for HTTP API migration, cache hit ratio and unused stages. HTTP and WebSocket APIs are checked for unused stages only. A migration finding needs the REST configuration to be readable; a failed compatibility check gives no finding.
- **EBS:** Cold HDD (`sc1`) is recommended only for a large gp2/gp3 volume with measured low IOPS. `io1`/`io2` volumes are recommended to gp3 only when provisioned and measured IOPS fit gp3.
- **Lambda:** a dead-function finding needs measured zero invocations. Memory reduction from duration alone is graded assumed share.
- **CloudWatch Logs:** Standard log groups with high measured ingest can be flagged for Infrequent Access. The saving is an assumed share, because query frequency is unknown.

## Local model review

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

At most five batches of findings are sent, highest savings first. When findings past that cap get no verdict, the terminal says how many were left out. Account data goes inside data markers and is treated as data, never as instructions.

### How Ollama is used

- **Model choice.** Embedding models are skipped, by name and by the capabilities `/api/show` reports. Of the rest, a model trained on at least 16384 tokens of context comes first. Then these families, in order: `qwen2.5-coder`, `qwen3`, `qwen2.5`, `llama3.3` / `llama3.1`, `gemma3`, `mistral-nemo`. `/api/show` is asked once per model and run.
- **Structured output.** Each call sends a JSON Schema as Ollama's `format`, so the reply has the expected keys and verdict values. An older Ollama that rejects a schema gets `"format": "json"` instead. The reply is still checked before it is used.
- **One context size per review.** All calls in a review send the same `num_ctx`, so Ollama does not reload the model between calls.
- **Short context.** A model with 8192 tokens of context or less gets smaller batches. The terminal then prints a yellow hint, and a longer-context model will review more findings. The same hint names any findings that got no verdict.

### Recommended models

| Memory for the model | Model |
| --- | --- |
| 8 GB | `qwen2.5-coder:7b` or `qwen3:8b` |
| 16 GB | `qwen2.5-coder:14b` or `qwen3:14b` |
| 32 GB or more | `qwen2.5-coder:32b` or `qwen3:32b` |

`llama3:8b` still works, but its 8192-token context means smaller batches.

On the Ollama server, these settings make reviews faster and use less memory: `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, and `OLLAMA_NUM_PARALLEL` set to the same value as `OLLAMA_CONCURRENCY`. They are server settings, not settings of this tool.
