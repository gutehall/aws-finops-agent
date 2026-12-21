# Changelog

## Unreleased

### Changed
- A denied or failed AWS call no longer looks like a clean analyzer run. Listing failures still fail that analyzer. A failure on one resource skips that resource, invents no finding, and adds a report warning. Missing CloudWatch datapoints stay unknown use, not idle.
- If the tag lookup fails, the report warns that `CostOptimization=disabled` exclusion tags may not be applied.
- `--out` and `--json` refuse a missing or unwritable parent directory before the scan starts.
- Cost Explorer usage is left at 0 when a service mixes units, instead of summing unlike quantities.
- The local model review always says how many findings got no verdict when the batch cap is reached.
- MCP `scan_account` accepts `refresh: true` to skip the session cache. A second scan while one is running returns a scan-in-progress error.
- Savings totals count each resource once, at its largest waste or right-size finding. Overlapping Graviton or resize savings on an idle resource no longer add on top of removing it.
- Missing or unreadable CloudWatch metrics are treated as unknown use, not idle. Idle, unused, oversized and TERMINATE findings need datapoints that show low use.
- EKS utilization findings need Container Insights metrics. SageMaker, Route 53, RDS, ECS/Fargate, API Gateway, EBS, Lambda and CloudWatch Logs findings use the metric and platform details documented in `docs/CONFIGURATION.md`.
- Prices follow the instance operating system and RDS engine when those can be mapped. A Reserved Instance recommendation needs the instance to have run at least 90% of the last 30 days, and is skipped when a Savings Plan may already cover it.

## v2.0.2

### Added
- Security Hub analyzer (regional). It flags an older version of a standard that is on next to a newer one (CIS 1.2.0 next to CIS 1.4.0). The savings count the active control findings that no other enabled standard shares, at $0.001 per check and one check per finding per day, graded `share`. It lists `Removed`, `Resigned`, `Deleted` or `AccountSuspended` member accounts at $0. Regions without Security Hub are skipped. The read-only policy gains `securityhub:DescribeHub`, `GetEnabledStandards`, `GetFindings` and `ListMembers`. (#17)
- Bedrock: Cost Explorer names ending in `(Amazon Bedrock Edition)` (for example `Claude Sonnet 4.5 (Amazon Bedrock Edition)`) map to the Bedrock analyzer. Claude Sonnet 4.5 and Haiku 4.5 are priced, Sonnet 4.5 suggests Haiku 4.5, and inference-profile ids (`eu.anthropic.*`) are priced as their base model. (#16)

### Fixed
- `EC2 - Other` spend also runs the EBS analyzer, not only the NAT gateway analyzer. Each analyzer gives its own result, and EBS runs once when `Amazon Elastic Block Store` is also billed. (#16)
- S3: CloudFront distributions are listed once per scan, not once per bucket. (#16)
- S3: `AllRequests` is read with `FilterId=EntireBucket`. A bucket without request metrics no longer counts as idle, and gets no Standard-IA recommendation. (#16)
- `REDUCE_TIMEOUT` findings that save money reach the report as right-sizing. (#17)
- SQS: falling back to the embedded rate no longer logs a warning. (#17)

## v2.0.1

### Fixed
- Live pricing: S3, SQS, API Gateway and Fargate lookups now get prices from the Price List API instead of falling back to embedded prices and logging a warning per resource. The filters now use the attributes the API has: S3 `volumeType` (Glacier Flexible Retrieval is `Amazon Glacier`), SQS service code `AWSQueueService` with its `queueType` values, API Gateway `operation` and `cacheMemorySizeGb`, and Fargate products picked by usage type. (#14)
- Tiered prices use the lowest tier, not whichever tier is listed first (S3 Standard: $0.023/GB-month). (#14)
- API Gateway cache: a live price is converted back to hourly before callers scale it to a month. (#14)
- S3: only stored-bytes rates are used, so a class that lists only a staging rate (Glacier Deep Archive in eu-west-1) falls back to the embedded price. (#14)

## v2.0.0

### Breaking Changes
- Report schema (`--json` and HTML): `savings` gains `actionable` and `byEvidence` (`priced`, `rate`, `share`, `ungraded`), and each finding gains `evidence`. The HTML headline is now `savings.actionable` (priced + rate card) per month, not every finding. `savings.total` is unchanged: still every positive waste and right-size finding, and the four `byEvidence` buckets sum to it. Commitments stay in `savings.commitment`, outside `total` and `byEvidence`. Governance rows stay $0 and outside every bucket.

### Added
- Evidence grade on each finding: `priced` (measured quantity × live Price List quote), `rate` (measured quantity × embedded unit price), `share` (assumed fraction of unidentified usage), or none (ungraded). Findings without an explicit grade take one from their price source. Findings that assume a percent of a service or feature cost are marked `share` (CloudWatch, S3, EFS IA, NAT gateway, API Gateway cache, SageMaker, OpenSearch, ECS, ElastiCache reservations, EC2 underutilized, EKS bin-packing, Step Functions retention, WAF, VPC, Route 53, GuardDuty, Macie, Config, CloudFront, DocumentDB, messaging).
- The Summary shows priced, rate card, assumed share and ungraded amounts under the headline. Each finding card shows its evidence. The MCP short finding row includes `evidence`.

### Changed
- Backup: old recovery points are billed at the full storage rate ($0.05/GB, or $0.10 per point without a size), graded `rate`. The extra × 0.3 is removed from the vault check and the plan lifecycle check.
- ECR: savings are `size_gb × $0.10` on the stale-repository and old-image findings, with no $1 floor. The old-image (lifecycle policy) finding moves from $0.05/GB to $0.10/GB. Both are graded `rate`. When the repository size metric is missing, the stale-repository finding shows $0 and the old-image recommendation is left out, like any recommendation that saves nothing.
- Model verdicts still label findings only; they never change dollars or totals. CloudWatch, Backup, ECR and EFS were not added to the Price List client; their unit rates stay embedded.

## v1.0.1

### Fixed
- Dropped findings: the function-analyzer adapter now maps `SCALE` and `OPTIMIZE_MEMORY` to right-sizing, so Redshift and EKS node downsizes and Lambda memory right-sizing reach the report and the totals. `resource_count` counts only the findings that are kept. (#10)
- Lambda: an uninvoked function is reported as waste first. The zero-savings timeout suggestion is removed. (#10)
- Spend view: analyzed services (e.g. `AWS Lambda`) and sibling services that share one analyzer (Step Functions, EventBridge) now show as run, not "not run". (#10)
- Estimates: API Gateway cache savings and the HTTP API migration estimate scale 7-day requests to a month (`30/7`). The ELB LCU estimate uses average processed GB per hour × 730 h. (#10)
- Failed analyzers: a function analyzer whose main listing call fails now shows a failed-analyzer warning, not "no savings". An analyzer that covers several sub-services fails as a whole when one sub-service listing is denied. (#10)
- Savings Plans: only access denied is cached as "no plans". Other errors are retried on the next lookup. (#10)
- MCP: the `scan_account` cache key includes `concurrency`. (#10)

### Documentation
- Added SECURITY.md, CODE_OF_CONDUCT.md, and issue and PR templates. The README now states scope, limitations and license. (#11)
- The LICENSE copyright holder is now Mathias Gutehall, matching the package metadata.

## v1.0.0

### Breaking Changes
- Report schema (`--json` and HTML): findings can have `kind: "governance"`, and findings gain optional `missingTags` and `environment` fields. They appear only when a tag policy is configured. Without a policy, the report keys are unchanged; amounts change as listed under Fixed. (#7)
- `iam/read-only-policy.json` adds `backup:ListBackupPlans`, `backup:GetBackupPlan`, `events:ListArchives`, `ecs:ListContainerInstances` and `kms:GetKeyRotationStatus`. Update the policy attached to your scan role or user, or those checks fail with access denied.

### Added
- Tag policy (optional): set it in `./finops-policy.json`, `FINOPS_POLICY_FILE`, or `FINOPS_*` env vars. Each resource missing required tag keys gets one $0 governance finding. These findings are kept regardless of `--min-savings` and never counted in totals. Findings tagged with a non-prod environment are sorted after prod findings. Invalid config is ignored with a warning. (#7)
- MCP server: the optional extra `mcp` adds the `aws-finops-agent-mcp` stdio server. It offers `scan_account`, `get_finding`, `get_analyzer` and `list_analyzers`. See `docs/MCP.md`. (#8)
- Retention checks: CloudWatch log groups with no retention are flagged at any size. Backup plans with no delete-after lifecycle and EventBridge archives with no retention are also flagged. (#5)
- Persistent price cache: live price quotes are stored in a local SQLite file with a TTL. Settings: `FINOPS_AGENT_PRICE_CACHE`, `FINOPS_AGENT_PRICE_CACHE_PATH` and `FINOPS_AGENT_PRICE_CACHE_TTL_HOURS` (default 24). (#6)

### Changed
- Ollama review is faster and deterministic. It uses a pooled session, a cached model lookup and model ranking. It also sends JSON Schema structured outputs, uses temperature 0, and picks one context size per review. New env vars: `OLLAMA_CONCURRENCY`, `OLLAMA_TEMPERATURE`, `OLLAMA_KEEP_ALIVE`, `OLLAMA_THINK` and `OLLAMA_NUM_CTX`. (#3)

### Fixed
- Pricing, metrics and math across analyzers:
  - SageMaker, Fargate and non-hourly Price List units no longer inflate monthly cost 730x.
  - Right-sizing and RI math is corrected.
  - CloudWatch namespaces, dimensions and regions are corrected.
  - The same saving is no longer counted twice across analyzers.
  - Duplicates keep the larger saving, and resources match by exact ARN.
  - Truncated AWS API calls are now fully paginated.

## v0.2.0

First Python release.

### Added
- `--version` prints the package version and exits 0.
- Releases: each `vX.Y.Z` tag on `main` publishes a GitHub release with its changelog section as notes, and uploads the sdist and wheel to PyPI through trusted publishing when that is enabled. See CONTRIBUTING.md.

### Fixed
- Profiles with `mfa_serial` ask for the MFA code once per run, on stderr, and fail clearly when stdin is not a terminal.
- SQS: the price is looked up once per queue type and region, so a failed lookup warns once. Monthly cost now scales the 7-day metric window to 30 days, and the reasoning says "7 days".
- Findings that save $0.00/mo no longer appear in the top lists of the report and the terminal summary.
- Cost Explorer names "EC2 - Other", "Amazon Elastic Load Balancing", "AmazonCloudWatch" and "Amazon EC2 Container Registry (ECR)" now run their analyzers.

### Changed
- Rewritten in Python: same CLI flags, exit codes, read-only scan, HTML and JSON report, and local model review. Requires Python 3.11 or later; Node.js is no longer used.
- `iam/read-only-policy.json` drops seven actions the scan never called: `ec2:DescribeReservedInstances`, `elasticmapreduce:DescribeCluster`, `outposts:ListSites`, `route53:GetHealthCheck`, `s3:GetBucketTagging`, `s3:GetIntelligentTieringConfiguration`, `workspaces:DescribeWorkspaceBundles`.

## v0.1.0 — 2026-11-26

First public release.

### Features
- CLI and AWS session: profile and region flags, progress output, and a terminal summary
- Discovery and analyzers: Cost Explorer inventory, service analyzers, live prices, and resource identity
- Ollama review: self-hosted LLM client, finding verdicts, and service notes
- HTML report: self-contained savings page and JSON output
- Read-only IAM policy, README, and scan-boundary tests
