# Changelog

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
