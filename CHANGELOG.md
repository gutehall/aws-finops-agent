# Changelog

## Unreleased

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
