# Changelog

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
