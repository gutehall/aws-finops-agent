# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`aws-finops-agent`: a local, read-only Python CLI that scans one AWS account (via the user's own profile) and writes a self-contained HTML report of cost savings. An optional self-hosted LLM (Ollama or OpenAI-compatible) labels findings but never changes findings, amounts, or totals. The package is a port of an earlier TypeScript CLI (see "JS number semantics" below).

## Commands

Setup (Python 3.11+):

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Checks (CI runs these on Python 3.11 and 3.12):

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src
```

Single test: `.venv/bin/pytest -q tests/test_readonly.py::test_name` or `-k <expr>`.

Run the CLI: `.venv/bin/aws-finops-agent --profile <p> --regions eu-west-1 --no-llm --out report.html`.

## Scan pipeline

`cli._scan` drives one scan, loading each step lazily via `_step(module, name)`:

1. `aws.context.ScanContext`: the boto3 session and active region. `sts:GetCallerIdentity` gives the account id.
2. `discovery.discover_services`: Cost Explorer is the only cost source. It yields billed services with spend; `service_mappings.SERVICE_MAPPINGS` maps Cost Explorer names to friendly names and flags `has_analyzer`.
3. `analyze.analyze_services`: global analyzers run once, then regional analyzers run once per region (`ctx.use(region)` switches only between passes). Within a pass, highest-spend services start first, bounded by `--concurrency`. Results are joined once with `identity.join_identity` (names/tags, Tagging API fill-in, drops `CostOptimization=disabled` resources).
4. `review.review_findings` + `llm.LLMClient`: optional model verdicts (`confirm` / `false_positive` / `unsure`) and unverified notes.
5. `report.build_report` then `render_html` / `render_json`. The HTML must stay a single file with inline CSS/JS, no external loads, and readable with JavaScript off.

## Analyzers

- One module per analyzer in `src/aws_finops_agent/analyzers/`. The contract is in the docstring of `analyzers/__init__.py`: read it before adding or changing one.
- Two kinds: **class** analyzers (implement the `ServiceAnalyzer` protocol; no-arg constructor that must not call AWS) and **function** analyzers (return `list[OptimizationRecommendation]`, wrapped by `FunctionBasedAnalyzerAdapter`: RESIZE/MODIFY/SCALE/OPTIMIZE_MEMORY/REDUCE_TIMEOUT become right-sizing, TERMINATE becomes waste, other actions are dropped). ECS is a special case wrapped by `EcsAnalyzer`.
- Register a new analyzer in `BUILT_IN_ANALYZERS` in `services/analyzer_registry.py` (scope `regional` or `global`), and set `has_analyzer=True` on its `SERVICE_MAPPINGS` entry.
- A billed service can run more than one analyzer through `AnalyzerCatalog.also` (`EC2 - Other` runs the NAT gateway and EBS analyzers); each analyzer gives its own result.
- Analyzers raise on AWS errors. The registry turns the exception into a failed result that the CLI shows as a warning; the other analyzers continue.
- Pricing: `services/aws_pricing_service.py` uses the live Price List API, with embedded fallbacks in `data/fallback_pricing.py`. Each finding records its price source. Commitment (RI / Savings Plan) recommendations are totalled separately from waste.

## AWS access rules (enforced by tests)

- Only `aws/context.py` imports boto3 or builds clients. Elsewhere, declare module-level handles with `regional_client("svc")` / `global_client("svc")` from `aws.scan_scope`. These resolve via a ContextVar to the active scan and region; worker threads run in a copied context. Do not build clients or read `AWS_REGION` directly. Do not pass client handles to other functions.
- Read-only: call only `describe_*`, `get_*`, `list_*`, `batch_get_*` methods, and pass `get_paginator` a string literal. Never create SSM, Secrets Manager, DynamoDB, SNS, or Athena clients. Never mention `put_item` or `assume_role`. `tests/test_readonly.py` statically scans the source (shared helper `tests/aws_calls.py`).
- Every AWS action called must be in `iam/read-only-policy.json`, and the policy must grant no extra action except the documented ones (`ce:GetCostForecast`, `timestream:DescribeEndpoints`, `ecs:ListTagsForResource`). `tests/test_policy.py` checks both directions. Add or remove actions together with the code.
- Tests isolate boto3 from `~/.aws` with the `aws_env` fixture in `tests/conftest.py`.

## JS number semantics

`utils/js_number.py` reproduces TypeScript behavior (`Math.round`, `toFixed`, `parseFloat`, template formatting) so prices, savings, and text match the old CLI. Use these helpers, not Python's `round`/`str`, for anything user-visible.

## Releases

- The version lives only in `__version__` in `src/aws_finops_agent/__init__.py`.
- A release PR sets the version, adds a `## vX.Y.Z` section at the top of `CHANGELOG.md`, and updates the `==X.Y.Z` / `@vX.Y.Z` pins in `README.md`. After merge, tag `main` by hand. `release.yml` validates the tag via `scripts/release_notes.py`.
- Bump rules: major for a CLI flag or report schema (HTML or `--json`) change, minor for a new analyzer, patch for fixes only.
- Never move or force-push tags.
