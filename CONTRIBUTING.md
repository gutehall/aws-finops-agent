# Contributing

Thanks for helping. Bug reports, analyzer requests and pull requests are all welcome. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Report security issues privately, as described in [SECURITY.md](SECURITY.md), never in a public issue or pull request.

## Propose a change

1. For anything larger than a small fix, open an issue first, so we can agree on the approach before you write code.
2. Fork the repository and create a branch from `main`.
3. Set up the dev environment and make your change, with tests (see below).
4. Run the three checks. CI runs the same ones and must pass.
5. Open a pull request against `main` and fill in the checklist. If the change is user-facing, update `README.md` and add a line to `CHANGELOG.md`.

Never put real AWS keys, account ids or report data in code, tests, fixtures or issues. Tests run against stubbed AWS clients, so you do not need an AWS account to contribute.

## Development setup

You need Python 3.11 or newer.

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Run the checks before you open a pull request. CI runs the same three:

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src
```

## Analyzers

Analyzers live in `src/aws_finops_agent/analyzers/`, one module per analyzer. The
docstring of `src/aws_finops_agent/analyzers/__init__.py` describes the contract: the two
kinds of analyzer module, what they return, and how the registry loads them. Register a
new analyzer in `BUILT_IN_ANALYZERS` in `src/aws_finops_agent/services/analyzer_registry.py`.

## AWS access

Only `src/aws_finops_agent/aws/context.py` imports boto3 and creates clients. Everywhere
else, declare a client handle at module level with `regional_client` or `global_client`
from `aws_finops_agent.aws.scan_scope`, and call methods on it directly:

```python
from aws_finops_agent.aws.scan_scope import regional_client

ec2_client = regional_client("ec2")


def list_volumes() -> list[dict]:
    volumes = []
    for page in ec2_client.get_paginator("describe_volumes").paginate():
        volumes.extend(page.get("Volumes") or [])
    return volumes
```

The scan is read-only. Call only methods that start with `describe_`, `get_`, `list_`, or
`batch_get_`, and pass the operation to `get_paginator` as a string literal. Do not pass a
client handle to other functions. `tests/test_readonly.py` checks all of this.

When you add a call, add its IAM action to `iam/read-only-policy.json`. When you remove
the last call to an action, remove the action. `tests/test_policy.py` fails if the policy
and the code disagree.

## Releases (maintainers)

This section is for maintainers. Contributors do not need to bump the version or tag anything.

Releases come from `main` as a `vX.Y.Z` tag. Not every merge needs one.

- **Bump rules:**
  - **Major:** a CLI flag change or a report schema change (HTML or `--json` output).
  - **Minor:** a new analyzer.
  - **Patch:** fixes only.
  - If a release mixes these, the largest bump wins.
- **One number everywhere:** the version is set only in `__version__` in
  `src/aws_finops_agent/__init__.py`. `pyproject.toml` reads it from there, and
  `aws-finops-agent --version` prints it.
- **Cutting a release:** in one pull request, set `__version__`, add a `## vX.Y.Z` section
  at the top of `CHANGELOG.md`, and update the `==X.Y.Z` and `@vX.Y.Z` pins in `README.md`.
  Merge it to `main`. Then tag the merged `main` by hand and push the tag:

  ```sh
  git switch main && git pull --ff-only
  git tag -a vX.Y.Z -m vX.Y.Z
  git push origin vX.Y.Z
  ```

- **What the `Release` workflow does** (`.github/workflows/release.yml`): it skips a tag
  that already has a release, fails if the tag commit is not on `main`, and fails if
  `scripts/release_notes.py` finds the tag is not `vX.Y.Z`, does not match `__version__`,
  or has no changelog section. Otherwise it creates the GitHub release with that section
  as notes. It never creates or moves a tag.
- **PyPI:** the `pypi` job builds the sdist and wheel, refuses a file whose version is not
  the tag, and uploads through trusted publishing. No API token is stored. It runs only
  when the release was created in the same run and the repository variable
  `PUBLISH_TO_PYPI` is `true`. Before setting that variable, register a trusted publisher
  on PyPI for this repository, the `release.yml` workflow, and the `pypi` environment.
- **Tags are immutable:** never force-push or move a tag. If a release is wrong, fix it on
  `main` and cut the next patch.
