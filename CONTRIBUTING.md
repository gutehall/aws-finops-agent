# Contributing

## Development setup

You need Python 3.11 or newer.

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Run the checks before you open a pull request. CI runs the same three:

```sh
.venv/bin/pytest -q
.venv/bin/ruff check src tests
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
