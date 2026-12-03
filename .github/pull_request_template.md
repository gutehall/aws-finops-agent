## What and why

<!-- What this changes, and why. Link the issue it fixes, if any. -->

## Checklist

- [ ] `.venv/bin/pytest -q` passes
- [ ] `.venv/bin/ruff check src tests scripts` passes
- [ ] `.venv/bin/mypy src` passes
- [ ] Tests cover the change
- [ ] AWS calls added or removed: `iam/read-only-policy.json` updated to match (`tests/test_policy.py`)
- [ ] User-facing change (CLI flag, report, config, analyzer): `README.md` and `CHANGELOG.md` updated
- [ ] No real AWS keys, account ids or report data in code, tests or fixtures

Security issues go through private reporting, not pull requests. See [SECURITY.md](https://github.com/gutehall/aws-finops-agent/blob/main/SECURITY.md).
