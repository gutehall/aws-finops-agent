# Security policy

`aws-finops-agent` runs with your AWS credentials, so security reports matter to us. Please report them privately, not in a public issue, pull request or discussion.

## How to report

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**, or go to <https://github.com/gutehall/aws-finops-agent/security/advisories/new>.

Include:

- the version (`aws-finops-agent --version`) and how you installed it
- what you did, what happened, and what you expected
- the impact as you see it, and a proof of concept if you have one

Do not include real AWS keys, account data or report files. Redact them, or describe them.

## What to expect

- We acknowledge a report within 7 days.
- We send an assessment, and a fix plan if the report is valid, within 30 days.
- We fix the issue in the next patch release, credit you in the advisory unless you ask us not to, and then publish the advisory.

This is a volunteer-maintained project, so these are targets, not guarantees.

## Scope

In scope:

- **A write, or a call outside the read-only policy.** The scan calls any AWS API that is not a Describe, Get, List or BatchGet call, or calls an action that [`iam/read-only-policy.json`](iam/read-only-policy.json) does not list.
- **Policy gaps.** The policy grants an action the scan does not call and the README does not document, or the read-only checks in `tests/test_readonly.py` and `tests/test_policy.py` can be bypassed.
- **Credential handling.** Credentials, tokens or other secrets leak into the terminal, logs, the HTML or JSON report, the price cache, or a model prompt. A role is assumed, or another account is scanned without its own profile.
- **The report.** Account data in the HTML report can run script, or the report loads something from outside the file.
- **The model and the MCP server.** Account data sent to the model can change findings, amounts or totals. The model is reached at an address other than the one you configured. The MCP server lets an editor do more than a read-only scan.
- **Supply chain.** The release workflow, the published package, or how dependencies are declared in `pyproject.toml`.

Out of scope:

- Findings that are wrong or savings that are mis-estimated. These are normal bugs: open an issue.
- Permissions you grant beyond `iam/read-only-policy.json`.
- A compromised machine, AWS profile or self-hosted model server.
- Problems in AWS, Ollama or other upstream projects. Report those upstream.

## Supported versions

Only the latest release gets security fixes. Upgrade to it before you report.
