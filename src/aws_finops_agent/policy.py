"""The optional tag policy: required tag keys and which Environment values count as non-prod.

Sources, read once per scan:

1. A JSON file. `FINOPS_POLICY_FILE` names it explicitly; otherwise `finops-policy.json`
   in the working directory is read if it exists. No other place (home, parent
   directories) is ever searched. All keys are optional::

       {"requiredTags": ["Owner", "CostCenter"],
        "environmentTag": "Environment",
        "nonProdValues": ["dev", "test", "sandbox"]}

2. Environment variables, which override the file field by field when set and not blank:
   `FINOPS_REQUIRED_TAGS` and `FINOPS_NON_PROD_VALUES` (comma-separated) and
   `FINOPS_ENVIRONMENT_TAG`.

Invalid input fails closed: a bad file (unreadable, not JSON, unknown key, wrong type)
contributes nothing at all, and a bad environment variable is ignored on its own. Each
case adds a warning. With neither source the policy is empty and the scan is unchanged.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

POLICY_FILE_NAME = "finops-policy.json"
MAX_KEY_CHARS = 128
# AWS allows tag values up to 256 characters.
MAX_VALUE_CHARS = 256

_FILE_KEYS = frozenset({"requiredTags", "environmentTag", "nonProdValues"})


@dataclass(frozen=True)
class TagPolicy:
    required_tags: tuple[str, ...] = ()
    environment_tag: str = "Environment"
    non_prod_values: tuple[str, ...] = ()
    # Where the policy came from, for the progress line, e.g. "finops-policy.json + env".
    source: str | None = None

    @property
    def checks_tags(self) -> bool:
        return bool(self.required_tags)

    @property
    def checks_environment(self) -> bool:
        return bool(self.non_prod_values)

    def non_prod(self, tags: Mapping[str, str] | None) -> str | None:
        """The Environment tag value when it is one of the non-prod values (case-insensitive)."""
        if not tags:
            return None
        value = tags.get(self.environment_tag)
        if value is None:
            return None
        wanted = {v.lower() for v in self.non_prod_values}
        return value if value.strip().lower() in wanted else None

    def missing(self, tags: Mapping[str, str] | None) -> list[str]:
        """Required keys that are absent or blank, in policy order. Unknown tags (None): none."""
        if tags is None:
            return []
        return [key for key in self.required_tags if not (tags.get(key) or "").strip()]


class _Invalid(ValueError):
    pass


def _clean_list(values: Iterable[Any], what: str, max_chars: int, drop_empty: bool) -> tuple[str, ...]:
    out: list[str] = []
    for value in values:
        if not isinstance(value, str):
            raise _Invalid(f"{what} must be a list of strings")
        item = value.strip()
        if not item:
            if drop_empty:
                continue
            raise _Invalid(f"{what} has a blank entry")
        if len(item) > max_chars:
            raise _Invalid(f"{what} entry longer than {max_chars} characters")
        if item not in out:
            out.append(item)
    return tuple(out)


def _clean_key(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _Invalid(f"{what} must be a non-empty string")
    key = value.strip()
    if len(key) > MAX_KEY_CHARS:
        raise _Invalid(f"{what} longer than {MAX_KEY_CHARS} characters")
    return key


def _read_file(path: Path) -> dict[str, Any]:
    """The validated fields of a policy file. Raises _Invalid with the reason."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise _Invalid("file not found") from None
    except (OSError, UnicodeDecodeError) as error:
        raise _Invalid(f"unreadable ({error.__class__.__name__})") from None
    except json.JSONDecodeError as error:
        raise _Invalid(f"not valid JSON ({error.msg} at line {error.lineno})") from None
    if not isinstance(raw, dict):
        raise _Invalid("must be a JSON object")
    unknown = sorted(set(raw) - _FILE_KEYS)
    if unknown:
        raise _Invalid(f"unknown key(s): {', '.join(unknown)}")
    fields: dict[str, Any] = {}
    for key, field, max_chars in (
        ("requiredTags", "required_tags", MAX_KEY_CHARS),
        ("nonProdValues", "non_prod_values", MAX_VALUE_CHARS),
    ):
        if key in raw:
            if not isinstance(raw[key], list):
                raise _Invalid(f"{key} must be a list of strings")
            fields[field] = _clean_list(raw[key], key, max_chars, drop_empty=False)
    if "environmentTag" in raw:
        fields["environment_tag"] = _clean_key(raw["environmentTag"], "environmentTag")
    return fields


def load_policy(
    env: Mapping[str, str] | None = None, cwd: Path | None = None
) -> tuple[TagPolicy, list[str]]:
    """The tag policy and any warnings about ignored configuration. See the module docstring."""
    env = os.environ if env is None else env
    cwd = Path.cwd() if cwd is None else cwd
    warnings: list[str] = []

    def warn(message: str) -> None:
        logger.warning("%s", message)
        warnings.append(message)

    fields: dict[str, Any] = {}
    sources: list[str] = []

    explicit = (env.get("FINOPS_POLICY_FILE") or "").strip()
    path = Path(explicit) if explicit else cwd / POLICY_FILE_NAME
    if explicit or path.exists():
        try:
            fields.update(_read_file(path))
            sources.append(explicit or POLICY_FILE_NAME)
        except _Invalid as error:
            warn(f"Tag policy file {path} ignored: {error}")

    from_env = False
    for var, field in (
        ("FINOPS_REQUIRED_TAGS", "required_tags"),
        ("FINOPS_NON_PROD_VALUES", "non_prod_values"),
        ("FINOPS_ENVIRONMENT_TAG", "environment_tag"),
    ):
        value = env.get(var)
        if value is None or not value.strip():
            continue
        try:
            if field == "environment_tag":
                fields[field] = _clean_key(value, var)
            else:
                max_chars = MAX_KEY_CHARS if field == "required_tags" else MAX_VALUE_CHARS
                cleaned = _clean_list(value.split(","), var, max_chars, drop_empty=True)
                if not cleaned:
                    # Only commas and blanks: never let it silently clear the file's list.
                    raise _Invalid(f"{var} has no entries")
                fields[field] = cleaned
            from_env = True
        except _Invalid as error:
            warn(f"Tag policy setting {var} ignored: {error}")
    if from_env:
        sources.append("env")

    if not fields:
        return TagPolicy(), warnings
    return TagPolicy(**fields, source=" + ".join(sources) or None), warnings
