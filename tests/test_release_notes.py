"""scripts/release_notes.py: the GitHub release notes for a tag, run as the workflow runs it."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

import aws_finops_agent

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "release_notes.py"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=ROOT
    )


def write_repo(root: Path, version: str, changelog: str) -> None:
    package = root / "src" / "aws_finops_agent"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    (root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")


def test_matching_tag_prints_its_changelog_section():
    tag = f"v{aws_finops_agent.__version__}"
    result = run(tag)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip()
    assert "\n## v" not in result.stdout
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"\n## {tag}\n\n{result.stdout}" in changelog


def test_current_version_is_1_0_0_with_its_section():
    result = run("v1.0.0")
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("### Breaking Changes")
    assert "First Python release." not in result.stdout


def test_tag_not_vxyz_exits_non_zero():
    for tag in ("0.2.0", "v0.2", "v0.2.0-rc1", "release"):
        result = run(tag)
        assert result.returncode != 0
        assert result.stdout == ""
        assert "is not vX.Y.Z" in result.stderr


def test_tag_not_matching_version_exits_non_zero():
    result = run("v0.1.0")
    assert result.returncode != 0
    assert result.stdout == ""
    assert "does not match __version__" in result.stderr


def test_section_with_date_heading_and_missing_or_empty_section(tmp_path):
    spec = importlib.util.spec_from_file_location("release_notes", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    write_repo(tmp_path, "1.2.3", "# Changelog\n\n## v1.2.3 — 2026-12-02\n\nNotes.\n\n## v1.2.2\n\nOld.\n")
    assert module.notes_for("v1.2.3", tmp_path) == "Notes.\n"

    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n\n## v1.2.3\n\n## v1.2.2\n\nOld.\n")
    with pytest.raises(module.ReleaseNotesError, match="empty"):
        module.notes_for("v1.2.3", tmp_path)

    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n\n## v1.2.2\n\nOld.\n")
    with pytest.raises(module.ReleaseNotesError, match="no '## v1.2.3' section"):
        module.notes_for("v1.2.3", tmp_path)


def test_wrong_argument_count_exits_2():
    assert run().returncode == 2
    assert run("v0.2.0", "v0.2.0").returncode == 2
