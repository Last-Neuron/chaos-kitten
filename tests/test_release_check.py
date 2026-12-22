"""scripts/release_check.py: one version everywhere before a tag is published."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "release_check.py"
pytestmark = pytest.mark.skipif(not SCRIPT.exists(), reason="not in the sdist")


@pytest.fixture
def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_check", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in ("VERSION_FILE", "CHANGELOG", "NPM_PACKAGE", "RELEASE_NOTES"):
        monkeypatch.setattr(module, name, tmp_path / name)
    return module


def _write(check: ModuleType, version: str, npm: str, heading: str) -> None:
    check.VERSION_FILE.write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    check.NPM_PACKAGE.write_text(json.dumps({"version": npm}), encoding="utf-8")
    check.CHANGELOG.write_text(f"## [{heading}\n\n- A change.\n", encoding="utf-8")


def test_accepts_a_release_with_matching_versions(
    check: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(check, "1.0.0", "1.0.0", "1.0.0] - 2027-01-04")
    assert check.main(["v1.0.0"]) == 0
    assert capsys.readouterr().out == "version=1.0.0\nprerelease=false\n"


def test_accepts_a_release_candidate_in_npm_spelling(check: ModuleType) -> None:
    _write(check, "1.1.0rc1", "1.1.0-rc.1", "1.1.0] - Unreleased")
    assert check.main(["v1.1.0rc1"]) == 0


@pytest.mark.parametrize(
    ("npm", "heading", "message"),
    [
        ("0.9.0", "1.0.0] - 2027-01-04", "npm/package.json has version '0.9.0'"),
        ("1.0.0", "1.0.0] - Unreleased", "must carry the release date"),
    ],
)
def test_rejects_a_mismatch(
    check: ModuleType,
    capsys: pytest.CaptureFixture[str],
    npm: str,
    heading: str,
    message: str,
) -> None:
    _write(check, "1.0.0", npm, heading)
    assert check.main(["v1.0.0"]) == 1
    assert message in capsys.readouterr().err


def test_a_written_summary_replaces_the_changelog_section(
    check: ModuleType, tmp_path: Path
) -> None:
    _write(check, "1.0.0", "1.0.0", "1.0.0] - 2027-01-04")
    notes = tmp_path / "notes.md"
    assert check.main(["v1.0.0", "--notes", str(notes)]) == 0
    assert notes.read_text(encoding="utf-8") == "- A change.\n"
    check.RELEASE_NOTES.mkdir()
    (check.RELEASE_NOTES / "1.0.0.md").write_text("In short.\n", encoding="utf-8")
    assert check.main(["v1.0.0", "--notes", str(notes)]) == 0
    assert notes.read_text(encoding="utf-8") == "In short.\n"
