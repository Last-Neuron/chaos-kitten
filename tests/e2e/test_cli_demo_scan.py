"""End to end through the real CLI: ``chaos-kitten scan --demo`` against the lab.

The lab runs in-process on an ephemeral 127.0.0.1 port and the command runs
in-process too (typer's ``CliRunner``), with the real engine and no mocks:

* a CI-style run (``--json-output --fail-on high`` with ``$GITHUB_ACTIONS``)
  prints exactly one JSON object on stdout, exits 1, writes every report
  format, emits GitHub annotations on stderr and appends the Markdown job
  summary; its JSON report passes the official benchmark scorer and its SARIF
  passes ``scripts/check_sarif.py``;
* scans that cannot run exit with the documented codes and say why in the
  JSON summary (``failure``): an unreachable target is 3, a missing remote
  spec is 2.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner, Result

from chaos_kitten.cli import app

pytest.importorskip("flask")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_FILE = REPO_ROOT / "examples" / "demo_api" / "expected_findings.yaml"
FORMATS = ("html", "json", "sarif", "markdown", "junit")
EXTENSIONS = {
    "html": ".html",
    "json": ".json",
    "sarif": ".sarif",
    "markdown": ".md",
    "junit": ".junit.xml",
}

pytestmark = [pytest.mark.e2e, pytest.mark.slow]


def _script(name: str) -> ModuleType:
    """Load ``scripts/<name>.py`` (standalone scripts, not package modules)."""
    module_name = f"_chaos_kitten_script_{name}"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(
        module_name, REPO_ROOT / "scripts" / f"{name}.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _free_port() -> int:
    """A loopback port nothing listens on (bound, then released)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def lab_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    from chaos_kitten.demo.lab import start_lab_server

    with start_lab_server(data_dir=tmp_path_factory.mktemp("cli-lab")) as server:
        yield server.url


def _clean_env() -> dict[str, str | None]:
    """Unset every variable that would change the CLI's behaviour (``None`` = unset)."""
    prefixes = ("CHAOS_KITTEN_", "GITHUB_", "RUNNER_")
    exact = ("CI", "NO_COLOR", "FORCE_COLOR", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")
    return {
        name: None for name in os.environ if name.startswith(prefixes) or name in exact
    }


@pytest.fixture()
def run_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """``run_cli(*args, env=...)`` in a temporary working and data directory."""
    monkeypatch.chdir(tmp_path)
    logger = logging.getLogger("chaos_kitten")
    saved = (logger.level, list(logger.handlers), logger.propagate)

    def invoke(*args: str, env: dict[str, str] | None = None) -> Result:
        full_env: dict[str, str | None] = {
            **_clean_env(),
            "CHAOS_KITTEN_HOME": str(tmp_path / "home"),
            "COLUMNS": "100",
            "TERM": "dumb",
            **(env or {}),
        }
        return CliRunner().invoke(app, list(args), env=full_env, catch_exceptions=False)

    try:
        yield invoke
    finally:  # the CLI reconfigures the package logger
        logger.setLevel(saved[0])
        logger.handlers[:] = saved[1]
        logger.propagate = saved[2]


def _summary(result: Result) -> dict[str, Any]:
    lines = result.stdout.splitlines()
    assert len(lines) == 1, f"stdout must be one JSON line:\n{result.stdout}"
    summary = json.loads(lines[0])
    assert isinstance(summary, dict)
    return summary


def test_ci_run_of_the_demo_scan(lab_url: str, tmp_path: Path, run_cli: Any) -> None:
    out = tmp_path / "reports"
    step_summary = tmp_path / "step-summary.md"
    args = ["scan", "--demo", "--target", lab_url, "-o", str(out)]
    for fmt in FORMATS:
        args += ["-f", fmt]
    args += ["--json-output", "--fail-on", "high", "--rate-limit", "400"]
    result = run_cli(
        *args,
        env={"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": str(step_summary)},
    )

    # exit code and the one-object JSON summary
    assert result.exit_code == 1, result.stderr
    summary = _summary(result)
    assert summary["status"] == "completed" and summary["exit_code"] == 1
    assert summary["failure"] is None and summary["errors"] == []
    assert summary["fail_on"] == "high" and summary["max_severity"] == "critical"
    assert summary["stats"]["requests_sent"] > 0
    assert summary["findings"] == sum(summary["counts"].values())

    # every report, at the stable CI names
    assert set(summary["reports"]) == set(FORMATS)
    for fmt in FORMATS:
        path = Path(summary["reports"][fmt])
        assert path == out / f"chaos-kitten-report{EXTENSIONS[fmt]}"
        assert path.stat().st_size > 0, fmt

    # GitHub Actions: annotations on stderr (stdout stays pure JSON), job summary
    annotations = [line for line in result.stderr.splitlines() if line.startswith("::")]
    assert annotations and len(annotations) <= 50
    assert any(line.startswith("::error ") for line in annotations)
    assert "Chaos Kitten" in step_summary.read_text(encoding="utf-8")

    # the reports are right: benchmark scorer and SARIF checker
    scorer = _script("check_benchmark")
    report = json.loads((out / "chaos-kitten-report.json").read_text("utf-8"))
    expected = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    bench = scorer.evaluate(report, expected)
    assert bench.passed, scorer.render_markdown(bench)
    pytest.importorskip("jsonschema")
    sarif_checker = _script("check_sarif")
    assert sarif_checker.main([str(out / "chaos-kitten-report.sarif")]) == 0

    # credentials never reach the reports
    for fmt in FORMATS:
        text = (out / f"chaos-kitten-report{EXTENSIONS[fmt]}").read_text("utf-8")
        assert "alice-token" not in text and "bob-token" not in text, fmt


def test_unreachable_target_exits_3_and_says_why(run_cli: Any) -> None:
    from chaos_kitten.demo import demo_spec_path

    target = f"http://127.0.0.1:{_free_port()}"
    result = run_cli(
        "scan",
        "--target",
        target,
        "--spec",
        str(demo_spec_path()),
        "--no-llm",
        "--json-output",
    )
    assert result.exit_code == 3, result.stderr
    summary = _summary(result)
    assert summary["status"] == "failed"
    assert summary["failure"] == "target_unreachable"
    assert "unreachable" in summary["errors"][0]


def test_missing_remote_spec_is_a_setup_error_exit_2(
    lab_url: str, run_cli: Any
) -> None:
    result = run_cli(
        "scan",
        "--target",
        lab_url,
        "--spec",
        f"{lab_url}/no-such-spec.yaml",
        "--no-llm",
        "--json-output",
    )
    assert result.exit_code == 2, result.stderr
    summary = _summary(result)
    assert summary["failure"] in ("spec", "usage")
    assert summary["errors"]
