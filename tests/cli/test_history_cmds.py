"""``chaos-kitten report`` and ``chaos-kitten scans``: the scan history from the terminal."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import Result

from chaos_kitten.cli import runner as runner_module
from chaos_kitten.cli.commands import scans as scans_module
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine import RunStore
from chaos_kitten.engine.store import OWNER_FILE, STALE_AFTER
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult, ScanStatus
from tests.cli._support import TARGET, make_finding, make_result

Cli = Callable[..., Result]
SCAN_ID = "20261213-101500-abc123"


@pytest.fixture()
def stored(home: Path) -> ScanResult:
    store = RunStore(home)
    result = make_result(
        scan_id=SCAN_ID,
        findings=[
            make_finding(Severity.CRITICAL),
            make_finding(Severity.LOW, path="/x"),
        ],
    )
    store.create(
        SCAN_ID,
        ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}}),
        result=result,
    )
    store.release(SCAN_ID)
    return result


# ------------------------------------------------------------------ report


def test_report_from_scan_id(cli: Cli, stored: ScanResult) -> None:
    result = cli(
        "report", SCAN_ID, "-f", "sarif", "-f", "md", "-f", "junit", "-o", "out"
    )
    assert result.exit_code == 0, result.stderr
    for name in (
        "chaos-kitten-report.sarif",
        "chaos-kitten-report.md",
        "chaos-kitten-report.junit.xml",
    ):
        assert (Path("out") / name).is_file()
    assert "2 finding(s)" in result.stdout


def test_report_from_json_file_default_html(cli: Cli) -> None:
    Path("in.json").write_text(
        make_result(findings=[make_finding()]).model_dump_json(), encoding="utf-8"
    )
    result = cli("report", "in.json")
    assert result.exit_code == 0, result.stderr
    assert Path("chaos-kitten-reports/chaos-kitten-report.html").is_file()


def test_report_min_confidence_filters(cli: Cli) -> None:
    from chaos_kitten.models.common import Confidence

    findings = [
        make_finding(confidence=Confidence.TENTATIVE),
        make_finding(Severity.LOW, path="/y"),
    ]
    Path("in.json").write_text(
        make_result(findings=findings).model_dump_json(), encoding="utf-8"
    )
    assert (
        cli(
            "report", "in.json", "-f", "json", "--min-confidence", "firm", "-o", "o"
        ).exit_code
        == 0
    )
    loaded = ScanResult.model_validate_json(
        Path("o/chaos-kitten-report.json").read_text("utf-8")
    )
    assert len(loaded.findings) == 1


def test_report_errors(
    cli: Cli, stored: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    Path("bogus.json").write_text('{"hello": "world"}', encoding="utf-8")
    result = cli("report", "bogus.json")
    assert result.exit_code == 2 and "not a Chaos Kitten JSON report" in result.stderr
    result = cli("report", "nope")
    assert result.exit_code == 2 and "scans list" in result.stderr
    assert cli("report", "../../etc/passwd").exit_code == 2
    assert cli("report", SCAN_ID, "-f", "docx").exit_code == 2
    import chaos_kitten.reporting as reporting

    monkeypatch.setattr(reporting, "pdf_available", lambda: False)
    result = cli("report", SCAN_ID, "-f", "pdf")
    assert result.exit_code == 2 and "chaos-kitten[pdf]" in result.stderr


# ------------------------------------------------------------------ scans


def test_scans_list_empty(cli: Cli) -> None:
    result = cli("scans", "list")
    assert result.exit_code == 0
    assert "No scans" in result.stdout
    assert json.loads(cli("scans", "list", "--json").stdout) == []


def test_scans_list_and_show(cli: Cli, stored: ScanResult) -> None:
    result = cli("scans", "list")
    assert result.exit_code == 0
    assert SCAN_ID in result.stdout and "CRITICAL" in result.stdout
    data = json.loads(cli("scans", "list", "--json").stdout)
    assert data[0]["id"] == SCAN_ID

    shown = cli("scans", "show", SCAN_ID)
    assert shown.exit_code == 0
    assert "sqli.error" in shown.stdout
    assert "exit " not in shown.stdout  # no exit-code gate line for stored scans
    full = json.loads(cli("scans", "show", SCAN_ID, "--json").stdout)
    assert full["id"] == SCAN_ID and len(full["findings"]) == 2


def test_scans_show_unknown_and_traversal(cli: Cli) -> None:
    assert cli("scans", "show", "nope").exit_code == 2
    assert cli("scans", "show", "../escape").exit_code == 2


def test_scans_open_renders_html(
    cli: Cli, stored: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []

    def fake_open(uri: str) -> bool:
        opened.append(uri)
        return True

    monkeypatch.setattr(scans_module, "OPEN_IN_BROWSER", fake_open)
    result = cli("scans", "open", SCAN_ID)
    assert result.exit_code == 0, result.stderr
    assert (
        len(opened) == 1
        and opened[0].startswith("file://")
        and opened[0].endswith(".html")
    )
    # the second time the existing report is reused
    assert cli("scans", "open", SCAN_ID).exit_code == 0
    assert opened[0] == opened[1]


def test_scans_open_without_browser_warns(
    cli: Cli, stored: ScanResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scans_module, "OPEN_IN_BROWSER", lambda uri: False)
    result = cli("scans", "open", SCAN_ID)
    assert result.exit_code == 0
    assert "could not start a browser" in result.stderr


def test_scans_delete(
    cli: Cli, stored: ScanResult, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = cli("scans", "delete", SCAN_ID)
    assert (
        result.exit_code == 2 and "--yes" in result.stderr
    )  # no terminal, no confirmation
    monkeypatch.setattr(runner_module, "stdin_is_interactive", lambda: True)
    assert cli("scans", "delete", SCAN_ID, input="n\n").exit_code == 0
    assert (home / "scans" / SCAN_ID).is_dir()
    assert cli("scans", "delete", SCAN_ID, input="y\n").exit_code == 0
    assert not (home / "scans" / SCAN_ID).exists()
    assert cli("scans", "delete", SCAN_ID, "--yes").exit_code == 2


def test_scans_delete_refuses_live_scan(cli: Cli, home: Path) -> None:
    store = RunStore(home)
    store.create(
        SCAN_ID,
        ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}}),
        result=make_result(),
    )
    result = cli(
        "scans", "delete", SCAN_ID, "--yes"
    )  # the owner file names this (live) process
    assert result.exit_code == 2
    assert "still running" in result.stderr
    assert (home / "scans" / SCAN_ID).is_dir()


def _leftover(home: Path, **owner: object) -> Path:
    """A RUNNING scan whose owner file was left behind, patched with ``owner``."""
    store = RunStore(home)
    store.create(
        SCAN_ID,
        ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}}),
        result=make_result(status=ScanStatus.RUNNING),
    )
    owner_file = home / "scans" / SCAN_ID / OWNER_FILE
    data = json.loads(owner_file.read_text(encoding="utf-8"))
    data.update(owner)
    owner_file.write_text(json.dumps(data), encoding="utf-8")
    return owner_file


def test_scans_delete_force_deletes_a_live_scan(cli: Cli, home: Path) -> None:
    _leftover(home)
    assert cli("scans", "delete", SCAN_ID, "--yes").exit_code == 2
    result = cli("scans", "delete", SCAN_ID, "--yes", "--force")
    assert result.exit_code == 0, result.stderr
    assert not (home / "scans" / SCAN_ID).exists()


def test_scan_of_a_killed_container_is_not_live(cli: Cli, home: Path) -> None:
    """docker kill: the owner file names another host and its heartbeat stopped."""
    owner_file = _leftover(home, host="dead-container")
    assert "running" in cli("scans", "list").stdout
    old = time.time() - STALE_AFTER - 60
    os.utime(owner_file, (old, old))
    listed = cli("scans", "list").stdout
    assert "incomplete" in listed and "running" not in listed
    assert cli("scans", "delete", SCAN_ID, "--yes").exit_code == 0


def test_scan_of_a_restarted_container_is_not_live(cli: Cli, home: Path) -> None:
    """docker restart: PID 1 exists again, but it is another process."""
    _leftover(home, started="another-boot:1")
    if RunStore(home)._process_start(os.getpid()) is None:
        pytest.skip("process start times are only known on Linux")
    assert cli("scans", "delete", SCAN_ID, "--yes").exit_code == 0


def test_scan_then_list(cli: Cli, fake_engine: Callable[..., object]) -> None:
    fake_engine(make_result())
    assert cli("scan", "-t", TARGET, "--no-llm", "-q").exit_code == 0
    # the fake engine does not persist; the history command still works
    assert cli("scans", "list").exit_code == 0
