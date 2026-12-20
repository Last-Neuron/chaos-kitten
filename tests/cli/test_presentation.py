"""Presentation helpers: sanitizing, progress rendering, summaries, logging, error panels."""

from __future__ import annotations

import io
import json
import logging

import pytest
from rich.console import Console

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import error_panel
from chaos_kitten.cli.progress import ScanProgress, choose_mode
from chaos_kitten.cli.state import (
    ConsoleLogHandler,
    configure_logging,
    resolve_log_level,
)
from chaos_kitten.cli.summary import (
    SUMMARY_KEYS,
    dumps_summary,
    error_summary,
    gate_text,
    json_summary,
    quiet_line,
    render_summary,
)
from chaos_kitten.cli.ui import (
    counts_text,
    finding_line,
    findings_table,
    format_duration,
    severity_text,
)
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanEvent, ScanStatus
from tests.cli._support import make_finding, make_result


def _console(width: int = 160) -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(
        file=buffer, width=width, color_system=None, force_terminal=False
    ), buffer


# ------------------------------------------------------------------ clean


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("plain", "plain"),
        ("a\x1b[31mred", "a\\x1b[31mred"),
        ("bell\x07", "bell\\x07"),
        ("c1\x9b", "c1\\x9b"),
        ("rtl‮evil", "rtl\\u202eevil"),
        ("zw​sp", "zw\\u200bsp"),
        ("tab\tok", "tab\tok"),
    ],
)
def test_clean(raw: str, expected: str) -> None:
    assert clean(raw) == expected


def test_clean_single_line_and_limit() -> None:
    assert "\n" not in clean("a\nb\r\nc", single_line=True)
    assert clean("x" * 50, 10).endswith("…") and len(clean("x" * 50, 10)) == 10
    assert clean(None) == ""
    assert clean(42) == "42"


# ------------------------------------------------------------------ ui


def test_ui_helpers() -> None:
    assert severity_text(Severity.HIGH).plain == "HIGH"
    assert severity_text("critical", width=10).plain == "CRITICAL  "
    assert format_duration(5.25) == "5.2s" or format_duration(5.25) == "5.3s"
    assert "1m" in format_duration(65)
    text = counts_text(
        {"critical": 1, "high": 0, "medium": 2, "low": 0, "info": 0}
    ).plain
    assert "1 critical" in text and "2 medium" in text
    line = finding_line(make_finding(title="[bold]x[/bold]")).plain
    assert "[bold]x[/bold]" in line and "GET /search" in line


# ------------------------------------------------------------------ progress


def _event(seq: int, type_: str, data: dict[str, object]) -> ScanEvent:
    return ScanEvent(seq=seq, scan_id="s", type=type_, data=data)  # type: ignore[arg-type]


def test_progress_lines_mode() -> None:
    console, buffer = _console()
    progress = ScanProgress(console, mode="lines")
    events = [
        _event(
            1,
            "scan.started",
            {"target": "http://t\x1b]0;x\x07", "profiles": ["a", "b"], "dry_run": True},
        ),
        _event(2, "phase.started", {"phase": "discovery"}),
        _event(
            3,
            "phase.finished",
            {"phase": "discovery", "duration_s": 0.2, "endpoints": 4, "skipped": 1},
        ),
        _event(4, "phase.started", {"phase": "active"}),
        _event(
            5,
            "phase.progress",
            {"phase": "active", "done": 3, "total": 9, "requests": 17},
        ),
        _event(6, "finding", make_finding(Severity.CRITICAL).model_dump(mode="json")),
        _event(7, "log", {"level": "info", "message": "note"}),
        _event(8, "log", {"level": "warning", "message": "not shown here"}),
        _event(
            9, "phase.finished", {"phase": "active", "duration_s": 1, "error": "boom"}
        ),
        _event(10, "phase.started", {"phase": "triage"}),
        _event(11, "phase.finished", {"phase": "triage", "cancelled": True}),
        _event(12, "scan.finished", {"status": "incomplete"}),
    ]
    with progress:
        for event in events:
            progress.handle(event)
    out = buffer.getvalue()
    assert "Scanning http://t\\x1b]0;x\\x07 with 2 attack profile(s)" in out
    assert "dry run" in out
    assert "ok discovery" in out and "4 endpoint(s), 1 skipped" in out
    assert "CRITICAL" in out
    assert "note" in out and "not shown here" not in out
    assert "active failed" in out and "boom" in out
    assert "triage cancelled" in out
    assert progress.findings == 1 and progress.counts["critical"] == 1
    assert progress.requests == 17


def test_progress_never_raises_on_bad_events() -> None:
    console, buffer = _console()
    progress = ScanProgress(console, mode="lines")
    progress.handle(_event(1, "phase.progress", {"requests": "many"}))
    progress.handle(_event(2, "finding", {"severity": None}))
    progress.handle(_event(3, "phase.finished", {"duration_s": "slow"}))
    assert progress.findings == 1


def test_progress_off_and_live_modes() -> None:
    console, buffer = _console()
    off = ScanProgress(console, mode="off")
    off.handle(_event(1, "finding", make_finding().model_dump(mode="json")))
    assert buffer.getvalue() == ""
    live = ScanProgress(console, mode="live")
    with live:
        live.handle(_event(1, "phase.started", {"phase": "active"}))
        live.handle(
            _event(
                2,
                "phase.progress",
                {"phase": "active", "done": 1, "total": 2, "requests": 3},
            )
        )
        live.handle(_event(3, "finding", make_finding().model_dump(mode="json")))
        live.handle(_event(4, "phase.finished", {"phase": "active", "duration_s": 0.5}))
    assert "Error-based SQL injection" in buffer.getvalue()


def test_choose_mode() -> None:
    console, _ = _console()
    assert choose_mode(console, quiet=True, interactive=False) == "off"
    assert (
        choose_mode(console, quiet=False, interactive=False) == "lines"
    )  # not a terminal
    terminal = Console(file=io.StringIO(), force_terminal=True)
    assert choose_mode(terminal, quiet=False, interactive=False) in ("live", "lines")
    assert choose_mode(terminal, quiet=False, interactive=True) == "lines"


# ------------------------------------------------------------------ summary


def test_json_summary_schema() -> None:
    result = make_result(findings=[make_finding(Severity.HIGH)], errors=["e1"])
    summary = json_summary(
        result,
        reports={"html": "r/x.html"},
        exit_code=1,
        data_dir="/d",
        fail_on=Severity.HIGH,
    )
    assert tuple(summary) == SUMMARY_KEYS
    assert summary["findings"] == 1 and summary["max_severity"] == "high"
    assert summary["reports"] == {"html": "r/x.html"}
    line = dumps_summary(summary)
    assert "\n" not in line and json.loads(line) == summary
    error = error_summary("bad config", exit_code=2, target=None)
    assert set(error) == set(SUMMARY_KEYS) and error["status"] == "error"
    assert summary["failure"] is None and error["failure"] == "usage"
    assert error_summary("bug", exit_code=3)["failure"] == "internal"
    assert error_summary("interrupted", exit_code=130)["failure"] is None
    failed = make_result(status=ScanStatus.FAILED, errors=["the target is unreachable"])
    failed.failure = "target_unreachable"
    assert (
        json_summary(failed, reports={}, exit_code=3, data_dir=None, fail_on=None)[
            "failure"
        ]
        == "target_unreachable"
    )
    assert (
        gate_text(failed, exit_code=3, fail_on=None).plain
        == "exit 3: the scan failed (target unreachable)"
    )
    incomplete = make_result(status=ScanStatus.INCOMPLETE)
    assert gate_text(incomplete, exit_code=3, fail_on=None).plain.endswith(
        "the scan is incomplete"
    )


def test_summary_never_cuts_report_paths_or_rule_ids_at_80_columns() -> None:
    """CI logs are often 80 columns: report paths must stay copyable."""
    console, buffer = _console(width=80)
    long_dir = "/tmp/" + "/".join(["a-rather-long-directory-name"] * 4)
    result = make_result(
        findings=[
            make_finding(
                rule_id="auth.unauthenticated_sensitive",
                path="/api/users/{user_id}/notifications/{notification_id}",
                parameter="notification_id",
            )
        ]
    )
    render_summary(
        console,
        result,
        reports={"html": f"{long_dir}/chaos-kitten-report.html"},
        exit_code=0,
        fail_on=None,
    )
    out = buffer.getvalue()
    assert f"{long_dir}/chaos-kitten-report.html" in out  # whole, on one line
    assert "auth.unauthenticated_sensitive" in out  # rule ids stay on one line
    assert "[notification_id]" in out
    assert "…" not in out
    host_wide = make_result(
        findings=[make_finding(method=None, path=None, parameter=None)]
    )
    console, buffer = _console(width=80)
    render_summary(console, host_wide, reports={}, exit_code=0, fail_on=None)
    assert "(host-wide)" in buffer.getvalue()


@pytest.mark.parametrize("width", [40, 60, 80, 132])
def test_findings_table_fits_the_console_and_folds_rule_ids_only_when_narrow(
    width: int,
) -> None:
    rule_ids = [
        "sqli.error",
        "mass_assignment.reflected",
        "auth.unauthenticated_sensitive",
    ]
    findings = [
        make_finding(rule_id=rule_id, path="/api/users/{user_id}", parameter="user_id")
        for rule_id in rule_ids
    ]
    console, buffer = _console(width=width)
    console.print(findings_table(findings))
    lines = buffer.getvalue().splitlines()
    assert max(len(line.rstrip()) for line in lines) <= width  # nothing cropped
    whole = all(any(rule_id in line for line in lines) for rule_id in rule_ids)
    assert whole is (width >= 80)
    if width >= 60:
        assert "/api/users/{user_id}" in buffer.getvalue()  # endpoint not cut


def test_summary_counts_planned_requests_of_a_dry_run() -> None:
    console, buffer = _console()
    result = make_result()
    result.stats.requests_blocked = 416
    render_summary(console, result, reports={}, exit_code=0, fail_on=None, dry_run=True)
    assert "416 request(s) planned" in buffer.getvalue()
    console, buffer = _console()
    render_summary(console, make_result(), reports={}, exit_code=0, fail_on=None)
    assert "planned" not in buffer.getvalue()


def test_render_summary_and_gate() -> None:
    console, buffer = _console()
    result = make_result(
        findings=[make_finding(Severity.CRITICAL)], errors=["phase active failed"]
    )
    render_summary(
        console,
        result,
        reports={"html": "r/a.html"},
        exit_code=1,
        fail_on=Severity.HIGH,
    )
    out = buffer.getvalue()
    assert (
        "Kitten Test API" in out and "phase active failed" in out and "r/a.html" in out
    )
    assert "exit 1: findings at or above high" in out
    assert gate_text(result, exit_code=0, fail_on=None).plain.startswith("exit 0")
    assert "interrupted" in gate_text(result, exit_code=130, fail_on=None).plain
    assert (
        "incomplete"
        in gate_text(
            make_result(status=ScanStatus.INCOMPLETE), exit_code=3, fail_on=None
        ).plain
    )
    line = quiet_line(result, reports={"html": "r/a.html"}, exit_code=1).plain
    assert (
        line.startswith("chaos-kitten: completed, 1 finding(s) (1 critical)")
        and "exit 1" in line
    )


# ------------------------------------------------------------------ logging


def test_resolve_log_level() -> None:
    assert resolve_log_level(0, {}) == logging.WARNING
    assert resolve_log_level(0, {"CHAOS_KITTEN_LOG_LEVEL": "debug"}) == logging.DEBUG
    assert resolve_log_level(0, {"CHAOS_KITTEN_LOG_LEVEL": "ERROR"}) == logging.ERROR
    assert (
        resolve_log_level(0, {"CHAOS_KITTEN_LOG_LEVEL": "nonsense"}) == logging.WARNING
    )
    assert resolve_log_level(1, {"CHAOS_KITTEN_LOG_LEVEL": "ERROR"}) == logging.INFO
    assert resolve_log_level(2, {}) == logging.DEBUG


def test_console_log_handler_sanitizes() -> None:
    console, buffer = _console()
    configure_logging(logging.INFO, console)
    logger = logging.getLogger("chaos_kitten.test")
    logger.info("hello \x1b[2J%s", "world")
    logger.debug("hidden")
    out = buffer.getvalue()
    assert "info: hello \\x1b[2Jworld" in out and "hidden" not in out
    # reconfiguring replaces the handler instead of stacking a second one
    configure_logging(logging.INFO, console)
    handlers = [
        h
        for h in logging.getLogger("chaos_kitten").handlers
        if isinstance(h, ConsoleLogHandler)
    ]
    assert len(handlers) == 1


def test_error_panel_shows_markup_literally() -> None:
    console, buffer = _console()
    console.print(
        error_panel(ChaosKittenError("bad [red]thing[/red]", hint="try [b]this[/b]"))
    )
    out = buffer.getvalue()
    assert "bad [red]thing[/red]" in out and "try [b]this[/b]" in out
