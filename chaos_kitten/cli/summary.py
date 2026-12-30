"""End-of-scan output: the ``--json-output`` document and the human summary.

The JSON document is a CI contract (``action.yml`` reads it)::

    {"scan_id", "status", "target", "api_title", "duration_s",
     "stats": {...ScanStats}, "counts": {"critical", "high", "medium", "low", "info"},
     "findings": int, "max_severity": str | null, "reports": {"html": path, ...},
     "exit_code": int, "data_dir": str, "fail_on": str | null, "errors": [str],
     "failure": str | null, "accepted": int,
     "untested": [{"endpoint", "check", "outcome", "reason", "blocking"}]}

``failure`` is ``ScanResult.failure`` for a ``failed`` scan (``auth``, ``spec``,
``config``, ``target_unreachable``, ``no_endpoints``, ``internal``); when the
scan never started it is ``"usage"`` (exit 2) or ``"internal"`` (exit 3); it is
``null`` otherwise. ``untested`` has the endpoints a check gave no answer for.

It is printed as exactly one line on stdout.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.ui import (
    counts_text,
    findings_table,
    format_duration,
    status_text,
)
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.url_credentials import mask_url_credentials

#: Keys every ``--json-output`` document has (also when the scan never started).
SUMMARY_KEYS: tuple[str, ...] = (
    "scan_id",
    "status",
    "target",
    "api_title",
    "duration_s",
    "stats",
    "counts",
    "findings",
    "max_severity",
    "reports",
    "exit_code",
    "data_dir",
    "fail_on",
    "errors",
    "failure",
    "accepted",
    "untested",
)


def json_summary(
    result: ScanResult,
    *,
    reports: Mapping[str, Path | str],
    exit_code: int,
    data_dir: Path | str | None,
    fail_on: Severity | None,
) -> dict[str, Any]:
    """The machine-readable summary of a finished scan."""
    top = result.max_severity()
    return {
        "scan_id": result.id,
        "status": result.status.value,
        "target": result.target,
        "api_title": result.api_title,
        "duration_s": round(result.stats.duration_s, 3),
        "stats": result.stats.model_dump(mode="json"),
        "counts": result.counts(),
        "findings": len(result.findings),
        "max_severity": top.value if top is not None else None,
        "reports": {fmt: str(path) for fmt, path in reports.items()},
        "exit_code": int(exit_code),
        "data_dir": str(data_dir) if data_dir is not None else None,
        "fail_on": fail_on.value if fail_on is not None else None,
        "errors": list(result.errors),
        "failure": result.failure,
        "accepted": result.accepted_count(),
        "untested": [
            {"endpoint": key, **item.model_dump(mode="json")}
            for key, item in result.untested()
        ],
    }


def error_summary(
    message: str, *, exit_code: int, target: str | None = None
) -> dict[str, Any]:
    """The summary printed when the scan could not start (config, spec, usage error)."""
    return {
        "scan_id": None,
        "status": "error",
        "target": mask_url_credentials(target) if target else target,
        "api_title": None,
        "duration_s": 0.0,
        "stats": {},
        "counts": {
            s.value: 0
            for s in (
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            )
        },
        "findings": 0,
        "max_severity": None,
        "reports": {},
        "exit_code": int(exit_code),
        "data_dir": None,
        "fail_on": None,
        "errors": [message],
        "failure": {2: "usage", 3: "internal"}.get(int(exit_code)),
        "accepted": 0,
        "untested": [],
    }


def dumps_summary(summary: Mapping[str, Any]) -> str:
    """One line of JSON (no newline inside), as the CI contract requires.

    ``##[`` (a legacy GitHub Actions workflow command, recognised anywhere in
    a log line) can only occur inside a JSON string: its ``[`` is written as
    ``\\u005b``, so the line is inert in a CI log and decodes to the same text.
    """
    text = json.dumps(summary, ensure_ascii=False, separators=(",", ":"), default=str)
    return text.replace("##[", "##\\u005b")


_VERDICTS = {
    ScanStatus.COMPLETED: "The kitten is done prowling.",
    ScanStatus.INCOMPLETE: "The kitten got bored before finishing: the scan is incomplete.",
    ScanStatus.FAILED: "The kitten could not get onto the table: the scan failed.",
    ScanStatus.CANCELLED: "The kitten was shooed away: the scan was cancelled.",
}


def render_summary(
    console: Console,
    result: ScanResult,
    *,
    reports: Mapping[str, Path | str],
    exit_code: int,
    fail_on: Severity | None,
    limit: int = 15,
    show_gate: bool = True,
    dry_run: bool = False,
) -> None:
    """The human end-of-scan summary: status, counts, top findings, reports.

    ``show_gate`` adds the line explaining the exit code (off when showing a
    stored scan); ``dry_run`` explains that the blocked requests were only
    planned (``safety.dry_run``).
    """
    stats = result.stats
    header = Text.assemble(
        ("Scan ", "bold"),
        (clean(result.id, 80, single_line=True), "bold"),
        "  ",
    )
    header.append_text(status_text(result.status.value))
    header.append(f"  in {format_duration(stats.duration_s)}", style="dim")
    lines: list[Text | Table] = [
        header,
        Text(_VERDICTS.get(result.status, ""), style="italic"),
    ]
    target = Text.assemble(
        ("target   ", "dim"), clean(result.target, 200, single_line=True)
    )
    if result.api_title:
        target.append(
            f"  ({clean(result.api_title, 80, single_line=True)})", style="dim"
        )
    lines.append(target)
    coverage = (
        f"{stats.endpoints} agent file(s) read, nothing was run or "
        + ("saved" if stats.requests_sent else "sent")
        if result.kind == "audit"
        else f"{stats.endpoints} endpoint(s), {stats.attack_cases} attack case(s), "
        f"{stats.requests_sent} request(s) sent, {stats.requests_blocked} blocked, "
        f"{stats.requests_failed} failed"
    )
    lines.append(Text.assemble(("coverage ", "dim"), coverage))
    if dry_run:
        lines.append(
            Text.assemble(
                ("dry run  ", "dim"),
                f"{stats.requests_blocked} request(s) planned and recorded in the "
                "audit log, none sent",
            )
        )
    findings_line = Text.assemble(
        ("findings ", "dim"), (f"{len(result.findings)}  ", "bold")
    )
    findings_line.append_text(counts_text(result.counts()))
    accepted = result.accepted_count()
    if accepted:
        findings_line.append(f"  ({accepted} accepted)", style="dim")
    lines.append(findings_line)
    console.print(
        Panel(
            Group(*lines),
            border_style="magenta",
            expand=False,
            title="=^..^=",
            title_align="left",
        )
    )

    if result.findings:
        shown = min(limit, len(result.findings))
        title = (
            f"Top {shown} of {len(result.findings)} finding(s)"
            if shown < len(result.findings)
            else "Findings"
        )
        ordered = sorted(result.findings, key=lambda f: f.accepted is not None)
        console.print(findings_table(ordered, limit=limit, title=title))
    for line in untested_lines(result):
        console.print(line)
    for error in result.errors[:10]:
        console.print(
            Text.assemble(("error: ", "bold red"), clean(error, 500, single_line=True))
        )
    if len(result.errors) > 10:
        console.print(
            Text(f"... and {len(result.errors) - 10} more error(s)", style="red")
        )
    if result.warnings:
        console.print(
            Text(
                f"{len(result.warnings)} warning(s); see the report for details.",
                style="yellow",
            )
        )
    if reports:
        # One soft-wrapped line per report: a path is never cut or broken by
        # the console width, so it can be copied from any terminal or CI log.
        console.print(Text("Reports", style="bold"))
        width = max(len(fmt) for fmt in reports) + 2
        for fmt, path in reports.items():
            console.print(
                Text.assemble(
                    (fmt.ljust(width), "dim"), clean(str(path), 1000, single_line=True)
                ),
                soft_wrap=True,
            )
    if show_gate:
        console.print(gate_text(result, exit_code=exit_code, fail_on=fail_on))


#: Endpoints without an answer that the summary names (the rest are counted).
MAX_UNTESTED: int = 10


def untested_lines(result: ScanResult) -> list[Text]:
    """Which endpoints got no answer from the two-user test, and why.

    Those that nobody would expect (writes in safe mode, a scan with one user)
    are counted per reason instead of listed.
    """
    items = [(key, item) for key, item in result.untested() if item.check == "bola"]
    if not items:
        return []
    out: list[Text] = []
    open_ones = [(key, item) for key, item in items if item.blocking]
    if open_ones:
        out.append(
            Text(
                f"No answer on BOLA for {len(open_ones)} endpoint(s). This is not a pass:",
                style="bold yellow",
            )
        )
    for key, item in open_ones[:MAX_UNTESTED]:
        out.append(
            Text.assemble(
                "  ",
                (clean(key, 120, single_line=True), "bold"),
                "  not tested: " if item.outcome == "not_tested" else "  unclear: ",
                (clean(item.reason, 400, single_line=True), "dim"),
            )
        )
    if len(open_ones) > MAX_UNTESTED:
        out.append(
            Text(f"  ... and {len(open_ones) - MAX_UNTESTED} more; see the report")
        )
    reasons = Counter(item.reason for _, item in items if not item.blocking)
    for reason, count in reasons.items():
        out.append(
            Text(
                f"{count} endpoint(s) not tested for BOLA: "
                f"{clean(reason, 200, single_line=True)}",
                style="dim",
            )
        )
    return out


def gate_text(result: ScanResult, *, exit_code: int, fail_on: Severity | None) -> Text:
    """One line explaining the exit code."""
    if exit_code == 0:
        if fail_on is None:
            return Text("exit 0 (no --fail-on threshold set)", style="green")
        new = "new " if result.accepted_count() else ""
        return Text(f"exit 0: nothing {new}at or above {fail_on.value}", style="green")
    if exit_code == 1:
        threshold = fail_on.value if fail_on is not None else "?"
        return Text(f"exit 1: findings at or above {threshold}", style="bold red")
    if exit_code == 130:
        return Text("exit 130: interrupted (partial results saved)", style="yellow")
    if exit_code == 2:
        return Text(
            "exit 2: configuration, spec or authentication problem", style="bold red"
        )
    if result.status is ScanStatus.FAILED:
        why = f" ({result.failure.replace('_', ' ')})" if result.failure else ""
        return Text(f"exit {exit_code}: the scan failed{why}", style="bold yellow")
    if exit_code == 3 and result.status is ScanStatus.COMPLETED:
        return Text(
            f"exit 3: {len(result.untested(blocking=True))} endpoint(s) got no answer on "
            "BOLA (set reporting.fail_on_untested: false to let that pass)",
            style="bold yellow",
        )
    return Text(
        f"exit {exit_code}: the scan is {result.status.value}", style="bold yellow"
    )


def quiet_line(
    result: ScanResult, *, reports: Mapping[str, Path | str], exit_code: int
) -> Text:
    """The single line ``--quiet`` prints."""
    counts = result.counts()
    parts = ", ".join(
        f"{counts[s]} {s}"
        for s in ("critical", "high", "medium", "low", "info")
        if counts.get(s)
    )
    text = Text.assemble(
        ("chaos-kitten: ", "bold"),
        status_text(result.status.value),
        f", {len(result.findings)} finding(s)",
    )
    if parts:
        text.append(f" ({parts})")
    if result.accepted_count():
        text.append(f", {result.accepted_count()} accepted")
    untested = len(result.untested(blocking=True))
    if untested:
        text.append(f", {untested} endpoint(s) with no answer on BOLA")
    directories = sorted({str(Path(p).parent) for p in reports.values()})
    if directories:
        text.append(f"; reports in {clean(', '.join(directories), 300)}")
    text.append(f"; exit {exit_code}", style="dim")
    return text


__all__ = [
    "SUMMARY_KEYS",
    "dumps_summary",
    "error_summary",
    "gate_text",
    "json_summary",
    "quiet_line",
    "render_summary",
]
