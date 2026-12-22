"""Shared presentation helpers: the cat banner, severity colours, small formatters.

Everything that interpolates scan content (titles, paths, parameters) builds
:class:`rich.text.Text` objects from :func:`~chaos_kitten.cli._text.clean`ed
strings, never markup, so target-controlled text cannot inject Rich markup
or terminal escape sequences.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from rich import box
from rich.console import Console, ConsoleOptions, RenderResult
from rich.table import Table
from rich.text import Text

from chaos_kitten._version import __version__
from chaos_kitten.cli._text import clean
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding, mcp_location

CAT: Final = r"""
  /\_/\
 ( o.o )  Chaos Kitten {version}
  > ^ <   {tagline}
"""

SEVERITY_STYLES: Final[dict[str, str]] = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}
SEVERITY_ORDER: Final = ("critical", "high", "medium", "low", "info")

#: Playful but informative phase descriptions.
PHASE_LABELS: Final[dict[str, str]] = {
    "discovery": "sniffing out endpoints",
    "baseline": "learning what normal looks like",
    "planning": "plotting mischief",
    "active": "knocking things off the table",
    "fuzz": "chasing the laser pointer (fuzzing)",
    "stateful": "following the ball of yarn (stateful tests)",
    "race": "zoomies (race-condition bursts)",
    "triage": "grooming the findings",
}

STATUS_STYLES: Final[dict[str, str]] = {
    "completed": "bold green",
    "incomplete": "bold yellow",
    "failed": "bold red",
    "cancelled": "bold yellow",
    "running": "cyan",
    "pending": "dim",
}


def print_banner(console: Console, tagline: str = "API security scanner") -> None:
    """Print the small cat banner."""
    console.print(
        Text(
            CAT.format(version=__version__, tagline=tagline).strip("\n"),
            style="magenta",
        )
    )


def severity_text(severity: Severity | str | None, *, width: int = 0) -> Text:
    """``HIGH`` etc. in the severity's colour (optionally padded)."""
    value = severity.value if isinstance(severity, Severity) else str(severity or "")
    label = value.upper()
    if width:
        label = label.ljust(width)
    return Text(label, style=SEVERITY_STYLES.get(value.lower(), ""))


def status_text(status: str) -> Text:
    return Text(status, style=STATUS_STYLES.get(status, ""))


def phase_label(phase: str) -> str:
    return PHASE_LABELS.get(phase, phase)


def finding_line(finding: Finding | Mapping[str, object]) -> Text:
    """One-line description of a finding (a model or a ``finding`` event payload)."""
    if isinstance(finding, Finding):
        data: Mapping[str, object] = finding.model_dump(
            mode="json",
            include={
                "severity",
                "title",
                "method",
                "path",
                "parameter",
                "confidence",
                "rule_id",
            },
        )
    else:
        data = finding
    severity = str(data.get("severity") or "info")
    text = Text("  ")
    text.append_text(severity_text(severity, width=8))
    text.append(" ")
    text.append(clean(data.get("title"), 80, single_line=True), style="bold")
    raw_path = data.get("path")
    raw_parameter = data.get("parameter")
    path, tool, parameter = mcp_location(
        None if raw_path is None else str(raw_path),
        None if raw_parameter is None else str(raw_parameter),
    )
    endpoint = " ".join(
        part
        for part in (
            clean(data.get("method"), 10),
            clean(path, 100, single_line=True),
        )
        if part
    )
    if endpoint:
        text.append(f"  {endpoint}")
    if tool:
        text.append(f" · tool {clean(tool, 60, single_line=True)}", style="magenta")
    if parameter:
        text.append(f" [{clean(parameter, 60, single_line=True)}]", style="cyan")
    confidence = data.get("confidence")
    if confidence:
        text.append(f"  ({clean(confidence, 20)})", style="dim")
    return text


def counts_text(counts: Mapping[str, int]) -> Text:
    """``2 critical · 1 high · 0 medium …`` with colours; zero counts dimmed."""
    text = Text()
    for i, name in enumerate(SEVERITY_ORDER):
        if i:
            text.append(" · ", style="dim")
        count = int(counts.get(name, 0))
        text.append(f"{count} {name}", style=SEVERITY_STYLES[name] if count else "dim")
    return text


def format_duration(seconds: float) -> str:
    """``0.4s``, ``12.3s``, ``4m 05s``, ``1h 02m``."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


#: Columns of :func:`findings_table` besides rule and endpoint: severity
#: (``CRITICAL``), confidence (the ``Confidence`` header) and the 11 cells of
#: dividers and padding of a four-column ``SIMPLE_HEAD`` table without edge
#: padding.
_FIXED_WIDTH: Final = 8 + 10 + 11
#: Narrowest endpoint column worth keeping a rule id on one line for
#: (``/api/users/{user_id}`` fits).
_MIN_ENDPOINT: Final = 20
#: Narrowest rule column on consoles too narrow for both.
_MIN_RULE: Final = 10


class FindingsTable:
    """Severity / confidence / rule / endpoint table, laid out per width.

    A rule id is what people search for, so it stays on one line whenever the
    endpoint column still gets :data:`_MIN_ENDPOINT` cells (an 80-column CI
    log fits every built-in rule id); only on narrower consoles is it folded.
    The endpoint column takes the rest and wraps.
    """

    def __init__(
        self, rows: list[tuple[Text, Text, Text, Text]], title: str | None
    ) -> None:
        self.rows = rows
        self.title = title

    def table(self, max_width: int) -> Table:
        """The table for a console ``max_width`` cells wide."""
        longest = max((row[2].cell_len for row in self.rows), default=0)
        room = max_width - _FIXED_WIDTH - _MIN_ENDPOINT
        rule_width = max(4, min(longest, max(room, _MIN_RULE)))
        table = Table(
            title=self.title,
            show_lines=False,
            header_style="bold",
            expand=False,
            box=box.SIMPLE_HEAD,
            pad_edge=False,
        )
        table.add_column("Severity", no_wrap=True)
        table.add_column("Confidence", no_wrap=True)
        table.add_column("Rule", width=rule_width, overflow="fold")
        table.add_column("Endpoint", overflow="fold")
        for row in self.rows:
            table.add_row(*row)
        return table

    def __rich_console__(
        self, console: Console, options: ConsoleOptions
    ) -> RenderResult:
        yield self.table(options.max_width)


def findings_table(
    findings: Iterable[Finding], *, limit: int = 25, title: str | None = None
) -> FindingsTable:
    """Severity / confidence / rule / endpoint table of the first ``limit`` findings.

    Laid out for 80-column CI logs too: no vertical borders, the parameter is
    shown with the endpoint (``GET /api/search [q]``; an MCP tool as
    ``POST /mcp · tool lookup_order [order_id]``), rule ids are kept on
    one line (they are what people grep for) and the endpoint column wraps.
    """
    rows: list[tuple[Text, Text, Text, Text]] = []
    for i, finding in enumerate(findings):
        if i >= limit:
            break
        path, tool, parameter = mcp_location(finding.path, finding.parameter)
        endpoint = " ".join(
            part for part in ((finding.method or "").upper(), path or "") if part
        )
        if finding.source is not None:
            endpoint = f"{endpoint}:{finding.source.line}"
        where = Text(clean(endpoint, 120, single_line=True) or "(host-wide)")
        if tool:
            where.append(f" · tool {clean(tool, 60, single_line=True)}")
        if parameter:
            where.append(f" [{clean(parameter, 60, single_line=True)}]", style="dim")
        if finding.accepted is not None:
            where.append(" (accepted)", style="dim")
        rows.append(
            (
                severity_text(finding.severity),
                Text(finding.confidence.value),
                Text(clean(finding.rule_id, 60, single_line=True)),
                where,
            )
        )
    return FindingsTable(rows, title)


__all__ = [
    "CAT",
    "FindingsTable",
    "PHASE_LABELS",
    "SEVERITY_ORDER",
    "SEVERITY_STYLES",
    "counts_text",
    "finding_line",
    "findings_table",
    "format_duration",
    "phase_label",
    "print_banner",
    "severity_text",
    "status_text",
]
