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
from rich.console import Console
from rich.table import Table
from rich.text import Text

from chaos_kitten._version import __version__
from chaos_kitten.cli._text import clean
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding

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
    endpoint = " ".join(
        part
        for part in (
            clean(data.get("method"), 10),
            clean(data.get("path"), 100, single_line=True),
        )
        if part
    )
    if endpoint:
        text.append(f"  {endpoint}")
    parameter = data.get("parameter")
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


def findings_table(
    findings: Iterable[Finding], *, limit: int = 25, title: str | None = None
) -> Table:
    """Severity / confidence / rule / endpoint table of findings.

    Laid out for 80-column CI logs too: no vertical borders, the parameter is
    shown with the endpoint (``GET /api/search [q]``), and the rule and
    endpoint columns keep a readable minimum width when they have to wrap.
    """
    table = Table(
        title=title,
        show_lines=False,
        header_style="bold",
        expand=False,
        box=box.SIMPLE_HEAD,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("Rule", overflow="fold", min_width=18)
    table.add_column("Endpoint", overflow="fold", min_width=20)
    for i, finding in enumerate(findings):
        if i >= limit:
            break
        where = Text(clean(finding.endpoint, 120, single_line=True) or "(host-wide)")
        if finding.parameter:
            where.append(
                f" [{clean(finding.parameter, 60, single_line=True)}]", style="dim"
            )
        table.add_row(
            severity_text(finding.severity),
            Text(finding.confidence.value),
            Text(clean(finding.rule_id, 60, single_line=True)),
            where,
        )
    return table


__all__ = [
    "CAT",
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
