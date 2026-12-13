"""Scan progress on the terminal, driven by :class:`~chaos_kitten.engine.EventBus` events.

Two renderers share one event handler:

* **live** (an interactive terminal): a Rich ``Live`` area with a spinner and
  progress bar for the current phase and running counters (requests,
  findings by severity), while phase results and each new finding scroll
  above it in severity colours;
* **lines** (CI logs, pipes, ``--interactive``): one plain line per phase and
  per finding, no cursor movement.

``--quiet`` uses no renderer at all. The handler is a *synchronous* EventBus
subscriber: it only updates in-memory state and prints, so it never slows the
scan down.
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.ui import (
    SEVERITY_ORDER,
    counts_text,
    finding_line,
    format_duration,
    phase_label,
)
from chaos_kitten.models.scan import ScanEvent

Mode = Literal["live", "lines", "off"]


def choose_mode(console: Console, *, quiet: bool, interactive: bool) -> Mode:
    """``off`` when quiet, ``live`` on a real terminal (not interactive), else ``lines``."""
    if quiet:
        return "off"
    if console.is_terminal and not console.is_dumb_terminal and not interactive:
        return "live"
    return "lines"


class ScanProgress:
    """Render scan events (see the module docstring).

    Use as a context manager around the scan and subscribe :meth:`handle` to
    the event bus::

        with ScanProgress(console, mode="live") as progress:
            bus.subscribe(progress.handle)
            result = await engine.run()
    """

    def __init__(
        self,
        console: Console,
        *,
        mode: Mode = "lines",
        show_info_logs: bool = True,
    ) -> None:
        self.console = console
        self.mode: Mode = mode
        self.show_info_logs = show_info_logs
        self.counts: dict[str, int] = dict.fromkeys(SEVERITY_ORDER, 0)
        self.findings = 0
        self.requests = 0
        self.phase: str | None = None
        self.finished_status: str | None = None
        self._progress = Progress(
            SpinnerColumn(style="magenta"),
            TextColumn("{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        self._task: TaskID | None = None
        self._live: Live | None = None

    # ----------------------------------------------------------- lifecycle

    def __enter__(self) -> ScanProgress:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def start(self) -> None:
        if self.mode == "live" and self._live is None:
            self._live = Live(
                self._render(),
                console=self.console,
                refresh_per_second=8,
                transient=True,
                redirect_stdout=False,
                redirect_stderr=False,
                get_renderable=self._render,
            )
            self._live.start()

    def stop(self) -> None:
        live, self._live = self._live, None
        if live is not None:
            live.stop()

    # ------------------------------------------------------------ rendering

    def _render(self) -> RenderableType:
        status = Text.assemble(
            ("  requests ", "dim"),
            (str(self.requests), "bold"),
            ("   findings ", "dim"),
            (str(self.findings), "bold"),
            ("   ", ""),
        )
        status.append_text(counts_text(self.counts))
        return Group(self._progress, status)

    def _print(self, renderable: RenderableType) -> None:
        if self.mode != "off":
            self.console.print(renderable)

    # --------------------------------------------------------------- events

    def handle(self, event: ScanEvent) -> None:
        """EventBus callback (synchronous, never raises)."""
        try:
            handler = getattr(self, f"_on_{event.type.replace('.', '_')}", None)
            if handler is not None:
                handler(event.data)
        except Exception:  # a display problem must never break the scan
            logging.getLogger(__name__).debug(
                "progress rendering failed", exc_info=True
            )

    def _on_scan_started(self, data: dict[str, Any]) -> None:
        profiles = data.get("profiles")
        count = profiles if isinstance(profiles, int) else len(profiles or [])
        line = Text.assemble(
            ("Scanning ", "bold"),
            (clean(data.get("target"), 200, single_line=True), "bold cyan"),
            (f" with {count} attack profile(s)", ""),
        )
        if data.get("dry_run"):
            line.append("  (dry run: nothing is sent)", style="yellow")
        self._print(line)

    def _on_phase_started(self, data: dict[str, Any]) -> None:
        phase = str(data.get("phase") or "?")
        self.phase = phase
        if self.mode == "live":
            if self._task is not None:
                self._progress.remove_task(self._task)
            self._task = self._progress.add_task(
                f"{phase}: {phase_label(phase)}", total=None
            )
        elif self.mode == "lines":
            self._print(
                Text.assemble(
                    ("> ", "magenta"), (phase, "bold"), f": {phase_label(phase)}"
                )
            )

    def _on_phase_progress(self, data: dict[str, Any]) -> None:
        self.requests = int(data.get("requests") or self.requests)
        if self.mode == "live" and self._task is not None:
            total = data.get("total")
            self._progress.update(
                self._task,
                completed=int(data.get("done") or 0),
                total=int(total) if total else None,
            )

    def _on_phase_finished(self, data: dict[str, Any]) -> None:
        phase = str(data.get("phase") or self.phase or "?")
        if self.mode == "live" and self._task is not None:
            self._progress.remove_task(self._task)
            self._task = None
        duration = format_duration(float(data.get("duration_s") or 0.0))
        if data.get("error"):
            self._print(
                Text.assemble(
                    ("  x ", "bold red"),
                    (phase, "bold"),
                    f" failed after {duration}: ",
                    (clean(data.get("error"), 300, single_line=True), "red"),
                )
            )
            return
        if data.get("cancelled"):
            self._print(
                Text.assemble(("  - ", "yellow"), (phase, "bold"), " cancelled")
            )
            return
        extra = []
        if "endpoints" in data:
            extra.append(f"{data['endpoints']} endpoint(s)")
        if data.get("skipped"):
            extra.append(f"{data['skipped']} skipped")
        if "attack_cases" in data:
            extra.append(f"{data['attack_cases']} attack case(s)")
        suffix = f" ({', '.join(extra)})" if extra else ""
        self._print(
            Text.assemble(
                ("  ok ", "green"), (phase, "bold"), f" in {duration}{suffix}"
            )
        )

    def _on_finding(self, data: dict[str, Any]) -> None:
        severity = str(data.get("severity") or "info").lower()
        self.findings += 1
        if severity in self.counts:
            self.counts[severity] += 1
        self._print(finding_line(data))

    def _on_log(self, data: dict[str, Any]) -> None:
        # Warnings and errors reach the terminal through logging; info lines
        # are shown here unless -v already prints them as log records.
        if str(data.get("level")) == "info" and self.show_info_logs:
            self._print(
                Text(
                    "  " + clean(data.get("message"), 300, single_line=True),
                    style="dim",
                )
            )

    def _on_scan_finished(self, data: dict[str, Any]) -> None:
        self.finished_status = str(data.get("status") or "")
        stats = data.get("stats")
        if isinstance(stats, dict):
            self.requests = int(stats.get("requests_sent") or self.requests)
        self.stop()


__all__ = ["Mode", "ScanProgress", "choose_mode"]
