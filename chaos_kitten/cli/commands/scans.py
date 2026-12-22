"""``chaos-kitten scans``: browse the scan history (the same one the dashboard shows)."""

from __future__ import annotations

import json
import webbrowser
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.commands.report import load_scan_source
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.options import FailOn
from chaos_kitten.cli.state import get_state
from chaos_kitten.cli.summary import render_summary
from chaos_kitten.cli.ui import counts_text, severity_text, status_text
from chaos_kitten.models.finding import Finding, location_label

if TYPE_CHECKING:
    from chaos_kitten.compare import Comparison
    from chaos_kitten.engine import RunStore

app = typer.Typer(
    name="scans",
    help="List, show, compare, open and delete stored scans.",
    no_args_is_help=True,
)

DataDirOption = Annotated[
    Path | None,
    typer.Option(
        "--data-dir",
        file_okay=False,
        help="Scan history directory. Default: $CHAOS_KITTEN_HOME, else the platform user-data directory.",
    ),
]
ScanIdArgument = Annotated[
    str, typer.Argument(metavar="SCAN_ID", help="Scan id (see 'scans list').")
]


def _store(data_dir: Path | None) -> RunStore:
    from chaos_kitten.engine import RunStore

    return RunStore(data_dir)


def _when(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


#: Opens a file in the browser; replaced by tests.
OPEN_IN_BROWSER: Callable[[str], bool] = webbrowser.open


@app.command("list")
@handle_errors
def list_scans(
    ctx: typer.Context,
    data_dir: DataDirOption = None,
    limit: Annotated[
        int, typer.Option("--limit", "-n", min=1, help="Show at most this many scans.")
    ] = 20,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print JSON instead of a table.")
    ] = False,
) -> None:
    """List stored scans, newest first."""
    state = get_state(ctx)
    store = _store(data_dir)
    scans = store.list_scans()
    if as_json:
        typer.echo(
            json.dumps([s.model_dump(mode="json") for s in scans[:limit]], indent=2)
        )
        return
    if not scans:
        state.out.print(
            f"No scans in {clean(str(store.root))} yet. Run 'chaos-kitten scan' first."
        )
        return
    table = Table(
        title=f"{len(scans)} scan(s) in {clean(str(store.root))}",
        title_justify="left",
        header_style="bold",
    )
    table.add_column("id", no_wrap=True)
    table.add_column("status", no_wrap=True)
    table.add_column("found", no_wrap=True, justify="right")
    table.add_column("top", no_wrap=True, min_width=8)
    table.add_column("target", overflow="fold", min_width=12)
    for item in scans[:limit]:
        target = clean(item.target, 80, single_line=True)
        if item.name:
            target = f"{clean(item.name, 40, single_line=True)} ({target})"
        table.add_row(
            clean(item.id),
            status_text(item.status.value),
            str(item.stats.findings),
            severity_text(item.max_severity)
            if item.max_severity
            else Text("-", style="dim"),
            target,
        )
    state.out.print(table)
    if len(scans) > limit:
        state.out.print(
            Text(f"... and {len(scans) - limit} older (use --limit).", style="dim")
        )


@app.command("show")
@handle_errors
def show_scan(
    ctx: typer.Context,
    scan_id: ScanIdArgument,
    data_dir: DataDirOption = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the full scan result as JSON.")
    ] = False,
) -> None:
    """Show a stored scan: status, counts, findings and its report files."""
    state = get_state(ctx)
    store = _store(data_dir)
    result = store.load_result(scan_id)
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
        return
    reports_dir = store.reports_dir(scan_id)
    reports: dict[str, Path] = {}
    if reports_dir.is_dir():
        for path in sorted(reports_dir.iterdir()):
            if path.is_file():
                reports[path.name] = path
    state.out.print(
        Text.assemble(
            ("scan ", "dim"),
            (clean(result.id), "bold"),
            ("  started ", "dim"),
            _when(result.started_at),
            ("  ", ""),
            counts_text(result.counts()),
        )
    )
    render_summary(
        state.out, result, reports=reports, exit_code=0, fail_on=None, show_gate=False
    )
    state.out.print(Text(f"stored in {clean(str(store.path(scan_id)))}", style="dim"))


def _print_comparison(console: Console, comparison: Comparison) -> None:
    groups: list[tuple[str, str, list[Finding]]] = [
        ("New", "bold red", comparison.new),
        ("More severe", "bold red", [after for _, after in comparison.worse]),
        ("Fixed", "bold green", comparison.fixed),
        ("Not tested this time", "bold yellow", [f for f, _ in comparison.not_tested]),
    ]
    for title, style, findings in groups:
        if findings:
            console.print(Text(f"{title} ({len(findings)})", style=style))
            for finding in findings:
                line = Text("  ")
                line.append_text(severity_text(finding.severity))
                where = location_label(finding.method, finding.path, finding.parameter)
                line.append(
                    f"  {clean(finding.rule_id, 60, single_line=True)}  "
                    f"{clean(where, 200, single_line=True) or '(host-wide)'}"
                )
                if finding.accepted is not None:
                    line.append("  (accepted)", style="dim")
                console.print(line, soft_wrap=True)
    reasons = sorted({why for _, why in comparison.not_tested})
    for why in reasons[:5]:
        console.print(Text(f"  {clean(why, 200, single_line=True)}", style="dim"))
    summary = comparison.to_json()["summary"]
    console.print(
        Text(
            f"{summary['new']} new, {summary['worse']} more severe, "
            f"{summary['fixed']} fixed, {summary['not_tested']} not tested, "
            f"{summary['unchanged']} unchanged",
            style="bold",
        )
    )


@app.command("compare")
@handle_errors
def compare(
    ctx: typer.Context,
    old: Annotated[
        str, typer.Argument(metavar="OLD", help="Earlier scan: id or JSON report file.")
    ],
    new: Annotated[
        str, typer.Argument(metavar="NEW", help="Later scan: id or JSON report file.")
    ],
    data_dir: DataDirOption = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="Exit 1 when a new or worse finding is at or above this severity. "
            "Default: none.",
        ),
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print JSON instead of text.")
    ] = False,
) -> None:
    """Compare two scans: new, fixed and remaining findings.

    A finding that is gone counts as fixed only when the later scan completed
    and tested the same endpoint with the same profile.
    """
    from chaos_kitten.compare import compare_scans

    state = get_state(ctx)
    before = load_scan_source(old, data_dir)
    after = load_scan_source(new, data_dir)
    if before.target != after.target:
        state.warn(
            f"the scans have different targets: {before.target} and {after.target}"
        )
    comparison = compare_scans(before, after)
    if as_json:
        typer.echo(json.dumps(comparison.to_json(), indent=2))
    else:
        _print_comparison(state.out, comparison)
    if comparison.exceeds(fail_on.severity() if fail_on is not None else None):
        raise typer.Exit(int(ExitCode.FINDINGS))


@app.command("open")
@handle_errors
def open_scan(
    ctx: typer.Context,
    scan_id: ScanIdArgument,
    data_dir: DataDirOption = None,
) -> None:
    """Open a scan's HTML report in your browser (rendering it first if needed)."""
    state = get_state(ctx)
    store = _store(data_dir)
    result = store.load_result(scan_id)
    reports_dir = store.reports_dir(scan_id)
    html = sorted(reports_dir.glob("*.html")) if reports_dir.is_dir() else []
    if html:
        path = html[0]
    else:
        from chaos_kitten.cli.runner import write_result_reports

        reports_dir.mkdir(parents=True, exist_ok=True)
        path = write_result_reports(result, reports_dir, ["html"])["html"]
    uri = path.resolve().as_uri()
    state.out.print(Text.assemble("Opening ", (clean(str(path)), "bold")))
    if not OPEN_IN_BROWSER(uri):
        state.warn(f"could not start a browser; open {uri} yourself")


@app.command("delete")
@handle_errors
def delete_scan(
    ctx: typer.Context,
    scan_ids: Annotated[
        list[str], typer.Argument(metavar="SCAN_ID...", help="Scan id(s) to delete.")
    ],
    data_dir: DataDirOption = None,
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Delete even scans that look like they are still running "
            "(for example one left behind by a container that was killed).",
        ),
    ] = False,
) -> None:
    """Delete stored scans (their evidence, events and reports).

    A scan whose process still runs is refused unless --force is given. A scan
    whose process died is settled automatically once its heartbeat is older
    than ten minutes.
    """
    state = get_state(ctx)
    store = _store(data_dir)
    from chaos_kitten.engine.store import ScanNotFoundError

    for scan_id in scan_ids:
        if not store.exists(scan_id):
            raise ScanNotFoundError(f"no scan with id {scan_id!r} in {store.root}")
        if not force and store.is_live(scan_id):
            raise UsageError(
                f"scan {scan_id} is still running",
                hint="Wait for it to finish or cancel it first, or pass --force "
                "if its process is gone.",
            )
    if not yes:
        from chaos_kitten.cli.runner import stdin_is_interactive

        if not stdin_is_interactive():
            raise UsageError(
                "refusing to delete without confirmation", hint="Pass --yes."
            )
        listed = ", ".join(scan_ids)
        if not typer.confirm(
            f"Delete {len(scan_ids)} scan(s) ({listed})?", default=False, err=True
        ):
            state.out.print("Nothing deleted.")
            return
    for scan_id in scan_ids:
        store.delete(scan_id)
        state.out.print(Text.assemble(("Deleted ", "yellow"), clean(scan_id)))


__all__ = ["OPEN_IN_BROWSER", "app"]
