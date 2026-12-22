"""``chaos-kitten accept``: note known findings so they do not fail a build."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.text import Text

from chaos_kitten.accepted import (
    DEFAULT_FILE,
    AcceptedFinding,
    add_accepted,
    apply_accepted,
    load_accepted,
    today,
)
from chaos_kitten.cli._text import clean
from chaos_kitten.cli.commands.report import load_scan_source
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.state import get_state
from chaos_kitten.models.finding import Finding, location_label


def _pick(
    findings: list[Finding], ids: list[str], rules: list[str], everything: bool
) -> list[Finding]:
    if not (ids or rules or everything):
        raise UsageError(
            "say which findings to accept",
            hint="Pass --id, --rule or --all. 'chaos-kitten scans show' and the "
            "reports list the ids.",
        )
    if everything:
        return findings
    picked: dict[str, Finding] = {}
    for wanted in ids:
        matches = [f for f in findings if f.id.startswith(wanted)]
        if len(matches) != 1:
            problem = (
                "is not a finding of" if not matches else "fits several findings of"
            )
            raise UsageError(
                f"{clean(wanted, 80, single_line=True)} {problem} this scan"
            )
        picked[matches[0].id] = matches[0]
    for rule in rules:
        matches = [f for f in findings if f.rule_id == rule]
        if not matches:
            raise UsageError(
                f"this scan has no finding of rule {clean(rule, 80, single_line=True)}"
            )
        picked.update((f.id, f) for f in matches)
    return list(picked.values())


@handle_errors
def accept(
    ctx: typer.Context,
    scan: Annotated[
        str,
        typer.Argument(
            metavar="SCAN", help="Scan id from the history, or a JSON report file."
        ),
    ],
    reason: Annotated[
        str,
        typer.Option(
            "--reason",
            "-r",
            metavar="TEXT",
            help="Why this is fine for now. Shown in every report.",
        ),
    ],
    finding_id: Annotated[
        list[str] | None,
        typer.Option(
            "--id",
            metavar="ID",
            help="Finding to accept; the start of its id is enough (repeatable).",
        ),
    ] = None,
    rule: Annotated[
        list[str] | None,
        typer.Option(
            "--rule",
            metavar="RULE",
            help="Accept every finding of this rule in the scan (repeatable).",
        ),
    ] = None,
    everything: Annotated[
        bool,
        typer.Option(
            "--all", help="Accept every finding of the scan, to start from today."
        ),
    ] = False,
    until: Annotated[
        datetime | None,
        typer.Option(
            "--until",
            metavar="DATE",
            formats=["%Y-%m-%d"],
            help="Last day it is accepted, YYYY-MM-DD. Default: no end.",
        ),
    ] = None,
    file: Annotated[
        Path,
        typer.Option("--file", "-f", dir_okay=False, help="The file to add them to."),
    ] = Path(DEFAULT_FILE),
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir", file_okay=False, help="Scan history directory (for scan ids)."
        ),
    ] = None,
) -> None:
    """Accept known findings, so that builds fail only on new ones.

    Writes them to a file for your repository. Pass it to a scan with
    --accepted, or set reporting.accepted in the config. Accepted findings stay
    in every report. One counts again when it gets more severe or its date
    passes.
    """
    state = get_state(ctx)
    if not reason.strip():
        raise UsageError("--reason is empty")
    last_day = until.date() if until is not None else None
    if last_day is not None and last_day < today():
        raise UsageError(f"--until {last_day.isoformat()} is in the past")
    result = load_scan_source(scan, data_dir)
    if file.exists():
        apply_accepted(result, load_accepted(file))
    picked = _pick(list(result.findings), finding_id or [], rule or [], everything)
    fresh = [f for f in picked if f.accepted is None]
    if fresh:
        add_accepted(
            file,
            [
                AcceptedFinding(
                    id=f.id,
                    rule=clean(f.rule_id, 200, single_line=True),
                    where=clean(
                        location_label(f.method, f.path, f.parameter),
                        300,
                        single_line=True,
                    ),
                    severity=f.severity,
                    reason=reason.strip(),
                    until=last_day,
                )
                for f in fresh
            ],
        )
    known = len(picked) - len(fresh)
    state.out.print(
        Text.assemble(
            (f"{len(fresh)} finding(s) accepted", "bold"),
            f" in {clean(str(file), 300)}" if fresh else "",
            f", {known} already there" if known else "",
        ),
        soft_wrap=True,
    )
    if fresh:
        state.out.print(
            Text(
                f"Commit the file and scan with --accepted {clean(str(file), 300)}.",
                style="dim",
            ),
            soft_wrap=True,
        )


__all__ = ["accept"]
