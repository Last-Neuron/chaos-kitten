"""``chaos-kitten audit``: check the files that steer coding agents."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from chaos_kitten.cli.commands.scan import ENV_FAIL_ON
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.exit_codes import scan_exit_code
from chaos_kitten.cli.github import (
    append_step_summary,
    emit_annotations,
    is_github_actions,
    unguarded,
)
from chaos_kitten.cli.options import (
    FailOn,
    MinConfidence,
    normalize_formats,
    prepare_output_dir,
)
from chaos_kitten.cli.runner import write_result_reports
from chaos_kitten.cli.state import get_state
from chaos_kitten.cli.summary import (
    dumps_summary,
    json_summary,
    quiet_line,
    render_summary,
)
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.scan import ScanResult

logger = logging.getLogger(__name__)

REPORT_BASENAME = "chaos-kitten-audit"


def _drop_below(result: ScanResult, confidence: Confidence) -> None:
    result.findings = [
        f for f in result.findings if f.confidence.rank >= confidence.rank
    ]
    result.stats.findings = len(result.findings)
    result.stats.by_severity = result.counts()


def _github(result: ScanResult, *, summary: bool) -> None:
    if not is_github_actions():
        return
    emit_annotations(result, unguarded(sys.stderr))
    if summary:
        from chaos_kitten.reporting import render

        append_step_summary(str(render(result, "markdown")))


Formats = Annotated[
    list[str] | None,
    typer.Option(
        "--format",
        "-f",
        metavar="FORMAT",
        help="Also write reports: html, json, sarif, junit, markdown, pdf "
        "(repeatable or comma-separated). Default: none.",
    ),
]
Output = Annotated[
    Path,
    typer.Option(
        "--output", "-o", metavar="DIR", file_okay=False, help="Report directory."
    ),
]
Threshold = Annotated[
    FailOn | None,
    typer.Option(
        "--fail-on",
        envvar=ENV_FAIL_ON,
        case_sensitive=False,
        help="Exit 1 when a finding is at or above this severity. Default: none.",
    ),
]
LowestConfidence = Annotated[
    MinConfidence,
    typer.Option(
        "--min-confidence",
        case_sensitive=False,
        help="Drop findings below this confidence.",
    ),
]
Quiet = Annotated[bool, typer.Option("--quiet", "-q", help="One summary line. For CI.")]
JsonOutput = Annotated[
    bool,
    typer.Option(
        "--json-output",
        help="Print a one-line JSON summary on stdout (everything else goes to stderr).",
    ),
]
NoGithubSummary = Annotated[
    bool,
    typer.Option(
        "--no-github-summary",
        help="In GitHub Actions, do not append to the job summary (annotations are still printed).",
    ),
]
DEFAULT_OUTPUT = Path("chaos-kitten-reports")


@handle_errors
def audit(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(
            metavar="PATH",
            exists=True,
            readable=True,
            help="Project folder, or one file such as a downloaded SKILL.md.",
        ),
    ] = Path("."),
    report_format: Formats = None,
    output: Output = DEFAULT_OUTPUT,
    fail_on: Threshold = None,
    min_confidence: LowestConfidence = MinConfidence.tentative,
    quiet: Quiet = False,
    json_output: JsonOutput = False,
    no_github_summary: NoGithubSummary = False,
) -> None:
    """Check agent files for hidden instructions, unsafe commands and risky MCP servers.

    Reads instruction files (AGENTS.md, CLAUDE.md, rules), skills, hooks,
    agent settings and MCP configs. It runs nothing, starts no server and uses
    no network. Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage
    error.
    """
    from chaos_kitten.audit import audit_path

    finish_audit(
        ctx,
        lambda: audit_path(path),
        report_format=report_format,
        output=output,
        fail_on=fail_on,
        min_confidence=min_confidence,
        quiet=quiet,
        json_output=json_output,
        github_summary=not no_github_summary,
    )


def finish_audit(
    ctx: typer.Context,
    run: Callable[[], ScanResult],
    *,
    report_format: list[str] | None,
    output: Path,
    fail_on: FailOn | None,
    min_confidence: MinConfidence,
    quiet: bool,
    json_output: bool,
    github_summary: bool,
) -> NoReturn:
    """Run an audit, write its reports, print the summary and exit."""
    state = get_state(ctx)
    formats = normalize_formats(report_format or [])
    output_dir = prepare_output_dir(output) if formats else output
    result = run()
    _drop_below(result, Confidence(min_confidence.value))
    threshold = fail_on.severity() if fail_on is not None else None
    reports = (
        write_result_reports(
            result,
            output_dir,
            formats,
            junit_fail_on=threshold,
            basename=REPORT_BASENAME,
        )
        if formats
        else {}
    )
    exit_code = int(scan_exit_code(result, threshold))
    for warning in result.warnings:
        state.warn(warning)
    _github(result, summary=github_summary)
    if quiet:
        state.err.print(
            quiet_line(result, reports=reports, exit_code=exit_code), soft_wrap=True
        )
    else:
        render_summary(
            state.err if json_output else state.out,
            result,
            reports=reports,
            exit_code=exit_code,
            fail_on=threshold,
        )
    if json_output:
        summary = json_summary(
            result,
            reports=reports,
            exit_code=exit_code,
            data_dir=None,
            fail_on=threshold,
        )
        sys.stdout.write(dumps_summary(summary) + "\n")
        sys.stdout.flush()
    raise typer.Exit(exit_code)


__all__ = ["REPORT_BASENAME", "audit", "finish_audit"]
