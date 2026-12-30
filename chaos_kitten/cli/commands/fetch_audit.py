"""``chaos-kitten fetch-audit``: check a skill at its web address."""

from __future__ import annotations

from typing import Annotated

import typer

from chaos_kitten.cli.commands.audit import (
    DEFAULT_OUTPUT,
    Formats,
    JsonOutput,
    LowestConfidence,
    NoGithubSummary,
    Output,
    Quiet,
    Threshold,
    finish_audit,
)
from chaos_kitten.cli.commands.scan import emit_json_error
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.options import MinConfidence
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.models.scan import ScanResult


@handle_errors
def fetch_audit(
    ctx: typer.Context,
    url: Annotated[
        str,
        typer.Argument(
            metavar="URL",
            help="https:// address of a GitHub repository or a folder in it, of a skill on "
            "skills.sh, or of one text file.",
        ),
    ],
    report_format: Formats = None,
    output: Output = DEFAULT_OUTPUT,
    fail_on: Threshold = None,
    min_confidence: LowestConfidence = MinConfidence.tentative,
    quiet: Quiet = False,
    json_output: JsonOutput = False,
    no_github_summary: NoGithubSummary = False,
) -> None:
    """Check a skill at its web address, before you install it.

    Downloads the files that `audit` would read, keeps them in memory, checks them and
    forgets them. It installs, saves and runs nothing. Unlike `audit`, it uses the
    network: https only, public addresses only. Exit codes: 0 ok, 1 findings at or above
    --fail-on, 2 usage error, 3 not everything could be downloaded and checked.
    """
    from chaos_kitten.audit.fetch import audit_address

    def run() -> ScanResult:
        try:
            return audit_address(url)
        except ChaosKittenError as exc:
            if json_output:
                emit_json_error(exc.message, exc.exit_code, None)
            raise

    finish_audit(
        ctx,
        run,
        report_format=report_format,
        output=output,
        fail_on=fail_on,
        min_confidence=min_confidence,
        quiet=quiet,
        json_output=json_output,
        github_summary=not no_github_summary,
    )


__all__ = ["fetch_audit"]
