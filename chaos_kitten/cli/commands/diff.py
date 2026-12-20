"""``chaos-kitten diff``: compare two API specs, flag security regressions, optionally scan the delta."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli import net
from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.options import (
    FailOn,
    Intensity,
    MinConfidence,
    ScanOptions,
    is_url,
    resolve_scan_config,
)
from chaos_kitten.cli.runner import RunOptions, run_scan
from chaos_kitten.cli.state import get_state
from chaos_kitten.cli.ui import severity_text
from chaos_kitten.models.common import Severity
from chaos_kitten.url_credentials import mask_url_credentials, strip_url_credentials

if TYPE_CHECKING:
    from chaos_kitten.ingest import SurfaceDiff
    from chaos_kitten.models.surface import ApiSurface

_SCAN_PANEL = "Scanning the changed endpoints (--scan)"
_GLOB_SPECIAL = re.compile(r"([*?\[])")


def exact_pattern(key: str) -> str:
    """An ``include_endpoints`` glob that matches exactly the endpoint ``key``."""
    return _GLOB_SPECIAL.sub(r"[\1]", key)


async def _load(source: str, base_url: str | None) -> ApiSurface:
    from chaos_kitten.ingest import load_api_surface

    fetch = net.fetch_text if is_url(source) else None
    return await load_api_surface(source, base_url=base_url, fetch=fetch)


async def _load_pair(
    old: str, new: str, base_url: str | None
) -> tuple[ApiSurface, ApiSurface]:
    return await asyncio.gather(_load(old, base_url), _load(new, base_url))


def compute_diff(old: str, new: str, *, base_url: str | None = None) -> SurfaceDiff:
    """Load both specs (files or URLs) and diff them. Sends no requests to the API."""
    from chaos_kitten.ingest import diff_surfaces

    old_surface, new_surface = asyncio.run(_load_pair(old, new, base_url))
    return diff_surfaces(old_surface, new_surface)


def diff_to_json(diff: SurfaceDiff) -> dict[str, Any]:
    """The ``diff --json`` object."""
    return {
        "summary": diff.summary(),
        "changes": [
            {
                "endpoint": key,
                "kind": change.kind.value,
                "severity": change.severity.value,
                "detail": change.detail,
                "name": change.name,
                "security_regression": change.kind.security_relevant
                and change.severity >= Severity.MEDIUM,
            }
            for key, change in _sorted_changes(diff)
        ],
        "added": [ep.key for ep in diff.added],
        "removed": [ep.key for ep in diff.removed],
        "changed": [group.key for group in diff.changed],
        "delta_endpoints": [ep.key for ep in diff.delta_endpoints],
    }


def _sorted_changes(diff: SurfaceDiff) -> list[tuple[str, Any]]:
    return sorted(diff.all_changes, key=lambda item: (-item[1].severity.rank, item[0]))


def render_diff(console: Any, diff: SurfaceDiff, *, old: str, new: str) -> None:
    """The human diff: a change table and a summary line."""
    summary = diff.summary()
    console.print(
        Text.assemble(
            ("Spec diff ", "bold"),
            clean(mask_url_credentials(old), 120, single_line=True),
            " -> ",
            clean(mask_url_credentials(new), 120, single_line=True),
        )
    )
    changes = _sorted_changes(diff)
    if not changes:
        console.print(
            Text(
                "No differences in endpoints, parameters, bodies or security.",
                style="green",
            )
        )
    else:
        table = Table(header_style="bold", show_lines=False)
        table.add_column("severity", no_wrap=True)
        table.add_column("endpoint", overflow="fold")
        table.add_column("change", no_wrap=True)
        table.add_column("detail", overflow="fold")
        for key, change in changes:
            table.add_row(
                severity_text(change.severity),
                clean(key, 200, single_line=True),
                change.kind.value,
                clean(change.detail, 500, single_line=True),
            )
        console.print(table)
    regressions = summary["security_regressions"]
    console.print(
        Text.assemble(
            f"{summary['added']} added, {summary['removed']} removed, {summary['changed']} changed, "
            f"{summary['unchanged']} unchanged; ",
            (
                f"{regressions} security regression(s)",
                "bold red" if regressions else "green",
            ),
        )
    )


@handle_errors
def diff(
    ctx: typer.Context,
    old: Annotated[
        str, typer.Argument(metavar="OLD", help="The previous spec: file or URL.")
    ],
    new: Annotated[
        str, typer.Argument(metavar="NEW", help="The new spec: file or URL.")
    ],
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print the diff as one JSON object on stdout."),
    ] = False,
    fail_on_breaking_security: Annotated[
        bool,
        typer.Option(
            "--fail-on-breaking-security",
            help="Exit 1 when the diff has a security regression (medium or worse).",
        ),
    ] = False,
    scan: Annotated[
        bool,
        typer.Option(
            "--scan",
            help="Then scan only the new and changed endpoints of NEW.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            envvar="CHAOS_KITTEN_CONFIG",
            dir_okay=False,
            help="Config file for the scan (its spec is replaced by NEW).",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option(
            "--target",
            "-t",
            envvar="CHAOS_KITTEN_TARGET",
            help="Base URL to scan.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            envvar="CHAOS_KITTEN_TOKEN",
            help="Bearer token for the default identity.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help='Extra header, "Name: value" (repeatable).',
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    profile: Annotated[
        list[str] | None,
        typer.Option(
            "--profile",
            "-P",
            help="Profile id, category or tag to run (repeatable).",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    exclude_profile: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-profile",
            help="Profile to skip (repeatable).",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    intensity: Annotated[
        Intensity | None,
        typer.Option(
            "--intensity",
            case_sensitive=False,
            help="low, medium or high.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    report_format: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            "-f",
            help="Report format (repeatable).",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            file_okay=False,
            help="Report directory.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            envvar="CHAOS_KITTEN_FAIL_ON",
            case_sensitive=False,
            help="Exit 1 when a scan finding is at or above this severity.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    min_confidence: Annotated[
        MinConfidence | None,
        typer.Option(
            "--min-confidence",
            case_sensitive=False,
            help="Drop less certain findings.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    max_requests: Annotated[
        int | None,
        typer.Option(
            "--max-requests", min=1, help="Request budget.", rich_help_panel=_SCAN_PANEL
        ),
    ] = None,
    rate_limit: Annotated[
        float | None,
        typer.Option(
            "--rate-limit",
            help="Requests per second per host.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
    allow_destructive: Annotated[
        bool,
        typer.Option(
            "--allow-destructive",
            help="Allow data-modifying payloads.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run", help="Plan without sending.", rich_help_panel=_SCAN_PANEL
        ),
    ] = False,
    no_llm: Annotated[
        bool,
        typer.Option(
            "--no-llm", help="Turn the AI assistant off.", rich_help_panel=_SCAN_PANEL
        ),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet", "-q", help="Minimal scan output.", rich_help_panel=_SCAN_PANEL
        ),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir",
            file_okay=False,
            help="Scan history directory.",
            rich_help_panel=_SCAN_PANEL,
        ),
    ] = None,
) -> None:
    """Compare two API specs and flag changes that weaken security.

    Reads the specs only; nothing is sent to the API unless --scan is given.
    Endpoints match by method and path template (parameter names ignored).
    """
    state = get_state(ctx)
    console = state.err if as_json else state.out
    if not scan:
        result = compute_diff(old, new)
        if as_json:
            typer.echo(json.dumps(diff_to_json(result), ensure_ascii=False))
        else:
            render_diff(console, result, old=old, new=new)
        raise typer.Exit(_diff_exit(result, fail_on_breaking_security))

    opts = ScanOptions(
        config=config,
        target=target,
        spec=new,
        token=token,
        headers=list(header or []),
        profiles=list(profile or []),
        exclude_profiles=list(exclude_profile or []),
        intensity=intensity,
        formats=list(report_format or []),
        output=output,
        fail_on=fail_on,
        min_confidence=min_confidence,
        max_requests=max_requests,
        rate_limit=rate_limit,
        allow_destructive=allow_destructive,
        dry_run=dry_run,
        no_llm=no_llm,
    )
    notes: list[str] = []
    base_config = resolve_scan_config(opts, notes=notes)
    result = compute_diff(old, new, base_url=base_config.target.base_url)
    if not as_json:
        render_diff(console, result, old=old, new=new)
    delta = result.delta_endpoints
    diff_code = _diff_exit(result, fail_on_breaking_security)
    if not delta:
        if as_json:
            typer.echo(
                json.dumps(
                    {"diff": diff_to_json(result), "scan": None}, ensure_ascii=False
                )
            )
        else:
            console.print(
                Text("No new or changed endpoints: nothing to scan.", style="green")
            )
        raise typer.Exit(diff_code)

    opts.include_endpoints = [exact_pattern(ep.key) for ep in delta]
    config_for_delta = resolve_scan_config(opts)
    state.err.print(
        Text(
            f"Scanning {len(delta)} new or changed endpoint(s) of "
            f"{clean(mask_url_credentials(new), 120, single_line=True)}.",
            style="cyan",
        )
    )
    outcome = run_scan(
        state,
        config_for_delta,
        RunOptions(
            quiet=quiet,
            json_output=as_json,
            print_json=False,
            data_dir=data_dir,
            name=(
                f"diff {Path(strip_url_credentials(old)).name} -> "
                f"{Path(strip_url_credentials(new)).name}"
            )[:120],
            notes=tuple(notes),
        ),
    )
    if as_json:
        sys.stdout.write(
            json.dumps(
                {"diff": diff_to_json(result), "scan": outcome.summary},
                ensure_ascii=False,
            )
            + "\n"
        )
        sys.stdout.flush()
    raise typer.Exit(combine_exit_codes(int(outcome.exit_code), diff_code))


def _diff_exit(result: SurfaceDiff, fail_on_breaking_security: bool) -> int:
    if fail_on_breaking_security and result.security_regressions:
        return int(ExitCode.FINDINGS)
    return int(ExitCode.OK)


def combine_exit_codes(scan_code: int, diff_code: int) -> int:
    """A scan problem (2, 3, 130) wins; otherwise 1 if either the scan or the diff failed the gate."""
    if scan_code not in (int(ExitCode.OK), int(ExitCode.FINDINGS)):
        return scan_code
    return max(scan_code, diff_code)


__all__ = [
    "combine_exit_codes",
    "compute_diff",
    "diff",
    "diff_to_json",
    "exact_pattern",
    "render_diff",
]
