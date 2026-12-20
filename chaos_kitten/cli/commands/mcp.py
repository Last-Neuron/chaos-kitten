"""``chaos-kitten mcp``: serve Chaos Kitten to coding agents over MCP (stdio).

An MCP client (Claude Code, Cursor, VS Code, ...) starts this command and
talks to it over standard input/output, so **nothing but protocol messages
may be written to standard output**: the banner, warnings and logs all go to
standard error.

The options are the human-only safety controls: which targets may be
scanned, whether destructive checks are allowed, and per-scan limits. An
agent's tool arguments can narrow them but never widen them.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.exceptions import ConfigError

if TYPE_CHECKING:
    from chaos_kitten.mcp_server.settings import McpServerSettings

#: Keys of a ``--config`` file that the server always replaces (shown as a note).
_OVERRIDDEN = ("safety", "llm", "executor.proxy")


def load_scan_defaults(path: Path, state: CliState) -> dict[str, Any]:
    """Read a ``--config`` file as defaults for every scan (env vars expanded).

    Raises:
        ConfigError: the file is missing or invalid.
    """
    from chaos_kitten.config.loader import (
        build_config,
        expand_env,
        load_config_dict,
        migrate_legacy,
    )

    raw = load_config_dict(path)
    missing: list[str] = []
    expanded, notes = migrate_legacy(expand_env(raw, missing=missing))
    for name in sorted(set(missing)):
        state.warn(f"--config: environment variable ${{{name}}} is not set")
    for note in notes:
        state.warn(f"--config: {note}")
    probe = dict(expanded)
    target = dict(probe.get("target") or {})
    target.setdefault("base_url", "http://127.0.0.1")
    probe["target"] = target
    build_config(probe)  # validate now rather than on the agent's first scan
    raw_target = raw.get("target")
    base_url = raw_target.get("base_url") if isinstance(raw_target, dict) else None
    has_credentials = bool((raw.get("auth") or {}).get("identities")) or (
        isinstance(raw_target, dict)
        and bool(raw_target.get("headers") or raw_target.get("postman_environment"))
    )
    if base_url:
        state.info(
            "--config: the agent passes the target (it must be allowed by "
            "--allow-target or the defaults); the file's identities and headers "
            "are only sent to the origin of target.base_url"
        )
    elif has_credentials:
        state.warn(
            "--config: the file has identities or headers but no target.base_url, "
            "so they are never sent: set target.base_url to the API they belong to"
        )
    return expanded


def _settings(
    *,
    allow_target: list[str],
    allow_destructive: bool,
    max_requests: int,
    max_duration: float,
    max_concurrent_scans: int,
    data_dir: Path | None,
    workspace: Path | None,
    loopback_only: bool,
    scan_defaults: dict[str, Any],
) -> McpServerSettings:
    from chaos_kitten.mcp_server.settings import McpServerSettings

    try:
        settings = McpServerSettings(
            allow_targets=tuple(allow_target),
            allow_destructive=allow_destructive,
            max_requests=max_requests,
            max_duration=max_duration,
            max_concurrent_scans=max_concurrent_scans,
            data_dir=data_dir,
            workspace=workspace,
            loopback_only=loopback_only,
            scan_defaults=scan_defaults,
        )
        settings.make_guard()  # validates every --allow-target entry
        settings.resolved_workspace()
    except ConfigError as exc:
        raise UsageError(exc.message, hint=exc.hint) from exc
    return settings


def _announce(state: CliState, settings: McpServerSettings) -> None:
    """One short summary on standard error (MCP clients show it in their logs)."""
    guard = settings.make_guard()
    workspace = settings.resolved_workspace()
    allowed = ", ".join(clean(r.source) for r in guard.rules) or "none"
    banner = (
        "Chaos Kitten MCP server (stdio). Targets: "
        f"{'loopback' if settings.loopback_only else 'loopback and private networks'}"
        f" + --allow-target [{allowed}]; destructive checks: "
        f"{'allowed' if settings.allow_destructive else 'off'}; per scan: "
        f"{settings.max_requests} requests, {settings.max_duration:g}s; "
        f"{settings.max_concurrent_scans} scan(s) at a time; workspace: "
        f"{clean(str(workspace))}"
    )
    # Text, not markup: "[...]" and user-supplied values must print verbatim.
    state.err.print(Text(banner), highlight=False, soft_wrap=True)
    if workspace == Path.home().resolve() or workspace.parent == workspace:
        state.warn(
            f"the workspace is {clean(str(workspace))}: the agent may read spec and "
            "config files anywhere below it (hidden files excepted). Start the server "
            "in your project directory or pass --workspace."
        )
    if any(r.host_glob == "*" for r in guard.rules):
        state.warn(
            "--allow-target '*' lets the agent scan ANY host, including systems you "
            "do not own. Only scan APIs you are authorized to test."
        )
    if settings.allow_destructive:
        state.warn(
            "--allow-destructive: an agent may run checks that modify or delete data "
            "(it must still ask for destructive=true). Use disposable test data."
        )
    if sys.stdin.isatty():
        state.err.print(
            "This command is meant to be started by an MCP client (Claude Code, Cursor, "
            "VS Code...). See https://github.com/Last-Neuron/chaos-kitten/blob/main/"
            "docs/guides/coding-agents.md - press Ctrl+C to stop.",
            style="dim",
            highlight=False,
        )


@handle_errors
def mcp(
    ctx: typer.Context,
    allow_target: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-target",
            metavar="HOST",
            help="Also allow this target (repeatable): a host name or glob "
            "(staging.example.com, *.dev.example.com), IP, CIDR or URL, optionally "
            "with :port. Loopback and private addresses are allowed by default.",
            show_default=False,
        ),
    ] = None,
    allow_destructive: Annotated[
        bool,
        typer.Option(
            "--allow-destructive",
            help="Let agents request destructive checks (scan_api destructive=true).",
        ),
    ] = False,
    max_requests: Annotated[
        int,
        typer.Option(
            "--max-requests", min=1, max=1_000_000, help="Request budget per scan."
        ),
    ] = 5_000,
    max_duration: Annotated[
        float,
        typer.Option(
            "--max-duration", min=1, max=86_400, help="Time limit per scan, in seconds."
        ),
    ] = 600.0,
    max_concurrent_scans: Annotated[
        int,
        typer.Option(
            "--max-concurrent-scans",
            min=1,
            max=16,
            help="Scans that may run at once; more are refused.",
        ),
    ] = 2,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir",
            file_okay=False,
            help="Scan history directory (shared with 'chaos-kitten serve'). Default: "
            "$CHAOS_KITTEN_HOME, else the platform user-data directory.",
        ),
    ] = None,
    workspace: Annotated[
        Path | None,
        typer.Option(
            "--workspace",
            file_okay=False,
            help="Directory the agent may read spec and config files from. "
            "Default: the current directory.",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            dir_okay=False,
            help="chaos-kitten.yaml used as defaults for every scan (headers, "
            "identities with ${ENV} secrets, rate limits). Its identities and "
            "headers are only sent to the origin of its target.base_url. Its "
            "safety and llm sections are replaced by these options.",
        ),
    ] = None,
    loopback_only: Annotated[
        bool,
        typer.Option(
            "--loopback-only",
            help="Allow only loopback targets by default (not private networks).",
        ),
    ] = False,
) -> None:
    """Run an MCP server so coding agents can scan the APIs they build (stdio).

    Add it to your agent, e.g. 'claude mcp add chaos-kitten -- chaos-kitten mcp'.
    Only loopback and private targets can be scanned unless you add
    --allow-target; scans are non-destructive unless you add --allow-destructive.
    """
    from chaos_kitten.mcp_server import require_mcp

    state = get_state(ctx)
    require_mcp()
    scan_defaults: dict[str, Any] = {}
    if config is not None:
        try:
            scan_defaults = load_scan_defaults(config, state)
        except ConfigError as exc:
            raise UsageError(f"--config: {exc.message}", hint=exc.hint) from exc
    settings = _settings(
        allow_target=list(allow_target or []),
        allow_destructive=allow_destructive,
        max_requests=max_requests,
        max_duration=max_duration,
        max_concurrent_scans=max_concurrent_scans,
        data_dir=data_dir,
        workspace=workspace,
        loopback_only=loopback_only,
        scan_defaults=scan_defaults,
    )
    _announce(state, settings)

    import anyio

    from chaos_kitten.mcp_server.server import run_stdio

    try:
        anyio.run(run_stdio, settings)
    except KeyboardInterrupt:  # pragma: no cover - interactive
        state.err.print("Stopped.", style="dim")


__all__ = ["load_scan_defaults", "mcp"]
