"""``chaos-kitten mcp-lock``: record or check the approved MCP tool definitions."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.options import ScanOptions, resolve_scan_config
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.exceptions import ScanError
from chaos_kitten.ingest.mcp_lock import (
    DEFAULT_LOCK_FILE,
    LockChange,
    compare_instructions,
    compare_tools,
    load_lock,
    removed_tools,
    server_entry,
    write_lock,
)

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ChaosKittenConfig
    from chaos_kitten.http import HttpExecutor
    from chaos_kitten.http.mcp import McpServerInfo

_MAX_REQUESTS = 1_000


def make_executor(config: ChaosKittenConfig) -> HttpExecutor:
    """The HTTP client of the listing (replaced in tests)."""
    from chaos_kitten.http import HttpExecutor

    return HttpExecutor(config)


class _Listed:
    """What one MCP server serves now."""

    def __init__(self, info: McpServerInfo, tools: list[Any]) -> None:
        from chaos_kitten.detection.passive.mcp import server_instructions

        self.info = info
        self.tools = tools
        # Read like the scan's check does, so both hash the same text.
        self.instructions = server_instructions(info.exchanges[0])

    @property
    def entry(self) -> dict[str, Any]:
        return server_entry(
            self.tools,
            server_info=self.info.server_info,
            instructions=self.instructions,
        )

    def names(self) -> set[str]:
        return {
            t["name"]
            for t in self.tools
            if isinstance(t, dict) and isinstance(t.get("name"), str)
        }


async def _list_servers(config: ChaosKittenConfig) -> dict[str, _Listed]:
    from chaos_kitten.http.mcp import McpError, McpSessions

    out: dict[str, _Listed] = {}
    async with make_executor(config) as executor:
        sessions = McpSessions(
            executor.send,
            list(config.target.mcp_endpoints),
            on_secret=executor.redactor.add_secret,
        )
        for endpoint in sessions.endpoints:
            client = sessions.client(endpoint, "default")
            try:
                info = await client.initialize()
                listing = await client.list_tools()
            except McpError as exc:
                raise ScanError(
                    f"could not list the tools of MCP endpoint {endpoint}: {exc}",
                    hint="Is the server running? Check --mcp and the credentials of "
                    "the default identity.",
                ) from exc
            if listing.truncated:
                # A partial record would hide changes in the part that is missing.
                raise ScanError(
                    f"the tool list of MCP endpoint {endpoint} is incomplete: "
                    + "; ".join(listing.warnings)
                )
            out[endpoint] = _Listed(info, listing.tools)
    return out


def _server_changes(
    locked: dict[str, dict[str, Any]], servers: dict[str, _Listed]
) -> list[tuple[str, LockChange]]:
    changes: list[tuple[str, LockChange]] = []
    for endpoint, listed in servers.items():
        before = locked.get(endpoint, {})
        found = compare_tools(before, listed.tools)
        found.extend(removed_tools(before, listed.names()))
        guidance = compare_instructions(before, listed.instructions)
        if guidance is not None:
            found.append(guidance)
        changes.extend((endpoint, change) for change in found)
    return changes


def _print_changes(state: CliState, changes: list[tuple[str, LockChange]]) -> None:
    from chaos_kitten.detection.passive.mcp_lock import describe_change, escalations

    styles = {"changed": "yellow", "added": "cyan", "removed": "dim"}
    table = Table(header_style="bold", show_lines=False)
    table.add_column("change", no_wrap=True)
    table.add_column("tool", overflow="fold")
    table.add_column("what is different", overflow="fold")
    for endpoint, change in changes:
        name = change.tool if change.tool is not None else "(server instructions)"
        detail = Text()
        if change.kind != "removed":
            for reason in escalations(change):
                detail.append(f"! {reason}\n", style="bold red")
            detail.append(clean("\n".join(describe_change(change)), 2_000))
        table.add_row(
            Text(change.kind, style=styles[change.kind]),
            clean(f"{endpoint} {name}", 300, single_line=True),
            detail,
        )
    state.out.print(table)


def _warn_poisoned(state: CliState, servers: dict[str, _Listed]) -> None:
    """Say so when the tools about to be approved already look poisoned."""
    from chaos_kitten.detection.passive.mcp import poisoning_signals, tool_view

    for endpoint, listed in servers.items():
        for raw in listed.tools:
            if isinstance(raw, dict) and poisoning_signals(tool_view(raw)):
                name = clean(raw.get("name") or "(unnamed)", 80, single_line=True)
                state.warn(
                    f"{endpoint} tool {name}: its definition carries instructions for "
                    "the model. Do not approve it before you have read it."
                )


def _as_json(path: Path, changes: list[tuple[str, LockChange]]) -> dict[str, Any]:
    from chaos_kitten.detection.passive.mcp_lock import describe_change, escalations

    return {
        "lock_file": str(path),
        "changes": [
            {
                "endpoint": endpoint,
                "kind": change.kind,
                "tool": change.tool,
                "fields": list(change.fields),
                "attention": [] if change.kind == "removed" else escalations(change),
                "detail": [] if change.kind == "removed" else describe_change(change),
            }
            for endpoint, change in changes
        ],
    }


@handle_errors
def mcp_lock(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            metavar="FILE",
            envvar="CHAOS_KITTEN_CONFIG",
            dir_okay=False,
            help="Config file. Default: ./chaos-kitten.yaml when it exists.",
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option(
            "--target",
            "-t",
            metavar="URL",
            envvar="CHAOS_KITTEN_TARGET",
            help="Base URL the MCP paths belong to.",
        ),
    ] = None,
    mcp: Annotated[
        list[str] | None,
        typer.Option(
            "--mcp",
            metavar="PATH",
            help="MCP endpoint, a path such as /mcp or an in-scope URL (repeatable).",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            envvar="CHAOS_KITTEN_TOKEN",
            metavar="TOKEN",
            help="Bearer token for the default identity.",
        ),
    ] = None,
    file: Annotated[
        Path | None,
        typer.Option(
            "--file",
            "-f",
            metavar="FILE",
            dir_okay=False,
            help="The lock file. Default: target.mcp_lock of the config, "
            f"else ./{DEFAULT_LOCK_FILE}.",
        ),
    ] = None,
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help="Write nothing; exit 1 when a tool was changed or added.",
        ),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Print the changes as one JSON object on stdout."),
    ] = False,
) -> None:
    """Record the MCP tool definitions you approve, or check them for changes.

    Lists the tools of every MCP endpoint (no tool is called) and writes them to
    a lock file to commit. With --check, compares the servers with that file, so
    a tool that changes after you approved it does not go unnoticed. A scan
    does the same check when target.mcp_lock or --mcp-lock names the file.
    """
    state = get_state(ctx)
    settings = resolve_scan_config(
        ScanOptions(
            config=config,
            target=target,
            token=token,
            mcp_endpoints=list(mcp or []),
        )
    )
    if not settings.target.mcp_endpoints:
        raise UsageError(
            "no MCP endpoint to list",
            hint="Pass --mcp /mcp or set target.mcp_endpoints in the config file.",
        )
    limit = settings.safety.max_requests
    settings.safety.max_requests = (
        _MAX_REQUESTS if limit is None else min(limit, _MAX_REQUESTS)
    )
    settings.safety.dry_run = False  # listing is the point, and it calls no tool
    path = file or Path(settings.target.mcp_lock or DEFAULT_LOCK_FILE)
    exists = path.expanduser().exists()
    if check and not exists:
        raise UsageError(
            f"there is no MCP lock file at {str(path)!r}",
            hint="Create it with 'chaos-kitten mcp-lock', review it and commit it.",
        )
    locked = load_lock(path) if exists else {}
    servers = asyncio.run(_list_servers(settings))
    changes = _server_changes(locked, servers)
    drifted = [c for _, c in changes if c.kind != "removed"]

    if not check:
        entries = {name: listed.entry for name, listed in servers.items()}
        for name, entry in entries.items():
            broken = [t for t, e in entry["tools"].items() if e["sha256"] is None]
            if broken:
                raise ScanError(
                    f"MCP endpoint {name}: the definition of tool "
                    f"{clean(broken[0], 80, single_line=True)!r} is too deeply nested "
                    "to record"
                )
        write_lock(path, {**locked, **entries})
        _warn_poisoned(state, servers)

    if as_json:
        typer.echo(json.dumps(_as_json(path, changes), indent=2))
    else:
        total = sum(len(listed.names()) for listed in servers.values())
        if changes and (exists or check):
            _print_changes(state, changes)
        if check:
            state.out.print(
                Text(
                    f"{len(drifted)} change(s) to approve in {total} tool(s).",
                    style="bold red" if drifted else "green",
                )
            )
        else:
            state.out.print(
                Text.assemble(
                    ("Wrote ", "green"),
                    (clean(str(path)), "bold"),
                    f" with {total} tool(s). Review it, then commit it.",
                )
            )
            if settings.target.mcp_lock is None:
                state.out.print(
                    f"To check it in every scan, set target.mcp_lock: {path} "
                    f"in the config file, or pass --mcp-lock {path}."
                )
    if check and drifted:
        raise typer.Exit(int(ExitCode.FINDINGS))


__all__ = ["make_executor", "mcp_lock"]
