"""``chaos-kitten serve``: the local web dashboard and its REST API."""

from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.commands.demo import is_loopback_host
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.cli.ui import print_banner
from chaos_kitten.exceptions import ChaosKittenError

TOKEN_ENV = "CHAOS_KITTEN_SERVER_TOKEN"
DEFAULT_PORT = 8484
_MIN_TOKEN_LENGTH = 16


def server_log_level(state: CliState) -> str:
    """uvicorn's log level: quiet by default, request logs with -v, debug with -vv."""
    if state.log_level <= logging.DEBUG:
        return "debug"
    if state.log_level <= logging.INFO:
        return "info"
    return "warning"


def _server_run() -> Any:
    try:
        from chaos_kitten import server
    except ImportError as exc:  # pragma: no cover - the server ships with the package
        raise ChaosKittenError(
            "the dashboard server is not available in this installation",
            hint="Reinstall chaos-kitten (the server needs fastapi and uvicorn).",
        ) from exc
    try:
        return server.run
    except (AttributeError, ImportError) as exc:
        raise ChaosKittenError(
            f"the dashboard server failed to load: {type(exc).__name__}: {exc}",
            hint="Reinstall chaos-kitten (the server needs fastapi and uvicorn).",
        ) from exc


def _supported(func: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
    """Drop keyword arguments ``func`` does not accept (keeps the CLI working across versions)."""
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):  # pragma: no cover - builtins
        return kwargs
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return kwargs
    return {k: v for k, v in kwargs.items() if k in params}


def display_url(host: str, port: int) -> str:
    """The URL to open (``0.0.0.0``/``::`` are shown as the loopback address)."""
    shown = host.strip("[]")
    if shown in ("0.0.0.0", ""):
        shown = "127.0.0.1"
    elif shown == "::":
        shown = "::1"
    if ":" in shown:
        shown = f"[{shown}]"
    return f"http://{shown}:{port}"


@handle_errors
def serve(
    ctx: typer.Context,
    host: Annotated[
        str,
        typer.Option(
            "--host", help="Address to bind. Anything but loopback requires --token."
        ),
    ] = "127.0.0.1",
    port: Annotated[
        int, typer.Option("--port", "-p", min=1, max=65535, help="Port.")
    ] = DEFAULT_PORT,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            envvar=TOKEN_ENV,
            help="Require 'Authorization: Bearer <token>' on every API call. Prefer the "
            "environment variable over the command line.",
            show_default=False,
        ),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir",
            file_okay=False,
            help="Scan history directory. Default: $CHAOS_KITTEN_HOME, else the platform user-data directory.",
        ),
    ] = None,
    open_browser: Annotated[
        bool,
        typer.Option("--open/--no-open", help="Open the dashboard in a browser tab."),
    ] = False,
    max_concurrent_scans: Annotated[
        int,
        typer.Option(
            "--max-concurrent-scans",
            min=1,
            max=16,
            help="Scans run in parallel; more are queued.",
        ),
    ] = 2,
) -> None:
    """Start the local web dashboard and REST API (Ctrl+C to stop)."""
    state = get_state(ctx)
    secret = (token or "").strip() or None
    if token is not None and secret is None:
        raise UsageError("--token is empty", hint=f"Check ${TOKEN_ENV}.")
    if not is_loopback_host(host) and secret is None:
        raise UsageError(
            f"refusing to serve on {host!r} without a token: anyone who can reach it could start scans",
            hint=f'export {TOKEN_ENV}="$(openssl rand -hex 16)" and run this again.',
        )
    run = _server_run()
    print_banner(state.err, "dashboard")
    url = display_url(host, port)
    state.err.print(Text.assemble(("Dashboard: ", "bold"), (url, "bold cyan")))
    if secret is not None:
        state.err.print(
            Text("API token required (sent as Authorization: Bearer ...).", style="dim")
        )
        if len(secret) < _MIN_TOKEN_LENGTH:
            state.warn(
                f"the token is short ({len(secret)} characters); use at least {_MIN_TOKEN_LENGTH} random ones"
            )
    if not is_loopback_host(host):
        state.warn(
            f"listening on {clean(host, 100, single_line=True)}: put it behind TLS if it leaves a trusted network"
        )
    state.err.print(Text("Ctrl+C stops the server.", style="dim"))
    kwargs = _supported(
        run,
        {
            "token": secret,
            "data_dir": data_dir,
            "open_browser": open_browser,
            "max_concurrent_scans": max_concurrent_scans,
            "log_level": server_log_level(state),
        },
    )
    try:
        run(host, port, **kwargs)
    except KeyboardInterrupt:
        pass
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    except OSError as exc:
        raise ChaosKittenError(
            f"cannot serve on {url}: {exc.strerror or exc}",
            hint="Is the port in use? Pick another with --port.",
        ) from exc
    except SystemExit as exc:  # uvicorn exits 1 when it cannot bind
        if exc.code not in (None, 0):
            raise ChaosKittenError(
                f"the server could not start on {url}",
                hint="Is the port in use? Pick another with --port.",
            ) from None
    state.err.print(Text("Server stopped.", style="dim"))


__all__ = ["DEFAULT_PORT", "TOKEN_ENV", "display_url", "serve", "server_log_level"]
