"""``chaos-kitten serve``: the local web dashboard and its REST API.

The API is protected by a bearer token **by default**, like Jupyter: without
``--token`` / ``$CHAOS_KITTEN_SERVER_TOKEN`` a random one is generated for the
run and printed as part of the dashboard link, in the URL *fragment*
(``http://127.0.0.1:8484/#token=…``). Browsers never send the fragment to the
server, so the token does not end up in access logs; the dashboard reads it
once, keeps it in ``sessionStorage`` and removes it from the address bar.
``--no-token`` turns authentication off, and is only accepted on loopback.
"""

from __future__ import annotations

import inspect
import logging
import secrets
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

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
#: Random bytes in a generated token (``secrets.token_urlsafe``: 43 URL-safe characters).
GENERATED_TOKEN_BYTES = 32


def generate_token() -> str:
    """A fresh random API token (URL-safe, so it can sit in a URL fragment as is)."""
    return secrets.token_urlsafe(GENERATED_TOKEN_BYTES)


def token_url(url: str, token: str) -> str:
    """``url`` with ``#token=<token>`` (the fragment never reaches the server)."""
    return f"{url.rstrip('/')}/#token={quote(token, safe='')}"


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
            "--host",
            help="Address to bind. Anything but loopback must keep token auth on "
            "(the default).",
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
            help="API token ('Authorization: Bearer <token>'). Default: a random token "
            "for this run, printed in the dashboard link. Prefer the environment "
            "variable over the command line.",
            show_default=False,
        ),
    ] = None,
    no_token: Annotated[
        bool,
        typer.Option(
            "--no-token",
            help="Turn API authentication off (only allowed on a loopback address): "
            "any program on this machine can then drive the API.",
        ),
    ] = False,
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
    """Start the local web dashboard and REST API (Ctrl+C to stop).

    A random API token protects the API unless you pass --token (or set
    $CHAOS_KITTEN_SERVER_TOKEN) or --no-token; open the printed link to sign in.
    """
    state = get_state(ctx)
    # Compare by name: typer vendors its own click (and ParameterSource enum).
    from_command_line = (
        getattr(ctx.get_parameter_source("token"), "name", None) == "COMMANDLINE"
    )
    secret = (token or "").strip() or None
    if token is not None and secret is None:
        if from_command_line:
            raise UsageError("--token is empty", hint=f"Check ${TOKEN_ENV}.")
        # An empty variable (e.g. `-e VAR=` or a compose default) is "not set":
        # auth stays on with a generated token.
        state.warn(f"${TOKEN_ENV} is empty: ignoring it")
    if no_token:
        if secret is not None:
            if from_command_line:
                raise UsageError("--token and --no-token cannot be used together")
            state.warn(f"--no-token given: ignoring ${TOKEN_ENV}")
            secret = None
        if not is_loopback_host(host):
            raise UsageError(
                f"--no-token is only allowed on a loopback address, not {host!r}: anyone "
                "who can reach the server could start scans and read their results",
                hint="Drop --no-token (a random token is generated) or bind to 127.0.0.1.",
            )
    generated = secret is None and not no_token
    if generated:
        secret = generate_token()
    run = _server_run()
    print_banner(state.err, "dashboard")
    url = display_url(host, port)
    if generated and secret is not None:
        # soft_wrap: never break the link, so it stays clickable and copyable.
        state.err.print(
            Text.assemble(
                ("Dashboard: ", "bold"), (token_url(url, secret), "bold cyan")
            ),
            soft_wrap=True,
        )
        state.err.print(
            Text(
                "A random API token was generated for this run; it is in the link's "
                "#fragment, which the browser never sends to the server. Scripts send it "
                f"as 'Authorization: Bearer <token>'. Set --token or ${TOKEN_ENV} for a "
                "stable token, or use --no-token on loopback to turn auth off.",
                style="dim",
            )
        )
    else:
        state.err.print(Text.assemble(("Dashboard: ", "bold"), (url, "bold cyan")))
    if no_token:
        state.warn(
            "API authentication is off (--no-token): any program or user on this "
            "machine can start scans and read their results"
        )
    elif not generated and secret is not None:
        state.err.print(
            Text(
                "API token required: the dashboard asks for it once per tab (or open "
                f"{url}/#token=<your token>); scripts send 'Authorization: Bearer <token>'.",
                style="dim",
            ),
            soft_wrap=True,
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


__all__ = [
    "DEFAULT_PORT",
    "GENERATED_TOKEN_BYTES",
    "TOKEN_ENV",
    "display_url",
    "generate_token",
    "serve",
    "server_log_level",
    "token_url",
]
