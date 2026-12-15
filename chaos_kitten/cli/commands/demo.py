"""``chaos-kitten demo``: run the intentionally vulnerable lab locally."""

from __future__ import annotations

import importlib
import ipaddress
import os
import socket
from typing import Annotated

import typer
from rich.panel import Panel
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.state import get_state
from chaos_kitten.cli.ui import print_banner
from chaos_kitten.exceptions import ChaosKittenError

DEFAULT_PORT = 5000


def is_loopback_host(host: str) -> bool:
    """``localhost`` or a loopback IP address (``127.0.0.0/8``, ``::1``)."""
    value = host.strip().strip("[]")
    if value.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def port_in_use(host: str, port: int) -> bool:
    """Whether ``host:port`` cannot be bound right now (checked before starting Flask,
    whose server would otherwise exit the process with a terse message)."""
    family = socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        if os.name != "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host.strip("[]"), port))
        except OSError:
            return True
    return False


def _url(host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{shown}:{port}"


@handle_errors
def demo(
    ctx: typer.Context,
    host: Annotated[
        str, typer.Option("--host", help="Address to bind (loopback only by default).")
    ] = "127.0.0.1",
    port: Annotated[
        int, typer.Option("--port", "-p", min=1, max=65535, help="Port.")
    ] = DEFAULT_PORT,
    unsafe_expose: Annotated[
        bool,
        typer.Option(
            "--unsafe-expose",
            help="Allow a non-loopback --host. The lab is exploitable by design: only "
            "inside an isolated container or VM.",
        ),
    ] = False,
) -> None:
    """Run the intentionally vulnerable demo lab (Ctrl+C to stop).

    Then, in another terminal: chaos-kitten scan --demo
    """
    state = get_state(ctx)
    loopback = is_loopback_host(host)
    if not loopback and not unsafe_expose:
        raise UsageError(
            f"refusing to expose the intentionally vulnerable lab on {host!r}",
            hint="Use the default 127.0.0.1. Inside an isolated container or VM, pass --unsafe-expose.",
        )
    from chaos_kitten.demo import run_lab

    importlib.import_module(
        "chaos_kitten.demo.lab"
    )  # DependencyError without the demo extra
    if port_in_use(host, port):
        raise ChaosKittenError(
            f"cannot start the lab: {_url(host, port)} is already in use",
            hint="Is the lab already running? Otherwise pick another port with --port.",
        )
    print_banner(state.err, "demo lab: intentionally vulnerable")
    if not loopback:
        state.err.print(
            Panel(
                Text(
                    f"The lab is bound to {clean(host, 100, single_line=True)}: anyone who can reach "
                    "this address can exploit it (SQL injection, path traversal, leaked secrets).\n"
                    "Only do this on an isolated network.",
                    style="bold",
                ),
                title=Text("DANGER: exposed lab", style="bold white on red"),
                border_style="bold red",
                expand=False,
            )
        )
    url = _url(host, port)
    scan_hint = "chaos-kitten scan --demo"
    if port != DEFAULT_PORT or host not in ("127.0.0.1", "localhost"):
        target = url if loopback else _url("127.0.0.1", port)
        scan_hint += f" --target {target}"

    def announce(text: str) -> None:
        state.err.print(Text(clean(text, 2000)))
        state.err.print(
            Text.assemble(
                ("Scan it from another terminal: ", "dim"), (scan_hint, "bold cyan")
            )
        )
        state.err.print(Text("Ctrl+C stops the lab and deletes its data.", style="dim"))

    try:
        run_lab(host, port, allow_remote=unsafe_expose, announce=announce)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    except OSError as exc:
        raise ChaosKittenError(
            f"cannot start the lab on {url}: {exc.strerror or exc}",
            hint="Is the port in use? Pick another with --port.",
        ) from exc
    except KeyboardInterrupt:
        pass
    except (
        SystemExit
    ) as exc:  # the lab exits 0 on SIGTERM; Werkzeug exits 1 on bind errors
        if exc.code not in (None, 0):
            raise ChaosKittenError(
                f"the lab stopped unexpectedly (exit {exc.code})"
            ) from None
    state.err.print(Text("Lab stopped. The kitten naps.", style="dim"))


__all__ = ["DEFAULT_PORT", "demo", "is_loopback_host"]
