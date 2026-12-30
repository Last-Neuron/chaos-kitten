"""The ``chaos-kitten`` typer application: global options and command wiring."""

from __future__ import annotations

import platform
from typing import Annotated

import typer

from chaos_kitten._version import __version__
from chaos_kitten.cli.commands import profiles as profiles_cmd
from chaos_kitten.cli.commands import scans as scans_cmd
from chaos_kitten.cli.commands.accept import accept
from chaos_kitten.cli.commands.audit import audit
from chaos_kitten.cli.commands.demo import demo
from chaos_kitten.cli.commands.diff import diff
from chaos_kitten.cli.commands.doctor import doctor
from chaos_kitten.cli.commands.fetch_audit import fetch_audit
from chaos_kitten.cli.commands.init import init
from chaos_kitten.cli.commands.mcp import mcp
from chaos_kitten.cli.commands.mcp_lock import mcp_lock
from chaos_kitten.cli.commands.report import report
from chaos_kitten.cli.commands.scan import JsonOutputCommand, scan
from chaos_kitten.cli.commands.serve import serve
from chaos_kitten.cli.commands.smart_audit import smart_audit
from chaos_kitten.cli.github import guard_std_streams, is_github_actions
from chaos_kitten.cli.state import CliState, get_state

HELP = """\
Chaos Kitten: an API security scanner (DAST) for REST and GraphQL APIs.

Safe by default, CI-native, AI optional. Only scan APIs you own or are
explicitly authorised to test.

  chaos-kitten demo              # start the vulnerable lab (terminal 1)
  chaos-kitten scan --demo       # scan it (terminal 2)
  chaos-kitten init              # write chaos-kitten.yaml for your API
  chaos-kitten scan              # scan it
  chaos-kitten audit             # check skills, AGENTS.md and MCP configs
  chaos-kitten fetch-audit URL   # check a skill before you install it
  chaos-kitten smart-audit       # let an AI model read them, too
"""

EPILOG = "Docs: https://github.com/Last-Neuron/chaos-kitten/tree/main/docs"

#: Commands whose stdout is a protocol (MCP over stdio): never rewritten.
UNGUARDED_COMMANDS = frozenset({"mcp"})

app = typer.Typer(
    name="chaos-kitten",
    help=HELP,
    epilog=EPILOG,
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # tracebacks could show locals such as tokens
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)


def version_text() -> str:
    return f"chaos-kitten {__version__} (Python {platform.python_version()})"


def _print_version(value: bool) -> None:
    if value:
        typer.echo(version_text())
        raise typer.Exit()


@app.callback()
def main_callback(
    ctx: typer.Context,
    verbose: Annotated[
        int,
        typer.Option(
            "--verbose",
            "-v",
            count=True,
            help="More output: -v info logs and tracebacks, -vv debug logs. "
            "Default level: $CHAOS_KITTEN_LOG_LEVEL, else warnings.",
        ),
    ] = 0,
    no_color: Annotated[
        bool,
        typer.Option(
            "--no-color", help="Plain output without colours (NO_COLOR works too)."
        ),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            is_eager=True,
            callback=_print_version,
            help="Print the version and exit.",
        ),
    ] = False,
) -> None:
    """Global options (apply to every command)."""
    if is_github_actions() and ctx.invoked_subcommand not in UNGUARDED_COMMANDS:
        # Target-controlled text must never become a workflow command.
        ctx.call_on_close(guard_std_streams())
    ctx.obj = CliState.create(verbosity=verbose, no_color=no_color)


@app.command("version")
def version_command(ctx: typer.Context) -> None:
    """Print the version."""
    get_state(ctx).out.print(version_text(), highlight=False)


app.command("scan", cls=JsonOutputCommand)(scan)
app.command("init")(init)
app.command("audit", cls=JsonOutputCommand)(audit)
app.command("fetch-audit", cls=JsonOutputCommand)(fetch_audit)
app.command("smart-audit", cls=JsonOutputCommand)(smart_audit)
app.add_typer(profiles_cmd.app, name="profiles")
app.command("report")(report)
app.command("accept")(accept)
app.add_typer(scans_cmd.app, name="scans")
app.command("diff")(diff)
app.command("doctor")(doctor)
app.command("demo")(demo)
app.command("serve")(serve)
app.command("mcp")(mcp)
app.command("mcp-lock")(mcp_lock)


def main() -> None:
    """Console-script entry point (``chaos-kitten``)."""
    app(prog_name="chaos-kitten")


__all__ = ["app", "main", "version_text"]
