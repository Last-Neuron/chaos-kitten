"""The root application: help, version, global options and the shared error handler."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
import typer
from typer.testing import Result

from chaos_kitten._version import __version__
from chaos_kitten.cli import app
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.exceptions import ConfigError

COMMANDS = (
    "init",
    "scan",
    "audit",
    "fetch-audit",
    "smart-audit",
    "profiles",
    "report",
    "accept",
    "scans",
    "diff",
    "doctor",
    "demo",
    "serve",
    "version",
)

Cli = Callable[..., Result]


def test_help_lists_every_command(cli: Cli) -> None:
    result = cli("--help")
    assert result.exit_code == 0
    for name in COMMANDS:
        assert name in result.stdout
    assert "scan --demo" in result.stdout


def test_no_arguments_shows_help(cli: Cli) -> None:
    result = cli()
    assert result.exit_code in (0, 2)
    assert "Usage" in result.output


@pytest.mark.parametrize("args", [["--version"], ["-V"], ["version"]])
def test_version(cli: Cli, args: list[str]) -> None:
    result = cli(*args)
    assert result.exit_code == 0
    assert result.stdout.startswith(f"chaos-kitten {__version__} (Python ")


def test_unknown_command_is_a_usage_error(cli: Cli) -> None:
    result = cli("pounce")
    assert result.exit_code == 2


def test_unknown_option_is_a_usage_error(cli: Cli) -> None:
    result = cli("scan", "--no-such-flag")
    assert result.exit_code == 2


@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["init"],
        ["profiles", "list"],
        ["profiles", "show"],
        ["profiles", "validate"],
        ["profiles", "new"],
        ["report"],
        ["scans", "list"],
        ["scans", "show"],
        ["scans", "open"],
        ["scans", "delete"],
        ["diff"],
        ["doctor"],
        ["demo"],
        ["serve"],
    ],
)
def test_every_command_has_help(cli: Cli, command: list[str]) -> None:
    result = cli(*command, "--help")
    assert result.exit_code == 0, result.output
    assert "Usage" in result.stdout


def test_ci_contract_scan_flags_exist(cli: Cli) -> None:
    out = cli("scan", "--help").stdout
    for flag in (
        "--config",
        "--target",
        "--spec",
        "--profile",
        "--exclude-profile",
        "--intensity",
        "--format",
        "--output",
        "--fail-on",
        "--min-confidence",
        "--header",
        "--token",
        "--max-requests",
        "--rate-limit",
        "--allow-destructive",
        "--llm-provider",
        "--no-llm",
        "--json-output",
        "--quiet",
        "--no-github-summary",
        "--demo",
    ):
        assert flag in out, flag
    assert "--host" in cli("serve", "--help").stdout
    doctor_help = cli("doctor", "--help").stdout
    assert "--no-network" in doctor_help and "--json" in doctor_help


def _failing_app(exc: BaseException) -> typer.Typer:
    """A throwaway app whose only command raises ``exc`` through the shared handler."""
    test_app = typer.Typer()

    @test_app.callback()
    def _root(
        ctx: typer.Context, verbose: int = typer.Option(0, "-v", count=True)
    ) -> None:
        from chaos_kitten.cli.state import CliState

        ctx.obj = CliState.create(verbosity=verbose, no_color=True)

    @test_app.command()
    @handle_errors
    def boom(ctx: typer.Context) -> None:
        raise exc

    return test_app


def _invoke(test_app: typer.Typer, *args: str) -> Result:
    from typer.testing import CliRunner

    return CliRunner().invoke(test_app, list(args), catch_exceptions=False)


def test_error_handler_maps_config_errors_to_2() -> None:
    result = _invoke(
        _failing_app(ConfigError("bad [red]value[/red]", hint="fix it")), "boom"
    )
    assert result.exit_code == 2
    assert "bad [red]value[/red]" in result.stderr
    assert "fix it" in result.stderr
    assert result.stdout == ""


def test_error_handler_maps_unexpected_errors_to_3_without_traceback() -> None:
    result = _invoke(_failing_app(RuntimeError("kaboom")), "boom")
    assert result.exit_code == 3
    assert "kaboom" in result.stderr
    assert "Traceback" not in result.stderr


def test_error_handler_shows_traceback_with_verbose() -> None:
    result = _invoke(_failing_app(RuntimeError("kaboom")), "-v", "boom")
    assert result.exit_code == 3
    assert "Traceback" in result.stderr


def test_error_handler_maps_interrupt_to_130() -> None:
    result = _invoke(_failing_app(KeyboardInterrupt()), "boom")
    assert result.exit_code == 130


def test_log_level_environment_variable_is_honoured(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    import logging

    monkeypatch.setenv("CHAOS_KITTEN_LOG_LEVEL", "debug")
    assert cli("version").exit_code == 0
    assert logging.getLogger("chaos_kitten").level == logging.DEBUG
    assert cli("-v", "version").exit_code == 0
    assert logging.getLogger("chaos_kitten").level == logging.INFO


@pytest.mark.parametrize("module", ["chaos_kitten", "chaos_kitten.cli"])
def test_python_dash_m_entry_point(tmp_path: Path, module: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CHAOS_KITTEN_")}
    env["CHAOS_KITTEN_HOME"] = str(tmp_path / "home")
    completed = subprocess.run(
        [sys.executable, "-m", module, "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip().startswith(f"chaos-kitten {__version__}")


def test_app_is_exported() -> None:
    from chaos_kitten.cli import main

    assert callable(main)
    assert isinstance(app, typer.Typer)
