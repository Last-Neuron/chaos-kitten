"""``chaos-kitten mcp`` command line and the ``doctor`` extra check."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

import chaos_kitten.mcp_server as mcp_package
from chaos_kitten.cli import app
from chaos_kitten.cli.commands import doctor as doctor_module
from chaos_kitten.mcp_server.settings import McpServerSettings

Cli = Callable[..., Result]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Own working directory and data dir; restore the logger the CLI reconfigures."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("CHAOS_KITTEN_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.delenv("CHAOS_KITTEN_LOG_LEVEL", raising=False)
    logger = logging.getLogger("chaos_kitten")
    saved = (logger.level, list(logger.handlers), logger.propagate)
    try:
        yield work
    finally:
        logger.setLevel(saved[0])
        logger.handlers[:] = saved[1]
        logger.propagate = saved[2]


@pytest.fixture
def cli() -> Cli:
    runner = CliRunner()

    def invoke(*args: str, input: str | None = None) -> Result:
        return runner.invoke(app, list(args), input=input, catch_exceptions=False)

    return invoke


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[McpServerSettings]:
    """Replace the stdio loop: records the settings the command would serve with."""
    pytest.importorskip("mcp.server.mcpserver", reason="needs the 'mcp' extra")
    from chaos_kitten.mcp_server import server as server_module

    seen: list[McpServerSettings] = []

    async def fake_run_stdio(settings: McpServerSettings, **_: Any) -> None:
        seen.append(settings)

    monkeypatch.setattr(server_module, "run_stdio", fake_run_stdio)
    return seen


def test_help_lists_the_human_only_controls(cli: Cli) -> None:
    result = cli("mcp", "--help")
    assert result.exit_code == 0
    for option in (
        "--allow-target",
        "--allow-destructive",
        "--max-requests",
        "--max-duration",
        "--max-concurrent-scans",
        "--data-dir",
        "--workspace",
        "--config",
    ):
        assert option in result.stdout
    assert "mcp" in cli("--help").stdout


def test_missing_extra_prints_the_install_hint(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_package, "REQUIRED_MODULES", ("chaos_kitten_no_such_sdk",))
    result = cli("mcp")
    assert result.exit_code == 2
    assert result.stdout == ""  # stdout belongs to the protocol
    assert "the MCP server requires an optional dependency" in result.stderr
    assert "pip install 'chaos-kitten[mcp]'" in result.stderr


def test_options_become_settings(
    cli: Cli, served: list[McpServerSettings], tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    result = cli(
        "mcp",
        "--allow-target",
        "staging.example.com",
        "--allow-target",
        "10.9.0.0/16",
        "--max-requests",
        "200",
        "--max-duration",
        "90",
        "--max-concurrent-scans",
        "3",
        "--data-dir",
        str(tmp_path / "scans"),
        "--workspace",
        str(project),
    )
    assert result.exit_code == 0, result.stderr
    assert result.stdout == ""
    (settings,) = served
    assert settings.allow_targets == ("staging.example.com", "10.9.0.0/16")
    assert settings.allow_destructive is False
    assert settings.max_requests == 200 and settings.max_duration == 90
    assert settings.max_concurrent_scans == 3
    assert settings.data_dir == tmp_path / "scans"
    assert settings.resolved_workspace() == project.resolve()
    assert "Chaos Kitten MCP server (stdio)" in result.stderr
    assert "staging.example.com" in result.stderr


def test_risky_options_are_announced(
    cli: Cli,
    served: list[McpServerSettings],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Path.home() on Windows
    monkeypatch.chdir(tmp_path)
    result = cli("mcp", "--allow-target", "*", "--allow-destructive")
    assert result.exit_code == 0, result.stderr
    assert served[0].allow_destructive is True
    assert "lets the agent scan ANY host" in result.stderr
    assert "--allow-destructive" in result.stderr
    assert "the workspace is" in result.stderr  # the home directory is too broad


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--allow-target", "ftp://x"], "only http(s) URLs"),
        (["--allow-target", "host:99999"], "invalid port"),
        (["--workspace", "/definitely/missing/dir"], "is not a directory"),
        (["--max-requests", "0"], "--max-requests"),
    ],
)
def test_invalid_options_are_usage_errors(
    cli: Cli, served: list[McpServerSettings], args: list[str], message: str
) -> None:
    result = cli("mcp", *args)
    assert result.exit_code == 2
    assert message in result.stderr
    assert served == []


def test_config_file_becomes_scan_defaults(
    cli: Cli,
    served: list[McpServerSettings],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CK_TEST_TOKEN", "from-the-environment")
    monkeypatch.delenv("CK_TEST_MISSING", raising=False)
    config = tmp_path / "chaos-kitten.yaml"
    config.write_text(
        "target:\n  base_url: https://prod.example.com\n"
        "  headers: {X-Env: '${CK_TEST_MISSING}'}\n"
        "auth:\n  identities:\n    default: {type: bearer, token: '${CK_TEST_TOKEN}'}\n"
        "executor:\n  rate_limit: 3\n"
    )
    result = cli("mcp", "--config", str(config))
    assert result.exit_code == 0, result.stderr
    defaults = served[0].scan_defaults
    assert defaults["auth"]["identities"]["default"]["token"] == "from-the-environment"
    assert defaults["executor"]["rate_limit"] == 3
    assert "only sent to the origin of target.base_url" in result.stderr
    assert "CK_TEST_MISSING" in result.stderr
    assert "from-the-environment" not in result.stderr + result.stdout


def test_config_credentials_without_base_url_warn(
    cli: Cli, served: list[McpServerSettings], tmp_path: Path
) -> None:
    config = tmp_path / "chaos-kitten.yaml"
    config.write_text(
        "auth:\n  identities:\n    default: {type: bearer, token: placeholder-token}\n"
    )
    result = cli("mcp", "--config", str(config))
    assert result.exit_code == 0, result.stderr
    assert "no target.base_url, so they are never sent" in result.stderr


def test_invalid_config_file(
    cli: Cli, served: list[McpServerSettings], tmp_path: Path
) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text("scan:\n  intensity: extreme\n")
    result = cli("mcp", "--config", str(config))
    assert result.exit_code == 2
    assert "--config" in result.stderr
    assert served == []


# ----------------------------------------------------------------- doctor


def _doctor_checks(cli: Cli) -> dict[str, dict[str, str]]:
    result = cli("doctor", "--json", "--no-network")
    assert result.exit_code == 0, result.stdout
    data = json.loads(result.stdout)
    return {f"{c['group']}:{c['name']}": c for c in data["checks"]}


def test_doctor_reports_the_mcp_extra(cli: Cli) -> None:
    pytest.importorskip("mcp.server.mcpserver", reason="needs the 'mcp' extra")
    check = _doctor_checks(cli)["extras:mcp"]
    assert check["status"] == "ok"
    assert check["detail"].startswith("mcp ")


def test_doctor_reports_a_missing_mcp_extra(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = doctor_module.import_version

    def fake(distribution: str, module: str) -> str:
        if module == "mcp.server.mcpserver":
            raise ImportError("No module named 'mcp'")
        return real(distribution, module)

    monkeypatch.setattr(doctor_module, "IMPORT_VERSION", fake)
    check = _doctor_checks(cli)["extras:mcp"]
    assert check["status"] == "info"
    assert "chaos-kitten[mcp]" in check["detail"]
    assert "chaos-kitten mcp" in check["detail"]
