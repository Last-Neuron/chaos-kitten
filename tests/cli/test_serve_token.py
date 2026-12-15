"""``chaos-kitten serve`` token handling: a random token by default, ``--no-token`` on loopback.

The dashboard link carries the token in the URL fragment (``#token=…``), which
browsers never send to the server; an operator-supplied token is never echoed.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli.commands import serve as serve_mod

Cli = Callable[..., Result]
SUPPLIED = "operator-supplied-token-0123456789"


class FakeRun:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, host: str, port: int, **kwargs: Any) -> None:
        self.calls.append({"host": host, "port": port, **kwargs})


@pytest.fixture()
def fake_run(monkeypatch: pytest.MonkeyPatch) -> FakeRun:
    run = FakeRun()
    monkeypatch.setattr(serve_mod, "_server_run", lambda: run)
    return run


def test_generate_token_is_random_and_url_safe() -> None:
    tokens = {serve_mod.generate_token() for _ in range(20)}
    assert len(tokens) == 20
    for token in tokens:
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)


def test_token_url_uses_the_fragment() -> None:
    assert serve_mod.token_url("http://127.0.0.1:8484", "abc") == (
        "http://127.0.0.1:8484/#token=abc"
    )
    assert (
        serve_mod.token_url("http://[::1]:1/", "a/b") == "http://[::1]:1/#token=a%2Fb"
    )


def test_default_generates_a_token_and_prints_the_fragment_link(
    cli: Cli, fake_run: FakeRun
) -> None:
    result = cli("serve")
    assert result.exit_code == 0, result.output
    token = fake_run.calls[0]["token"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    link = f"http://127.0.0.1:8484/#token={token}"
    assert link in result.stderr
    # Never in a query string, and the link is not broken across lines.
    assert "?token=" not in result.stderr
    assert any(link in line for line in result.stderr.splitlines())
    assert "random API token" in result.stderr
    assert result.stdout == ""


def test_each_run_gets_a_new_token(cli: Cli, fake_run: FakeRun) -> None:
    cli("serve")
    cli("serve")
    first, second = (call["token"] for call in fake_run.calls)
    assert first != second


def test_public_host_gets_a_generated_token(cli: Cli, fake_run: FakeRun) -> None:
    result = cli("serve", "--host", "0.0.0.0", "--port", "9000")
    assert result.exit_code == 0, result.output
    token = fake_run.calls[0]["token"]
    assert token and f"http://127.0.0.1:9000/#token={token}" in result.stderr
    assert "TLS" in result.stderr


def test_supplied_token_is_used_and_never_echoed(cli: Cli, fake_run: FakeRun) -> None:
    result = cli("serve", env={"CHAOS_KITTEN_SERVER_TOKEN": SUPPLIED})
    assert result.exit_code == 0, result.output
    assert fake_run.calls[0]["token"] == SUPPLIED
    assert SUPPLIED not in result.output
    assert "#token=<your token>" in result.stderr
    flag = cli("serve", "--token", SUPPLIED)
    assert flag.exit_code == 0 and SUPPLIED not in flag.output


def test_no_token_on_loopback_turns_auth_off(cli: Cli, fake_run: FakeRun) -> None:
    result = cli("serve", "--no-token")
    assert result.exit_code == 0, result.output
    assert fake_run.calls[0]["token"] is None
    assert "#token=" not in result.stderr
    assert "authentication is off" in result.stderr


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "kitten.example"])
def test_no_token_is_refused_beyond_loopback(
    cli: Cli, fake_run: FakeRun, host: str
) -> None:
    result = cli("serve", "--host", host, "--no-token")
    assert result.exit_code == 2
    assert "loopback" in result.stderr
    assert fake_run.calls == []


def test_no_token_conflicts_with_an_explicit_token(cli: Cli, fake_run: FakeRun) -> None:
    result = cli("serve", "--no-token", "--token", SUPPLIED)
    assert result.exit_code == 2
    assert "cannot be used together" in result.stderr
    assert fake_run.calls == []


def test_no_token_overrides_the_environment_with_a_warning(
    cli: Cli, fake_run: FakeRun
) -> None:
    result = cli("serve", "--no-token", env={"CHAOS_KITTEN_SERVER_TOKEN": SUPPLIED})
    assert result.exit_code == 0, result.output
    assert fake_run.calls[0]["token"] is None
    assert "ignoring $CHAOS_KITTEN_SERVER_TOKEN" in result.stderr
    assert SUPPLIED not in result.output


def test_empty_token_on_the_command_line_is_an_error(
    cli: Cli, fake_run: FakeRun
) -> None:
    result = cli("serve", "--token", "  ")
    assert result.exit_code == 2
    assert "--token is empty" in result.stderr
    assert fake_run.calls == []


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_environment_token_counts_as_unset(
    cli: Cli, fake_run: FakeRun, value: str
) -> None:
    """``-e CHAOS_KITTEN_SERVER_TOKEN=`` (or a compose default) keeps auth on."""
    result = cli("serve", "--host", "0.0.0.0", env={"CHAOS_KITTEN_SERVER_TOKEN": value})
    assert result.exit_code == 0, result.output
    token = fake_run.calls[0]["token"]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    assert f"#token={token}" in result.stderr
    if value:  # click already treats "" as unset; blanks get a warning
        assert "$CHAOS_KITTEN_SERVER_TOKEN is empty" in result.stderr
