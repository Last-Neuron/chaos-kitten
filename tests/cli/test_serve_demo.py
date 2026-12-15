"""``chaos-kitten serve`` and ``chaos-kitten demo`` (servers replaced by fakes).

Startup failures (port in use, bind errors) are environment problems the user
fixes with ``--port``: they exit ``2`` like other configuration errors.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli.commands import demo as demo_mod
from chaos_kitten.cli.commands import serve as serve_mod

Cli = Callable[..., Result]


# ------------------------------------------------------------------ helpers


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("127.8.9.10", True),
        ("localhost", True),
        ("::1", True),
        ("[::1]", True),
        ("0.0.0.0", False),
        ("::", False),
        ("192.168.1.10", False),
        ("example.com", False),
    ],
)
def test_is_loopback_host(host: str, expected: bool) -> None:
    assert demo_mod.is_loopback_host(host) is expected


@pytest.mark.parametrize(
    ("host", "port", "url"),
    [
        ("0.0.0.0", 8484, "http://127.0.0.1:8484"),
        ("::", 9000, "http://[::1]:9000"),
        ("::1", 1, "http://[::1]:1"),
        ("10.0.0.5", 80, "http://10.0.0.5:80"),
    ],
)
def test_display_url(host: str, port: int, url: str) -> None:
    assert serve_mod.display_url(host, port) == url


def test_supported_filters_unknown_kwargs() -> None:
    def run(host: str, port: int, *, token: str | None = None) -> None:
        return None

    assert serve_mod._supported(run, {"token": "t", "extra": 1}) == {"token": "t"}

    def run_any(host: str, port: int, **kwargs: Any) -> None:
        return None

    assert serve_mod._supported(run_any, {"extra": 1}) == {"extra": 1}


# ------------------------------------------------------------------ serve


class FakeServer:
    def __init__(self, exc: BaseException | None = None) -> None:
        self.calls: list[tuple[str, int, dict[str, Any]]] = []
        self.exc = exc

    def __call__(
        self,
        host: str = "127.0.0.1",
        port: int = 8484,
        *,
        token: str | None = None,
        data_dir: Any = None,
        open_browser: bool = False,
        max_concurrent_scans: int = 2,
        log_level: str = "warning",
    ) -> None:
        self.calls.append(
            (
                host,
                port,
                {
                    "token": token,
                    "data_dir": data_dir,
                    "open_browser": open_browser,
                    "max_concurrent_scans": max_concurrent_scans,
                    "log_level": log_level,
                },
            )
        )
        if self.exc is not None:
            raise self.exc


@pytest.fixture()
def fake_server(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeServer]:
    def install(exc: BaseException | None = None) -> FakeServer:
        server = FakeServer(exc)
        monkeypatch.setattr(serve_mod, "_server_run", lambda: server)
        return server

    return install


def test_serve_defaults(cli: Cli, fake_server: Callable[..., FakeServer]) -> None:
    server = fake_server()
    result = cli("serve")
    assert result.exit_code == 0, result.output
    host, port, kwargs = server.calls[0]
    assert (host, port) == ("127.0.0.1", 8484)
    # A random token protects the API by default (see test_serve_token.py).
    assert isinstance(kwargs["token"], str) and len(kwargs["token"]) >= 32
    assert kwargs["open_browser"] is False
    assert kwargs["log_level"] == "warning"
    assert f"http://127.0.0.1:8484/#token={kwargs['token']}" in result.stderr
    assert "Server stopped" in result.stderr


def test_serve_options_are_passed(
    cli: Cli, fake_server: Callable[..., FakeServer], tmp_path: Any
) -> None:
    server = fake_server()
    result = cli(
        "-v",
        "serve",
        "--host",
        "0.0.0.0",
        "--port",
        "9999",
        "--data-dir",
        str(tmp_path / "data"),
        "--open",
        "--max-concurrent-scans",
        "4",
        env={"CHAOS_KITTEN_SERVER_TOKEN": "x" * 32},
    )
    assert result.exit_code == 0, result.output
    host, port, kwargs = server.calls[0]
    assert (host, port) == ("0.0.0.0", 9999)
    assert kwargs["token"] == "x" * 32
    assert kwargs["open_browser"] is True and kwargs["max_concurrent_scans"] == 4
    assert str(kwargs["data_dir"]).endswith("data")
    assert kwargs["log_level"] == "info"
    assert "x" * 32 not in result.output  # the token is never echoed
    assert "TLS" in result.stderr


def test_serve_refuses_public_host_without_token(
    cli: Cli, fake_server: Callable[..., FakeServer]
) -> None:
    server = fake_server()
    result = cli("serve", "--host", "0.0.0.0", "--no-token")
    assert result.exit_code == 2
    assert "only allowed on a loopback address" in result.stderr
    assert server.calls == []


def test_serve_rejects_blank_token(
    cli: Cli, fake_server: Callable[..., FakeServer]
) -> None:
    fake_server()
    result = cli("serve", "--token", "   ")
    assert result.exit_code == 2


def test_serve_warns_about_short_token(
    cli: Cli, fake_server: Callable[..., FakeServer]
) -> None:
    fake_server()
    result = cli("serve", "--token", "short")
    assert result.exit_code == 0
    assert "token is short" in result.stderr


@pytest.mark.parametrize(
    ("exc", "code", "text"),
    [
        (OSError(98, "Address already in use"), 2, "Address already in use"),
        (SystemExit(1), 2, "could not start"),
        (SystemExit(0), 0, "Server stopped"),
        (KeyboardInterrupt(), 0, "Server stopped"),
        (ValueError("bad port"), 2, "bad port"),
    ],
)
def test_serve_failures(
    cli: Cli,
    fake_server: Callable[..., FakeServer],
    exc: BaseException,
    code: int,
    text: str,
) -> None:
    fake_server(exc)
    result = cli("serve")
    assert result.exit_code == code, result.output
    assert text in result.stderr


def test_serve_port_range(cli: Cli, fake_server: Callable[..., FakeServer]) -> None:
    fake_server()
    assert cli("serve", "--port", "0").exit_code == 2
    assert cli("serve", "--port", "70000").exit_code == 2


# ------------------------------------------------------------------ demo


class FakeLab:
    def __init__(self, exc: BaseException | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.exc = exc

    def __call__(
        self,
        host: str,
        port: int,
        *,
        allow_remote: bool = False,
        data_dir: Any = None,
        announce: Callable[[str], None] | None = None,
    ) -> None:
        self.calls.append({"host": host, "port": port, "allow_remote": allow_remote})
        if announce is not None:
            announce(f"Lab listening on http://{host}:{port}")
        if self.exc is not None:
            raise self.exc


@pytest.fixture()
def fake_lab(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeLab]:
    pytest.importorskip("flask")
    import chaos_kitten.demo as demo_pkg

    def install(exc: BaseException | None = None) -> FakeLab:
        lab = FakeLab(exc)
        monkeypatch.setattr(demo_pkg, "run_lab", lab)
        monkeypatch.setattr(demo_mod, "port_in_use", lambda host, port: False)
        return lab

    return install


def test_demo_runs_on_loopback(cli: Cli, fake_lab: Callable[..., FakeLab]) -> None:
    lab = fake_lab()
    result = cli("demo")
    assert result.exit_code == 0, result.output
    assert lab.calls == [{"host": "127.0.0.1", "port": 5000, "allow_remote": False}]
    assert "chaos-kitten scan --demo" in result.stderr
    assert "--target" not in result.stderr
    assert "Lab stopped" in result.stderr


def test_demo_custom_port_hint(cli: Cli, fake_lab: Callable[..., FakeLab]) -> None:
    fake_lab()
    result = cli("demo", "--port", "5055")
    assert result.exit_code == 0
    assert "chaos-kitten scan --demo --target http://127.0.0.1:5055" in result.stderr


def test_demo_refuses_public_host(cli: Cli, fake_lab: Callable[..., FakeLab]) -> None:
    lab = fake_lab()
    result = cli("demo", "--host", "0.0.0.0")
    assert result.exit_code == 2
    assert "refusing to expose" in result.stderr
    assert lab.calls == []


def test_demo_unsafe_expose_warns(cli: Cli, fake_lab: Callable[..., FakeLab]) -> None:
    lab = fake_lab()
    result = cli("demo", "--host", "0.0.0.0", "--unsafe-expose")
    assert result.exit_code == 0
    assert lab.calls[0]["allow_remote"] is True
    assert "DANGER" in result.stderr


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (SystemExit(0), 0),
        (SystemExit(1), 2),
        (KeyboardInterrupt(), 0),
        (OSError(98, "Address already in use"), 2),
        (ValueError("refusing"), 2),
    ],
)
def test_demo_failures(
    cli: Cli, fake_lab: Callable[..., FakeLab], exc: BaseException, code: int
) -> None:
    fake_lab(exc)
    assert cli("demo").exit_code == code


def test_demo_port_in_use(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("flask")
    import chaos_kitten.demo as demo_pkg

    lab = FakeLab()
    monkeypatch.setattr(demo_pkg, "run_lab", lab)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        result = cli("demo", "--port", str(port))
    assert result.exit_code == 2
    assert "already in use" in result.stderr
    assert lab.calls == []


def test_port_in_use_detects_free_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert demo_mod.port_in_use("127.0.0.1", port) is False
