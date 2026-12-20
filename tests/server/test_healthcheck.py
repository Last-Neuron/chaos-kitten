"""The Docker health check (stdlib only) against a local HTTP server."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.server.healthcheck import (
    health_url,
    is_serving,
    main,
    probe,
    read_cmdline,
)


class _Handler(BaseHTTPRequestHandler):
    status = 200
    body: bytes = b'{"status": "ok", "version": "1.0.0"}'
    seen: list[dict[str, str]] = []

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append({"path": self.path, **dict(self.headers.items())})
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[tuple[ThreadingHTTPServer, type[_Handler]]]:
    handler = type("Handler", (_Handler,), {"seen": []})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, handler
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


def _port(httpd: ThreadingHTTPServer) -> int:
    port: int = httpd.server_address[1]
    return port


# --------------------------------------------------------------- parsing


def test_read_cmdline(tmp_path: Path) -> None:
    path = tmp_path / "cmdline"
    path.write_bytes(
        b"/usr/bin/python\0/usr/local/bin/chaos-kitten\0serve\0--port\0900\0"
    )
    assert read_cmdline(path) == [
        "/usr/bin/python",
        "/usr/local/bin/chaos-kitten",
        "serve",
        "--port",
        "900",
    ]
    assert read_cmdline(tmp_path / "missing") is None


@pytest.mark.parametrize(
    ("argv", "serving"),
    [
        (["chaos-kitten", "serve"], True),
        (["chaos-kitten", "serve", "--host", "0.0.0.0"], True),
        (["chaos-kitten", "scan", "--target", "http://x"], False),
        (["chaos-kitten", "--help"], False),
        (["chaos-kitten", "report", "server.json"], False),
    ],
)
def test_is_serving(argv: list[str], serving: bool) -> None:
    assert is_serving(argv) is serving


@pytest.mark.parametrize(
    ("argv", "env", "url"),
    [
        (["serve"], {}, "http://127.0.0.1:8484/api/v1/health"),
        (
            ["serve"],
            {"CHAOS_KITTEN_PORT": "9000"},
            "http://127.0.0.1:9000/api/v1/health",
        ),
        (
            ["serve", "--port", "9100"],
            {"CHAOS_KITTEN_PORT": "9000"},
            "http://127.0.0.1:9100/api/v1/health",
        ),
        (["serve", "--port=9200"], {}, "http://127.0.0.1:9200/api/v1/health"),
        (["serve", "--host", "0.0.0.0"], {}, "http://127.0.0.1:8484/api/v1/health"),
        (["serve", "--host", "::"], {}, "http://127.0.0.1:8484/api/v1/health"),
        (["serve", "--host", "::1"], {}, "http://[::1]:8484/api/v1/health"),
        (["serve", "--host", "10.0.0.5"], {}, "http://10.0.0.5:8484/api/v1/health"),
        (["serve", "--port", "nope"], {}, "http://127.0.0.1:8484/api/v1/health"),
        (["serve", "--port", "70000"], {}, "http://127.0.0.1:8484/api/v1/health"),
        (["serve"], {"CHAOS_KITTEN_PORT": " "}, "http://127.0.0.1:8484/api/v1/health"),
    ],
)
def test_health_url(argv: list[str], env: dict[str, str], url: str) -> None:
    assert health_url(argv, env) == url


# --------------------------------------------------------------- probing


def test_one_shot_containers_are_always_healthy() -> None:
    assert main(["chaos-kitten", "scan", "-t", "http://x"], env={}) == 0


def test_healthy_server(server: tuple[ThreadingHTTPServer, type[_Handler]]) -> None:
    httpd, handler = server
    env = {"CHAOS_KITTEN_PORT": str(_port(httpd))}
    assert main(["chaos-kitten", "serve"], env=env) == 0
    assert handler.seen[0]["path"] == "/api/v1/health"
    assert "Authorization" not in handler.seen[0]


def test_token_is_sent_when_configured(
    server: tuple[ThreadingHTTPServer, type[_Handler]],
) -> None:
    httpd, handler = server
    env = {
        "CHAOS_KITTEN_PORT": str(_port(httpd)),
        "CHAOS_KITTEN_SERVER_TOKEN": "health-token",
    }
    assert main(["serve"], env=env) == 0
    assert handler.seen[0]["Authorization"] == "Bearer health-token"


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (500, b'{"status": "ok"}'),
        (200, b'{"status": "degraded"}'),
        (200, b"not json"),
        (200, b'["ok"]'),
        (404, b"{}"),
    ],
)
def test_unhealthy_answers(
    server: tuple[ThreadingHTTPServer, type[_Handler]], status: int, body: bytes
) -> None:
    httpd, handler = server
    handler.status = status
    handler.body = body
    assert main(["serve", "--port", str(_port(httpd))], env={}) == 1


def test_nothing_listening_is_unhealthy() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert probe(f"http://127.0.0.1:{port}/api/v1/health", timeout=0.5) is False
    assert main(["serve", "--port", str(port)], env={}) == 1


def test_unreadable_cmdline_probes_the_server(
    server: tuple[ThreadingHTTPServer, type[_Handler]], tmp_path: Path
) -> None:
    httpd, _handler = server
    env = {"CHAOS_KITTEN_PORT": str(_port(httpd))}
    assert main(env=env, cmdline_path=tmp_path / "missing") == 0


def test_proxies_are_ignored(
    server: tuple[ThreadingHTTPServer, type[_Handler]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    httpd, _handler = server
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    assert probe(f"http://127.0.0.1:{_port(httpd)}/api/v1/health") is True


def test_module_only_uses_the_standard_library() -> None:
    code = (
        "import sys; import chaos_kitten.server.healthcheck as h; "
        "bad = [m for m in ('fastapi', 'starlette', 'uvicorn', 'httpx', 'pydantic') "
        "if m in sys.modules]; print(','.join(bad))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert result.stdout.strip() == ""


def test_runs_as_a_module(server: tuple[ThreadingHTTPServer, type[_Handler]]) -> None:
    httpd, _handler = server
    env = {"CHAOS_KITTEN_PORT": str(_port(httpd)), "PATH": os.defpath}
    if sys.platform == "win32":  # the interpreter cannot start without SYSTEMROOT
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    result = subprocess.run(
        [sys.executable, "-m", "chaos_kitten.server.healthcheck"],
        capture_output=True,
        timeout=60,
        env=env,
        check=False,
    )
    # PID 1 of the test machine is not "serve" (or is unreadable → probe → healthy)
    assert result.returncode == 0, result.stderr
    assert result.stdout == b""
