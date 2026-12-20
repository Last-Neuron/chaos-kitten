"""``chaos_kitten.server.run``: bind checks, uvicorn configuration, a real local server."""

from __future__ import annotations

import json
import logging
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from chaos_kitten.exceptions import ConfigError
from chaos_kitten.server import run
from chaos_kitten.server.healthcheck import main as healthcheck_main
from chaos_kitten.server.runner import (
    TokenRedactingFilter,
    _open_when_started,
    dashboard_url,
    install_log_filters,
    mask_query_token,
    write_launcher,
)
from chaos_kitten.server.settings import ServerSettings
from tests.server.conftest import TOKEN


class FakeServer:
    """Stands in for ``uvicorn.Server``: records the config, serves nothing."""

    instances: list[FakeServer] = []

    def __init__(self, config: uvicorn.Config) -> None:
        self.config = config
        self.started = False
        self.should_exit = False
        self.ran = False
        FakeServer.instances.append(self)

    def run(self) -> None:
        self.ran = True


@pytest.fixture
def fake_server(monkeypatch: pytest.MonkeyPatch) -> type[FakeServer]:
    FakeServer.instances = []
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    return FakeServer


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


# ----------------------------------------------------------- bind checks


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "kitten.example"])
def test_non_loopback_without_token_is_refused(
    fake_server: type[FakeServer], host: str, tmp_path: Path
) -> None:
    with pytest.raises(ConfigError) as info:
        run(host=host, data_dir=tmp_path)
    assert info.value.hint and "CHAOS_KITTEN_SERVER_TOKEN" in info.value.hint
    assert fake_server.instances == []  # refused before uvicorn was involved


def test_non_loopback_with_token_argument(
    fake_server: type[FakeServer], tmp_path: Path
) -> None:
    run(host="0.0.0.0", port=9001, token=TOKEN, data_dir=tmp_path)
    (server,) = fake_server.instances
    assert server.ran
    assert server.config.host == "0.0.0.0" and server.config.port == 9001


def test_token_from_the_environment(
    fake_server: type[FakeServer], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHAOS_KITTEN_SERVER_TOKEN", TOKEN)
    run(host="0.0.0.0", data_dir=tmp_path)
    assert fake_server.instances[0].ran


def test_blank_env_token_does_not_count(
    fake_server: type[FakeServer], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHAOS_KITTEN_SERVER_TOKEN", "   ")
    with pytest.raises(ConfigError):
        run(host="0.0.0.0", data_dir=tmp_path)


def test_uvicorn_configuration(fake_server: type[FakeServer], tmp_path: Path) -> None:
    run(port=8999, data_dir=tmp_path, log_level="WARNING")
    config = fake_server.instances[0].config
    assert config.host == "127.0.0.1" and config.port == 8999
    assert config.proxy_headers is False
    assert config.server_header is False
    assert config.lifespan == "on"
    assert config.log_level == "warning"


def test_invalid_log_level(fake_server: type[FakeServer], tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="log level"):
        run(data_dir=tmp_path, log_level="loud")
    assert fake_server.instances == []


def test_run_prints_nothing(
    fake_server: type[FakeServer], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(data_dir=tmp_path)
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_open_browser_thread(
    fake_server: type[FakeServer], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    run(port=8998, data_dir=tmp_path, open_browser=True)
    server = fake_server.instances[0]
    server.started = True
    deadline = time.monotonic() + 5
    while not opened and time.monotonic() < deadline:
        time.sleep(0.02)
    assert opened == ["http://127.0.0.1:8998/"]


def test_dashboard_url_puts_the_token_in_the_fragment() -> None:
    assert dashboard_url(ServerSettings(port=8484)) == "http://127.0.0.1:8484/"
    settings = ServerSettings(host="0.0.0.0", port=9000, token=TOKEN)
    assert dashboard_url(settings) == f"http://127.0.0.1:9000/#token={TOKEN}"
    odd = ServerSettings(port=1, token="a/b+c=d")
    assert dashboard_url(odd) == "http://127.0.0.1:1/#token=a%2Fb%2Bc%3Dd"


def test_write_launcher_is_private_and_escaped(tmp_path: Path) -> None:
    url = 'http://127.0.0.1:8484/#token=x"><script>alert(1)</script>'
    launcher = write_launcher(url, directory=tmp_path)
    assert launcher.parent.parent == tmp_path
    if sys.platform != "win32":  # Windows has no POSIX permission bits
        assert launcher.stat().st_mode & 0o777 == 0o600
        assert launcher.parent.stat().st_mode & 0o777 == 0o700
    page = launcher.read_text(encoding="utf-8")
    assert "alert(1)" in page  # the URL is there, but never as markup
    assert "<script>alert" not in page
    assert page.count("<script>") == 1 and page.count("</script>") == 1
    assert 'name="referrer" content="no-referrer"' in page
    assert "location.replace(" in page


def test_open_browser_with_a_token_never_puts_it_on_a_command_line(
    fake_server: type[FakeServer], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    monkeypatch.setattr(
        "chaos_kitten.server.runner.write_launcher",
        lambda url: write_launcher(url, directory=tmp_path),
    )
    run(port=8997, data_dir=tmp_path / "data", token=TOKEN, open_browser=True)
    server = fake_server.instances[0]
    server.started = True
    deadline = time.monotonic() + 5
    while not opened and time.monotonic() < deadline:
        time.sleep(0.02)
    (target,) = opened
    assert target.startswith("file://") and TOKEN not in target
    # The launcher redirected to the token URL and was removed when run() returned.
    assert not list(tmp_path.glob("chaos-kitten-open-*"))


def test_open_when_started_gives_up_when_the_server_exits() -> None:
    class Stub:
        started = False
        should_exit = True

    opened: list[str] = []
    _open_when_started(Stub(), "http://x/", opened.append)
    assert opened == []


def test_open_when_started_survives_a_missing_browser() -> None:
    class Stub:
        started = True

    def boom(_url: str) -> None:
        raise RuntimeError("no display")

    _open_when_started(Stub(), "http://x/", boom)


# ------------------------------------------------------------ log masking


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (
            "GET /api/v1/scans/x/events?token=abc123 HTTP/1.1",
            "GET /api/v1/scans/x/events?token=*** HTTP/1.1",
        ),
        ("/e?after=3&token=abc&x=1", "/e?after=3&token=***&x=1"),
        ("/e?TOKEN=abc", "/e?TOKEN=***"),
        ("/e?mytoken=abc", "/e?mytoken=abc"),
        # percent-encoded names are decoded before comparing
        ("/e?%74oken=abc HTTP/1.1", "/e?%74oken=*** HTTP/1.1"),
        ("/e?x=1&tok%65n=abc&y=2", "/e?x=1&tok%65n=***&y=2"),
        ("/e?%54OKEN=abc", "/e?%54OKEN=***"),
        ("/e?tokens=abc", "/e?tokens=abc"),
        ("no query", "no query"),
    ],
)
def test_mask_query_token(text: str, masked: str) -> None:
    assert mask_query_token(text) == masked


def test_token_filter_masks_uvicorn_access_records() -> None:
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", "/api/v1/scans/a/events?token=s3cret", "1.1", 200),
        None,
    )
    assert TokenRedactingFilter().filter(record)
    assert "s3cret" not in record.getMessage()
    plain = logging.LogRecord(
        "uvicorn.error", logging.INFO, __file__, 1, "GET /x?token=s3cret", None, None
    )
    TokenRedactingFilter().filter(plain)
    assert "s3cret" not in plain.getMessage()


def test_install_log_filters_is_idempotent() -> None:
    install_log_filters()
    install_log_filters()
    log = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, TokenRedactingFilter) for f in log.filters) == 1


# -------------------------------------------------------- a real server


class RecordingServer(uvicorn.Server):
    instances: list[RecordingServer] = []

    def __init__(self, config: uvicorn.Config) -> None:
        super().__init__(config)
        RecordingServer.instances.append(self)


@pytest.fixture
def live_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Iterator[tuple[int, Path, dict[str, Any]]]:
    """``run()`` in a thread on a free loopback port; stopped afterwards."""
    RecordingServer.instances = []
    monkeypatch.setattr(uvicorn, "Server", RecordingServer)
    port = _free_port()
    data_dir = tmp_path / "data"
    errors: list[BaseException] = []
    options: dict[str, Any] = {"token": None, "log_level": "warning"}

    def start(**kwargs: Any) -> None:
        options.update(kwargs)

        def target() -> None:
            try:
                run(
                    port=port,
                    data_dir=data_dir,
                    log_level=options["log_level"],
                    token=options["token"],
                )
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        thread = threading.Thread(target=target, daemon=True)
        options["thread"] = thread
        thread.start()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if RecordingServer.instances and RecordingServer.instances[0].started:
                return
            if errors:
                raise errors[0]
            time.sleep(0.02)
        raise AssertionError("the server did not start")  # pragma: no cover

    options["start"] = start
    yield port, data_dir, options
    for server in RecordingServer.instances:
        server.should_exit = True
    thread = options.get("thread")
    if thread is not None:
        thread.join(15)
        assert not thread.is_alive()
    assert not errors


def _get(url: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with opener.open(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_real_server_serves_the_api(
    live_server: tuple[int, Path, dict[str, Any]],
) -> None:
    port, data_dir, options = live_server
    options["start"]()
    base = f"http://127.0.0.1:{port}"
    status, body = _get(f"{base}/api/v1/health")
    assert status == 200 and json.loads(body)["status"] == "ok"
    status, body = _get(f"{base}/api/v1/scans")
    assert status == 200 and json.loads(body) == {"items": [], "total": 0}
    assert data_dir.is_dir()  # created by the lifespan handler
    assert healthcheck_main(["chaos-kitten", "serve", "--port", str(port)], env={}) == 0
    status, _ = _get(f"{base}/")
    assert status == 200


def test_real_server_with_token(
    live_server: tuple[int, Path, dict[str, Any]],
) -> None:
    port, _data_dir, options = live_server
    options["start"](token=TOKEN)
    base = f"http://127.0.0.1:{port}"
    assert _get(f"{base}/api/v1/scans")[0] == 401
    assert _get(f"{base}/api/v1/scans", {"Authorization": f"Bearer {TOKEN}"})[0] == 200
    assert _get(f"{base}/api/v1/health")[0] == 200
    env = {"CHAOS_KITTEN_PORT": str(port)}
    assert healthcheck_main(["serve"], env=env) == 0


def test_real_server_masks_the_query_token_in_access_logs(
    live_server: tuple[int, Path, dict[str, Any]],
) -> None:
    port, _data_dir, options = live_server
    options["start"](token=TOKEN, log_level="info")
    records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = Capture()
    access = logging.getLogger("uvicorn.access")
    access.addHandler(handler)
    try:
        url = f"http://127.0.0.1:{port}/api/v1/scans/unknown/events?token={TOKEN}"
        assert _get(url)[0] == 404
        deadline = time.monotonic() + 5
        while not records and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        access.removeHandler(handler)
    assert records
    assert all(TOKEN not in line for line in records)
    assert any("token=***" in line for line in records)
