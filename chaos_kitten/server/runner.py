"""``chaos_kitten.server.run``: serve the dashboard with uvicorn (blocking).

The function prints nothing (the CLI prints the URL and hints); uvicorn logs
through :mod:`logging`. ``?token=`` values (the deprecated query-string token
of the event stream) are masked in uvicorn's access log.

With ``open_browser`` and a token, the browser is sent to
``http://host:port/#token=<token>``: the dashboard reads the token from the
URL *fragment*, which browsers never send to the server (so it never shows up
in access logs or proxies). The URL is not passed on the browser's command
line either (where other local users could read it in the process list): a
private redirect file is opened instead, as Jupyter does.
"""

from __future__ import annotations

import html
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, unquote_plus

from pydantic import SecretStr

from chaos_kitten.server.settings import TOKEN_ENV, ServerSettings

logger = logging.getLogger(__name__)

#: ``?name=value`` / ``&name=value`` in a logged request line.
_QUERY_PARAM: Final = re.compile(r"([?&])([^=&?#\s\"]{1,256})=([^&\s\"]*)")
_LOG_LEVELS: Final = frozenset(
    {"critical", "error", "warning", "info", "debug", "trace"}
)


def mask_query_token(text: str) -> str:
    """Replace the value of ``token`` query parameters in ``text`` with ``***``.

    The parameter name is compared case-insensitively *after*
    percent-decoding, so ``?%74oken=<value>`` is masked too (the server only
    accepts the literal ``token`` name, but a log must not keep the value of
    any spelling).
    """
    if "=" not in text:
        return text
    return _QUERY_PARAM.sub(_mask_token_param, text)


def _mask_token_param(match: re.Match[str]) -> str:
    if unquote_plus(match.group(2)).strip().lower() != "token":
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}=***"


class TokenRedactingFilter(logging.Filter):
    """Masks ``?token=`` in log records (uvicorn's access log prints full request paths)."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(
                mask_query_token(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        if isinstance(record.msg, str) and "=" in record.msg:
            record.msg = mask_query_token(record.msg)
        return True


def install_log_filters() -> None:
    """Attach :class:`TokenRedactingFilter` to uvicorn's loggers (idempotent)."""
    for name in ("uvicorn.access", "uvicorn.error", "uvicorn"):
        log = logging.getLogger(name)
        if not any(isinstance(f, TokenRedactingFilter) for f in log.filters):
            log.addFilter(TokenRedactingFilter())


def dashboard_url(settings: ServerSettings, port: int | None = None) -> str:
    """The dashboard URL for a browser, with the token in the fragment when one is set.

    ``#token=…`` is read (and then removed from the address bar) by the
    dashboard; the fragment is never part of an HTTP request.
    """
    url = settings.public_url(port)
    token = settings.token_value
    if token is None:
        return url
    return f"{url}#token={quote(token, safe='')}"


def write_launcher(url: str, directory: Path | None = None) -> Path:
    """Write a private HTML file that redirects the browser to ``url``.

    The file lives in a fresh ``0700`` directory (``directory`` for tests) and
    is created ``0600``, so only the current user can read the token in it.
    Remove its parent directory when the server stops.
    """
    folder = Path(tempfile.mkdtemp(prefix="chaos-kitten-open-", dir=directory))
    target = folder / "open-dashboard.html"
    escaped = html.escape(url, quote=True)
    # JSON for the <script>, with the characters that could close the element escaped.
    script_url = (
        json.dumps(url)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    page = (
        '<!doctype html>\n<html><head><meta charset="utf-8">'
        '<meta name="referrer" content="no-referrer">'
        f'<meta http-equiv="refresh" content="0;url={escaped}">'
        "<title>Opening the Chaos Kitten dashboard</title></head><body>"
        f"<script>location.replace({script_url});</script>"
        f'<p>Opening <a href="{escaped}">the Chaos Kitten dashboard</a>…</p>'
        "</body></html>\n"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(page)
    return target


def _open_when_started(server: Any, url: str, opener: Callable[[str], Any]) -> None:
    """Open ``url`` once ``server.started`` (polled for up to 30 s)."""
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if getattr(server, "started", False):
            try:
                opener(url)
            except Exception as exc:  # no browser available: not an error
                logger.info("could not open a browser: %s", exc)
            return
        if getattr(server, "should_exit", False):
            return
        time.sleep(0.1)


def run(
    host: str = "127.0.0.1",
    port: int = 8484,
    *,
    token: str | None = None,
    data_dir: Path | None = None,
    open_browser: bool = False,
    max_concurrent_scans: int = 2,
    log_level: str = "info",
    settings: ServerSettings | None = None,
) -> None:
    """Serve the dashboard and API until interrupted (blocking).

    Args:
        host: interface to bind; non-loopback addresses require a token.
        port: TCP port.
        token: API token; defaults to ``$CHAOS_KITTEN_SERVER_TOKEN``.
        data_dir: scan history location.
        open_browser: open the dashboard in the default browser once listening.
        max_concurrent_scans: scans run in parallel (more are queued).
        log_level: uvicorn log level.
        settings: full settings (overrides the individual arguments).

    Raises:
        ConfigError: non-loopback ``host`` without a token, or invalid
            ``scan_defaults``.
        ValueError: invalid ``log_level``.
    """
    import uvicorn

    from chaos_kitten.server.app import create_app

    if settings is None:
        if token is None:
            token = os.environ.get(TOKEN_ENV) or None
        settings = ServerSettings(
            host=host,
            port=port,
            token=SecretStr(token) if token else None,
            data_dir=data_dir,
            max_concurrent_scans=max_concurrent_scans,
        )
    settings.check_bind()
    level = log_level.strip().lower()
    if level not in _LOG_LEVELS:
        raise ValueError(f"unknown log level {log_level!r}")
    app = create_app(settings)
    config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        log_level=level,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=max(1, int(settings.shutdown_timeout)),
        lifespan="on",
    )
    install_log_filters()  # after uvicorn.Config, which (re)configures logging
    server = uvicorn.Server(config)
    launcher: Path | None = None
    if open_browser:
        target = dashboard_url(settings)
        if settings.token is not None:
            try:
                launcher = write_launcher(target)
                target = launcher.as_uri()
            except OSError as exc:  # never put the token on a command line
                logger.info("not opening a browser: %s", exc)
                target = ""
        if target:
            threading.Thread(
                target=_open_when_started,
                args=(server, target, webbrowser.open),
                name="chaos-kitten-open-browser",
                daemon=True,
            ).start()
    try:
        server.run()
    finally:
        if launcher is not None:
            shutil.rmtree(launcher.parent, ignore_errors=True)


__all__ = [
    "TokenRedactingFilter",
    "dashboard_url",
    "install_log_filters",
    "mask_query_token",
    "run",
    "write_launcher",
]
