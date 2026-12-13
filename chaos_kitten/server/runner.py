"""``chaos_kitten.server.run``: serve the dashboard with uvicorn (blocking).

The function prints nothing (the CLI prints the URL and hints); uvicorn logs
through :mod:`logging`. ``?token=`` values (used by the event stream) are
masked in uvicorn's access log.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from pydantic import SecretStr

from chaos_kitten.server.settings import TOKEN_ENV, ServerSettings

logger = logging.getLogger(__name__)

_TOKEN_IN_QUERY: Final = re.compile(r"([?&]token=)[^&\s\"]*", re.IGNORECASE)
_LOG_LEVELS: Final = frozenset(
    {"critical", "error", "warning", "info", "debug", "trace"}
)


def mask_query_token(text: str) -> str:
    """Replace ``token=<value>`` query parameters in ``text`` with ``token=***``."""
    return _TOKEN_IN_QUERY.sub(r"\1***", text)


class TokenRedactingFilter(logging.Filter):
    """Masks ``?token=`` in log records (uvicorn's access log prints full request paths)."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(
                mask_query_token(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        if isinstance(record.msg, str) and "token=" in record.msg:
            record.msg = mask_query_token(record.msg)
        return True


def install_log_filters() -> None:
    """Attach :class:`TokenRedactingFilter` to uvicorn's loggers (idempotent)."""
    for name in ("uvicorn.access", "uvicorn.error", "uvicorn"):
        log = logging.getLogger(name)
        if not any(isinstance(f, TokenRedactingFilter) for f in log.filters):
            log.addFilter(TokenRedactingFilter())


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
    if open_browser:
        threading.Thread(
            target=_open_when_started,
            args=(server, settings.public_url(), webbrowser.open),
            name="chaos-kitten-open-browser",
            daemon=True,
        ).start()
    server.run()


__all__ = ["TokenRedactingFilter", "install_log_filters", "mask_query_token", "run"]
