"""Container health check: ``python -m chaos_kitten.server.healthcheck`` (Docker ``HEALTHCHECK``).

The image runs one-shot commands (``scan``, ``report`` …) as well as the
dashboard server, with the same ``HEALTHCHECK``. So:

* if PID 1's command line has no ``serve`` argument, the container is a
  one-shot run and is always healthy (exit 0);
* otherwise ``GET http://127.0.0.1:<port>/api/v1/health`` must answer
  ``200 {"status": "ok"}`` within 2 seconds (exit 0), else exit 1.

The port is the ``serve --port`` argument, else ``$CHAOS_KITTEN_PORT``, else
8484. Only the standard library is used (no FastAPI import, fast start).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

DEFAULT_PORT: Final = 8484
PORT_ENV: Final = "CHAOS_KITTEN_PORT"
TOKEN_ENV: Final = "CHAOS_KITTEN_SERVER_TOKEN"
HEALTH_PATH: Final = "/api/v1/health"
TIMEOUT: Final = 2.0
PID1_CMDLINE: Final = Path("/proc/1/cmdline")
_ANY_ADDRESS: Final = frozenset({"0.0.0.0", "::", "[::]", ""})


def read_cmdline(path: Path = PID1_CMDLINE) -> list[str] | None:
    """The NUL-separated argument list of a ``/proc/<pid>/cmdline`` file (``None`` if unreadable)."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def is_serving(argv: Sequence[str]) -> bool:
    """Whether a command line runs the dashboard server (``... serve ...``)."""
    return "serve" in argv


def _option(argv: Sequence[str], name: str) -> str | None:
    for i, arg in enumerate(argv):
        if arg == name and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
    return None


def health_url(argv: Sequence[str], env: Mapping[str, str]) -> str:
    """The health URL for the server started by ``argv``."""
    port_text = (
        _option(argv, "--port") or env.get(PORT_ENV, "").strip() or str(DEFAULT_PORT)
    )
    try:
        port = int(port_text)
    except ValueError:
        port = DEFAULT_PORT
    if not 0 < port < 65536:
        port = DEFAULT_PORT
    host = (_option(argv, "--host") or "127.0.0.1").strip()
    if host in _ANY_ADDRESS:
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{port}{HEALTH_PATH}"


def probe(url: str, *, timeout: float = TIMEOUT, token: str | None = None) -> bool:
    """``True`` when ``url`` answers ``200`` with ``{"status": "ok"}``."""
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    # No proxies: the server is local, and a proxy must never see the token.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                return False
            body = json.loads(response.read(65536).decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError):
        return False
    return isinstance(body, dict) and body.get("status") == "ok"


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    cmdline_path: Path = PID1_CMDLINE,
) -> int:
    """Exit status for the health check (``0`` healthy, ``1`` unhealthy).

    ``argv`` overrides PID 1's command line (tests).
    """
    environ = os.environ if env is None else env
    command = list(argv) if argv is not None else read_cmdline(cmdline_path)
    if command is not None and not is_serving(command):
        return 0
    url = health_url(command or [], environ)
    token = environ.get(TOKEN_ENV, "").strip() or None
    return 0 if probe(url, token=token) else 1


if __name__ == "__main__":  # pragma: no cover - exercised through the Docker image
    sys.exit(main())
