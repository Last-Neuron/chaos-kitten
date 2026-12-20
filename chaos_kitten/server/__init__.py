"""The local dashboard server (``chaos-kitten serve``): FastAPI backend + React SPA.

::

    from chaos_kitten.server import run
    run("127.0.0.1", 8484)                      # blocking; prints nothing itself

    from chaos_kitten.server import ServerSettings, create_app
    app = create_app(ServerSettings(token="s3cret"))   # an ASGI app

Exports are imported lazily, so ``python -m chaos_kitten.server.healthcheck``
(the Docker ``HEALTHCHECK``) stays cheap and needs only the standard library.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from chaos_kitten.server.app import create_app
    from chaos_kitten.server.manager import ScanManager, ServerRunStore
    from chaos_kitten.server.runner import run
    from chaos_kitten.server.settings import ServerSettings

_LAZY = {
    "create_app": "chaos_kitten.server.app",
    "run": "chaos_kitten.server.runner",
    "ScanManager": "chaos_kitten.server.manager",
    "ServerRunStore": "chaos_kitten.server.manager",
    "ServerSettings": "chaos_kitten.server.settings",
}


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted([*globals(), *_LAZY])


__all__ = ["ScanManager", "ServerRunStore", "ServerSettings", "create_app", "run"]
