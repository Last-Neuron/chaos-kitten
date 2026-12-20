"""``chaos-kitten mcp``: an MCP server that lets coding agents scan the APIs they build.

The package imports without the optional ``mcp`` dependency; only
:mod:`chaos_kitten.mcp_server.server` needs it. Call :func:`require_mcp`
before importing that module to turn a missing dependency into a
:class:`~chaos_kitten.exceptions.DependencyError` with the install hint
(``pip install 'chaos-kitten[mcp]'``).

Safety model (see :mod:`.guard`, :mod:`.settings` and :mod:`.sanitize`):

* which hosts may be scanned, whether destructive checks may run, and the
  request/time/concurrency limits are set only on the command line by the
  person who starts the server; tool arguments can only narrow them;
* every connection is checked when it is opened, against the resolved IP;
* text controlled by the scanned application is returned under
  ``untrusted_target_data``, stripped of control characters and capped.
"""

from __future__ import annotations

import importlib

from chaos_kitten.exceptions import DependencyError
from chaos_kitten.mcp_server.settings import McpServerSettings

#: Feature name used in the missing-dependency message.
FEATURE = "the MCP server"
#: Optional-dependency extra that provides the MCP SDK.
EXTRA = "mcp"
#: Modules of the SDK the server uses (``mcp.server.mcpserver`` is 2.x only).
REQUIRED_MODULES: tuple[str, ...] = ("mcp.server.mcpserver", "mcp_types")


def require_mcp() -> None:
    """Make sure a compatible MCP SDK (``mcp>=2.3,<3``) is importable.

    Raises:
        DependencyError: the ``mcp`` extra is not installed, or an older SDK
            without ``mcp.server.mcpserver`` is.
    """
    for name in REQUIRED_MODULES:
        try:
            importlib.import_module(name)
        except ImportError as exc:
            raise DependencyError(FEATURE, EXTRA) from exc


__all__ = ["EXTRA", "FEATURE", "REQUIRED_MODULES", "McpServerSettings", "require_mcp"]
