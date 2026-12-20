"""MCP servers in the dashboard API: labelled coverage and live tool listings.

Two things the REST API adds for MCP targets (``target.mcp_endpoints``):

* :func:`label_result` marks the coverage entries of a scan that belong to an
  MCP server (``POST /mcp``) or one of its tools (``POST /mcp#tool.<name>``)
  with an :class:`~chaos_kitten.server.schemas.McpRef`, so the dashboard can
  show "POST /mcp · tool read_file" without parsing keys;
* :class:`McpPreview` lists MCP tools for ``POST /api/v1/specs/preview``
  the way a scan's discovery phase does: through an
  :class:`~chaos_kitten.http.HttpExecutor` built from the request's scan
  configuration, so scope, safety, rate limit and a small request budget
  apply, and only ``initialize``, ``notifications/initialized`` and
  ``tools/list`` are ever sent (never ``tools/call``).
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.phases.baseline import UNREACHABLE
from chaos_kitten.engine.scanner import ExecutorFactory
from chaos_kitten.exceptions import SpecError
from chaos_kitten.http import HttpExecutor
from chaos_kitten.http.mcp import McpError, McpSessions
from chaos_kitten.ingest.mcp import (
    mcp_endpoint_path,
    mcp_surface,
    server_endpoint,
    tool_endpoints,
)
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.server.schemas import CoverageEntry, McpRef, ScanDetail

#: Requests one preview may send (initialize + notification + tools/list pages,
#: for up to 20 endpoints, plus logins of the default identity).
PREVIEW_MAX_REQUESTS: Final = 200
#: ``"POST /mcp#tool.read_file"`` (``ingest.mcp`` builds tool keys this way).
_TOOL_KEY_RE: Final = re.compile(r"POST (?P<path>\S+)#tool\.(?P<tool>\S.*)")


# ------------------------------------------------------------------ coverage


def configured_mcp_endpoints(config: Mapping[str, Any] | None) -> list[str]:
    """``target.mcp_endpoints`` of a stored (redacted) scan configuration."""
    target = config.get("target") if isinstance(config, Mapping) else None
    raw = target.get("mcp_endpoints") if isinstance(target, Mapping) else None
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item]


def _endpoint_for(path: str, endpoints: Sequence[str]) -> str:
    """The configured MCP endpoint whose URL path is ``path`` (else ``path``)."""
    for endpoint in endpoints:
        if endpoint == path:
            return endpoint
    for endpoint in endpoints:
        if mcp_endpoint_path(endpoint) == path:
            return endpoint
    return path


def mcp_ref(
    key: str, method: str, path: str, endpoints: Sequence[str]
) -> McpRef | None:
    """The MCP server or tool an endpoint key stands for (``None`` if neither).

    Tool keys (``POST /mcp#tool.<name>``) are recognised on their own; a plain
    ``POST /mcp`` is the MCP server only when ``/mcp`` is one of the scan's
    ``endpoints`` (it could otherwise be an ordinary REST operation).
    """
    if method.upper() != "POST":
        return None
    match = _TOOL_KEY_RE.fullmatch(key)
    if match is not None:
        tool_path = match.group("path")
        return McpRef(
            endpoint=_endpoint_for(tool_path, endpoints),
            kind="tool",
            tool=match.group("tool"),
        )
    if key != f"POST {path}" or not endpoints:
        return None
    if path in endpoints or path in {mcp_endpoint_path(e) for e in endpoints}:
        return McpRef(endpoint=_endpoint_for(path, endpoints), kind="server")
    return None


def label_result(result: ScanResult, mcp_endpoints: Sequence[str]) -> ScanDetail:
    """``result`` as a :class:`ScanDetail` whose MCP coverage entries are labelled."""
    coverage = [
        CoverageEntry(
            **entry.model_dump(),
            mcp=mcp_ref(entry.key, entry.method, entry.path, mcp_endpoints),
        )
        for entry in result.coverage
    ]
    data = {
        name: getattr(result, name)
        for name in type(result).model_fields
        if name != "coverage"
    }
    return ScanDetail(**data, coverage=coverage)


# ------------------------------------------------------------------- preview


def preview_config(config: ChaosKittenConfig) -> ChaosKittenConfig:
    """``config`` limited for a preview: at most :data:`PREVIEW_MAX_REQUESTS` requests."""
    limit = config.safety.max_requests
    budget = PREVIEW_MAX_REQUESTS if limit is None else min(limit, PREVIEW_MAX_REQUESTS)
    safety = config.safety.model_copy(update={"max_requests": budget})
    return config.model_copy(update={"safety": safety})


def merge_mcp(surface: ApiSurface, endpoints: Sequence[Endpoint]) -> None:
    """Add MCP endpoints to a spec surface (MCP wins on key clashes, as in a scan)."""
    if not endpoints:
        return
    keys = {e.key for e in endpoints}
    clashes = [e.key for e in surface.endpoints if e.key in keys]
    if clashes:
        surface.warnings.append(
            f"{len(clashes)} spec operation(s) replaced by MCP endpoints: "
            + ", ".join(clashes[:5])
        )
    surface.endpoints = [e for e in surface.endpoints if e.key not in keys]
    surface.endpoints.extend(endpoints)


@dataclass
class McpListing:
    endpoints: list[Endpoint] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    failures: list[McpError] = field(default_factory=list)


class McpPreview:
    """Lists the tools of ``config.target.mcp_endpoints`` for a spec preview.

    Args:
        config: the scan configuration the preview stands for (built from the
            request like a scan's; :func:`preview_config` caps its budget).
        executor_factory: builds the HTTP client (default:
            :class:`HttpExecutor`); the server passes its scans' factory.
        timeout: seconds for the whole listing.
    """

    def __init__(
        self,
        config: ChaosKittenConfig,
        *,
        executor_factory: ExecutorFactory | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.config = preview_config(config)
        self._factory = executor_factory
        self.timeout = timeout

    def _executor(self) -> HttpExecutor:
        if self._factory is not None:
            return self._factory(self.config, audit=None, scan_id=None)
        return HttpExecutor(self.config)

    async def listing(self) -> McpListing:
        """List every endpoint's tools (failures become warnings).

        Raises:
            SpecError: the listing took longer than :attr:`timeout`.
            ChaosKittenError: the HTTP client could not start (e.g. the
                ``default`` identity could not log in).
        """
        try:
            return await asyncio.wait_for(self._list(), timeout=self.timeout)
        except asyncio.TimeoutError as exc:
            raise SpecError(
                f"listing the MCP tools took longer than {self.timeout:g} s",
                hint="Is the MCP server running and answering on that path?",
            ) from exc

    async def _list(self) -> McpListing:
        out = McpListing()
        config = self.config
        async with self._executor() as executor:
            sessions = McpSessions(
                executor.send,
                list(config.target.mcp_endpoints),
                on_secret=executor.redactor.add_secret,
            )
            for endpoint in sessions.endpoints:
                if config.safety.dry_run:
                    out.endpoints.append(server_endpoint(endpoint))
                    out.warnings.append(
                        f"MCP endpoint {endpoint}: dry run, so its tools were not listed"
                    )
                    continue
                client = sessions.client(endpoint, "default")
                try:
                    info = await client.initialize()
                    listing = await client.list_tools()
                except McpError as exc:
                    out.failures.append(exc)
                    out.warnings.append(f"MCP endpoint {endpoint}: {exc}")
                    out.endpoints.append(server_endpoint(endpoint))
                    continue
                tools, tool_warnings = tool_endpoints(listing.tools, endpoint=endpoint)
                out.endpoints.append(
                    server_endpoint(
                        endpoint,
                        server_info=info.server_info,
                        capabilities=info.capabilities,
                        protocol_version=info.protocol_version,
                    )
                )
                out.endpoints.extend(tools)
                out.warnings.extend([*listing.warnings, *tool_warnings])
        return out

    async def surface(self) -> ApiSurface:
        """The surface of an MCP-only preview.

        Raises:
            SpecError: no MCP endpoint could be listed (the first failure is
                the message), or the listing timed out.
        """
        listing = await self.listing()
        total = len(self.config.target.mcp_endpoints)
        if listing.failures and len(listing.failures) >= total:
            raise _all_failed(self.config, listing.failures)
        return mcp_surface(listing.endpoints, listing.warnings)

    async def merge_into(self, surface: ApiSurface) -> None:
        """Add the MCP tools to a spec preview's surface (failures are warnings)."""
        listing = await self.listing()
        merge_mcp(surface, listing.endpoints)
        surface.warnings.extend(listing.warnings)


def _all_failed(config: ChaosKittenConfig, failures: Sequence[McpError]) -> SpecError:
    first = failures[0]
    unreachable = all(
        f.exchange is not None and f.exchange.error_kind in UNREACHABLE
        for f in failures
    )
    if unreachable:
        return SpecError(
            f"the target {config.target.base_url} is unreachable: {first}",
            hint="Is the MCP server running? Check the target URL and the MCP paths.",
        )
    if first.kind == "auth":
        return SpecError(
            f"no MCP endpoint could be listed: {first}",
            hint="Add credentials for the default identity (Authentication).",
        )
    return SpecError(
        f"no MCP endpoint could be listed: {first}",
        hint="Check the MCP paths: Streamable HTTP endpoints such as /mcp.",
    )


__all__ = [
    "PREVIEW_MAX_REQUESTS",
    "McpListing",
    "McpPreview",
    "configured_mcp_endpoints",
    "label_result",
    "mcp_ref",
    "merge_mcp",
    "preview_config",
]
