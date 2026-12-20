"""Discovery: load the API surface and decide which endpoints are in scope.

Sources, in order:

1. a surface injected into the engine (tests, the server's spec preview);
2. ``target.spec`` (local file or URL, fetched through the scoped executor),
   plus GraphQL introspection of ``target.graphql_endpoint`` when the spec
   is not itself a GraphQL schema;
3. GraphQL introspection alone when only ``target.graphql_endpoint`` is set;
4. the MCP servers of ``target.mcp_endpoints`` alone (an MCP-only scan);
5. probing well-known spec locations on the target (``/openapi.json`` …).

MCP endpoints (``target.mcp_endpoints``) are listed live with the default
identity (``initialize`` + paginated ``tools/list``) and merged into the
surface of sources 2-3: one endpoint per tool plus one pseudo-operation per
MCP server. Their tools are registered with the executor's safety policy
(only provably read-only tools may be called in safe mode), and the scan's
:class:`~chaos_kitten.http.mcp.McpSessions` is handed to the check context.
The listing exchanges are replayed to the passive checks once the check
context exists, so tool poisoning is found on them.

Then the endpoint filters run (:func:`~chaos_kitten.planning.planner.select_endpoints`)
and a coverage record is created for every endpoint. A scan without any
endpoint to test fails with a clear message.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import Final
from urllib.parse import urlsplit

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.phases.baseline import UNREACHABLE
from chaos_kitten.exceptions import ChaosKittenError, ScanError, ScopeError, SpecError
from chaos_kitten.http.mcp import McpError, McpSessions
from chaos_kitten.ingest import (
    GRAPHQL_INTROSPECTION_QUERY,
    load_api_surface,
    parse_graphql_introspection,
)
from chaos_kitten.ingest.mcp import mcp_surface, server_endpoint, tool_endpoints
from chaos_kitten.models.http import Exchange, GraphQLBody, RequestSpec
from chaos_kitten.models.scan import EndpointCoverage
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.planner import select_endpoints
from chaos_kitten.planning.requests import mcp_may_change_state
from chaos_kitten.url_credentials import mask_url_credentials

logger = logging.getLogger(__name__)

#: Spec locations tried when no ``target.spec`` is configured.
WELL_KNOWN_SPEC_PATHS: Final = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/api/openapi.json",
    "/.well-known/openapi.json",
)
#: Surface warnings copied onto the result (the rest are counted).
MAX_SURFACE_WARNINGS: Final = 50

NO_SPEC_MESSAGE: Final = "no API specification found — pass --spec"


def candidate_spec_urls(base_url: str) -> list[str]:
    """Well-known spec URLs below ``base_url``, then below its origin (deduplicated)."""
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    roots = [base_url.rstrip("/")]
    if roots[0] != origin:
        roots.append(origin)
    urls: list[str] = []
    for root in roots:
        for path in WELL_KNOWN_SPEC_PATHS:
            url = root + path
            if url not in urls:
                urls.append(url)
    return urls


def _graphql_path(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    path = parts.path if parts.scheme else endpoint
    return path if path.startswith("/") else "/" + path


def _unreachable_count(by_error_kind: Mapping[str, int]) -> int:
    """Exchanges that failed because the target could not be reached at all."""
    return sum(by_error_kind.get(kind.value, 0) for kind in UNREACHABLE)


class DiscoveryPhase:
    """Load the surface, apply endpoint filters and build the check context."""

    name = "discovery"
    critical = True
    sends_requests = True

    def __init__(self) -> None:
        self._mcp: McpSessions | None = None
        # MCP listing exchanges, replayed to observe() once checks can run.
        self._mcp_exchanges: list[Exchange] = []

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        self._mcp_exchanges = []
        self._mcp = self._new_sessions(ctx, ctx.config.target.mcp_endpoints)
        surface = ctx.surface
        if surface is None:
            surface = await self._load(ctx)
        self._register_mcp(ctx, surface)
        ctx.set_surface(surface)
        ctx.result.api_title = ctx.result.api_title or surface.title
        self._copy_warnings(ctx, surface)

        endpoints, skipped = select_endpoints(surface, ctx.config)
        ctx.endpoints = endpoints
        ctx.skipped.update(skipped)
        for endpoint in surface.endpoints:
            key = endpoint.key
            if key in ctx.coverage:
                continue
            ctx.coverage[key] = EndpointCoverage(
                key=key,
                method=endpoint.method,
                path=endpoint.path,
                requires_auth=endpoint.requires_auth,
                skipped_reason=skipped.get(key),
            )
        if not surface.endpoints:
            raise ScanError(
                "the API specification describes no endpoints",
                hint="Check that the spec has paths/operations (or requests, for Postman).",
                failure="no_endpoints",
            )
        if not endpoints:
            raise ScanError(
                f"no endpoint left to test: all {len(surface.endpoints)} endpoint(s) were "
                "excluded by the scan filters",
                hint="Review scan.include_endpoints / scan.exclude_endpoints, "
                "safety.exclude_paths, or enable safety.destructive_mode.",
                failure="no_endpoints",
            )
        executor = ctx.require_executor()
        ctx.check_ctx = CheckContext(
            config=ctx.config,
            surface=surface,
            send=ctx.send,
            intensity=ctx.config.scan.intensity,
            identities=tuple(executor.identities),
            baselines=ctx.baselines,
            send_burst=ctx.send_burst,
            credential_lookup=executor.current_token,
            mcp=self._mcp,
        )
        # The MCP listings were sent before the check context existed: let
        # coverage and the passive checks (tool poisoning) see them now.
        for exchange in self._mcp_exchanges:
            await ctx.observe(exchange)
        self._mcp_exchanges = []
        ctx.log(
            "info",
            f"discovered {len(surface.endpoints)} endpoint(s), {len(endpoints)} in scope"
            + (f", {len(skipped)} skipped" if skipped else ""),
        )

    # --------------------------------------------------------------- loading

    async def _load(self, ctx: EngineContext) -> ApiSurface:
        config = ctx.config
        target = config.target
        if target.spec:
            surface = await self._load_spec(ctx, target.spec)
            ctx.result.spec_source = mask_url_credentials(target.spec)
            if target.graphql_endpoint and surface.spec_format != "graphql":
                await self._merge_graphql(ctx, surface, target.graphql_endpoint)
            await self._merge_mcp(ctx, surface)
            return surface
        if target.graphql_endpoint:
            surface = await self._introspect(ctx, target.graphql_endpoint)
            ctx.result.spec_source = f"introspection:{target.graphql_endpoint}"
            await self._merge_mcp(ctx, surface)
            return surface
        if target.mcp_endpoints:
            surface = await self._mcp_only(ctx)
            ctx.result.spec_source = mask_url_credentials(
                "mcp:" + ",".join(target.mcp_endpoints)
            )
            return surface
        return await self._probe(ctx)

    async def _load_spec(self, ctx: EngineContext, source: str) -> ApiSurface:
        config = ctx.config
        executor = ctx.require_executor()
        try:
            return await load_api_surface(
                source,
                fmt=config.target.spec_format,
                base_url=config.target.base_url,
                allow_remote_refs=config.target.allow_remote_refs,
                fetch=executor.fetch_text,
                postman_environment=config.target.postman_environment,
                graphql_endpoint=_graphql_path(
                    config.target.graphql_endpoint or "/graphql"
                ),
            )
        except ChaosKittenError as exc:
            raise SpecError(
                f"could not load the API specification {source}: {exc.message}",
                hint=exc.hint or "Check the path/URL given with --spec or target.spec.",
            ) from exc

    async def _probe(self, ctx: EngineContext) -> ApiSurface:
        config = ctx.config
        executor = ctx.require_executor()
        tried: list[str] = []
        answered_before = sum(executor.stats.by_status.values())
        unreachable_before = _unreachable_count(executor.stats.by_error_kind)
        for url in candidate_spec_urls(config.target.base_url):
            if ctx.should_stop():
                break
            tried.append(url)
            try:
                surface = await load_api_surface(
                    url,
                    fmt="auto",
                    base_url=config.target.base_url,
                    allow_remote_refs=config.target.allow_remote_refs,
                    fetch=executor.fetch_text,
                )
            except (SpecError, ScopeError) as exc:
                logger.debug("no spec at %s: %s", url, exc)
                if (
                    sum(executor.stats.by_status.values()) == answered_before
                    and _unreachable_count(executor.stats.by_error_kind)
                    > unreachable_before
                ):
                    # Nothing ever answered and the connection itself failed:
                    # the target is down, so probing the other well-known
                    # locations (each with retries) would only waste time.
                    raise ScanError(
                        f"the target {config.target.base_url} is unreachable "
                        f"(looking for an API specification at {url}: {exc.message})",
                        hint="Is the API running? Check target.base_url (and "
                        "executor.proxy), or pass the spec with --spec.",
                        failure="target_unreachable",
                    ) from exc
                continue
            except ChaosKittenError as exc:
                logger.debug("no usable spec at %s: %s", url, exc)
                continue
            if not surface.endpoints:
                logger.debug(
                    "spec at %s has no endpoints; trying the next location", url
                )
                continue
            ctx.result.spec_source = mask_url_credentials(url)
            ctx.log("info", f"found an API specification at {url}")
            return surface
        silent = (
            bool(tried) and sum(executor.stats.by_status.values()) == answered_before
        )
        raise ScanError(
            NO_SPEC_MESSAGE
            + (
                f" (the target {config.target.base_url} did not answer)"
                if silent
                else ""
            ),
            hint="Tried "
            + ", ".join(tried)
            + ". Pass the spec with --spec (file or URL) "
            "or set target.spec in the configuration."
            if tried
            else "Pass the spec with --spec (file or URL) or set target.spec.",
            failure="target_unreachable" if silent else "spec",
        )

    async def _introspect(self, ctx: EngineContext, endpoint: str) -> ApiSurface:
        executor = ctx.require_executor()
        path = _graphql_path(endpoint)
        spec = RequestSpec(
            method="POST",
            path=endpoint,
            headers={"Accept": "application/json"},
            body=GraphQLBody(
                query=GRAPHQL_INTROSPECTION_QUERY, operation_name="IntrospectionQuery"
            ),
            tags={"phase": "discovery"},
        )
        exchange = await executor.send(spec)
        response = exchange.response
        if response is None and exchange.error_kind in UNREACHABLE:
            raise ScanError(
                f"the target is unreachable: GraphQL introspection of {endpoint} "
                f"failed: {exchange.error or exchange.error_kind.value}",
                hint="Is the API running? Check target.base_url (and executor.proxy).",
                failure="target_unreachable",
            )
        if response is None or not exchange.ok:
            raise SpecError(
                f"GraphQL introspection of {endpoint} failed: "
                f"{exchange.error or exchange.error_kind.value}",
                hint="Check target.graphql_endpoint, or provide the schema with --spec.",
            )
        if response.status != 200:
            raise SpecError(
                f"GraphQL introspection of {endpoint} returned HTTP {response.status}",
                hint="Introspection may be disabled: provide the schema (SDL) with --spec.",
            )
        try:
            payload = json.loads(response.body)
        except ValueError as exc:
            raise SpecError(
                f"GraphQL introspection of {endpoint} did not return JSON"
            ) from exc
        if not isinstance(payload, dict):
            raise SpecError(
                f"GraphQL introspection of {endpoint} returned unexpected JSON"
            )
        return parse_graphql_introspection(payload, endpoint_path=path)

    async def _merge_graphql(
        self, ctx: EngineContext, surface: ApiSurface, endpoint: str
    ) -> None:
        try:
            extra = await self._introspect(ctx, endpoint)
        except ChaosKittenError as exc:
            ctx.warn(f"GraphQL introspection skipped: {exc.message}")
            return
        known = {e.key for e in surface.endpoints}
        added = [e for e in extra.endpoints if e.key not in known]
        surface.endpoints.extend(added)
        surface.warnings.extend(extra.warnings)
        if added:
            ctx.log("info", f"GraphQL introspection added {len(added)} operation(s)")

    # ------------------------------------------------------------------- MCP

    @staticmethod
    def _new_sessions(ctx: EngineContext, endpoints: list[str]) -> McpSessions | None:
        if not endpoints:
            return None
        executor = ctx.require_executor()
        return McpSessions(ctx.send, endpoints, on_secret=executor.redactor.add_secret)

    async def _list_mcp(
        self, ctx: EngineContext
    ) -> tuple[list[Endpoint], list[str], list[McpError]]:
        """List every MCP endpoint's tools; ``(endpoints, warnings, failures)``."""
        endpoints: list[Endpoint] = []
        warnings: list[str] = []
        failures: list[McpError] = []
        sessions = self._mcp
        if sessions is None:
            return endpoints, warnings, failures
        for endpoint in sessions.endpoints:
            if ctx.config.safety.dry_run:
                endpoints.append(server_endpoint(endpoint))
                warnings.append(
                    f"MCP endpoint {endpoint}: dry run, so its tools were not listed"
                )
                continue
            if ctx.should_stop():
                break
            client = sessions.client(endpoint, "default")
            try:
                info = await client.initialize()
                self._mcp_exchanges.extend(info.exchanges)
                listing = await client.list_tools()
            except McpError as exc:
                if exc.exchange is not None:
                    self._mcp_exchanges.append(exc.exchange)
                failures.append(exc)
                warnings.append(f"MCP endpoint {endpoint}: {exc}")
                endpoints.append(server_endpoint(endpoint))
                continue
            self._mcp_exchanges.extend(listing.exchanges)
            tools, tool_warnings = tool_endpoints(listing.tools, endpoint=endpoint)
            server = server_endpoint(
                endpoint,
                server_info=info.server_info,
                capabilities=info.capabilities,
                protocol_version=info.protocol_version,
            )
            endpoints.extend([server, *tools])
            warnings.extend([*listing.warnings, *tool_warnings])
            assert server.mcp is not None
            facts = server.mcp.server_info
            label = (
                " ".join(v for v in (facts.get("name"), facts.get("version")) if v)
                or "unnamed server"
            )
            ctx.log(
                "info",
                f"MCP endpoint {endpoint}: {label}, protocol {info.protocol_version}, "
                f"{'stateful' if info.stateful else 'stateless'}, {len(tools)} tool(s)"
                + (
                    f", capabilities: {', '.join(info.capabilities)}"
                    if info.capabilities
                    else ""
                ),
            )
        return endpoints, warnings, failures

    async def _merge_mcp(self, ctx: EngineContext, surface: ApiSurface) -> None:
        """Add the MCP endpoints' tools to a spec surface (MCP wins on key clashes)."""
        endpoints, warnings, _failures = await self._list_mcp(ctx)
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
        surface.warnings.extend(warnings)

    async def _mcp_only(self, ctx: EngineContext) -> ApiSurface:
        """The surface of an MCP-only scan (fails when no MCP endpoint answered)."""
        endpoints, warnings, failures = await self._list_mcp(ctx)
        total = len(ctx.config.target.mcp_endpoints)
        if failures and len(failures) >= total:
            first = failures[0]
            unreachable = all(
                f.exchange is not None and f.exchange.error_kind in UNREACHABLE
                for f in failures
            )
            raise ScanError(
                (
                    f"the target {ctx.config.target.base_url} is unreachable: {first}"
                    if unreachable
                    else f"no MCP endpoint could be listed: {first}"
                ),
                hint=(
                    "Is the MCP server running? Check target.base_url and "
                    "target.mcp_endpoints (Streamable HTTP endpoints such as /mcp)."
                    if unreachable
                    else "Check target.mcp_endpoints and the credentials of the "
                    "default identity (auth.identities.default)."
                ),
                failure="target_unreachable" if unreachable else "spec",
            )
        return mcp_surface(endpoints, warnings)

    def _register_mcp(self, ctx: EngineContext, surface: ApiSurface) -> None:
        """Hand MCP tools to the sessions and to the safety policy (fail closed)."""
        tools = [e.mcp for e in surface.endpoints if e.mcp is not None]
        if not tools:
            return
        if self._mcp is None:  # an injected surface with MCP endpoints
            self._mcp = self._new_sessions(
                ctx, list(dict.fromkeys(t.endpoint for t in tools))
            )
        safety = ctx.require_executor().safety
        for tool in tools:
            assert self._mcp is not None
            self._mcp.add_endpoint(tool.endpoint)
            if tool.kind == "tool":
                safety.register_mcp_tool(
                    tool.endpoint, tool.name, read_only=not mcp_may_change_state(tool)
                )

    def _copy_warnings(self, ctx: EngineContext, surface: ApiSurface) -> None:
        for message in surface.warnings[:MAX_SURFACE_WARNINGS]:
            ctx.warn(f"spec: {message}")
        hidden = len(surface.warnings) - MAX_SURFACE_WARNINGS
        if hidden > 0:
            ctx.warn(f"spec: {hidden} more warning(s) not shown")


__all__ = [
    "NO_SPEC_MESSAGE",
    "WELL_KNOWN_SPEC_PATHS",
    "DiscoveryPhase",
    "candidate_spec_urls",
]
