"""MCP client for Streamable HTTP servers, built on the scan's executor.

:class:`McpClient` speaks JSON-RPC 2.0 to one MCP endpoint for one identity.
It never opens its own connection: every message is a :class:`RequestSpec`
sent through a :data:`SendFn` (normally :meth:`HttpExecutor.send` or the
engine's instrumented ``send``), so scope, safety, budget, rate limiting,
redaction and the audit log apply to MCP traffic exactly as to REST traffic.

Two protocol eras are spoken, and the server decides which:

* the handshake revisions (up to ``2025-11-25``; the client asks for
  ``2025-06-18``), tried first;
* ``2026-07-28`` and later, which dropped ``initialize`` and sessions. When a
  server rejects ``initialize``, the client sends ``server/discover`` once.
  If that works, every later request carries the protocol version, client
  and capabilities in ``params._meta``, plus the ``Mcp-Method``, ``Mcp-Name``
  and ``Mcp-Param-*`` headers that mirror the body.

Protocol handling:

* every POST carries ``Accept: application/json, text/event-stream`` and a
  JSON body; responses may be JSON or a Server-Sent-Events stream whose
  ``data:`` lines hold the messages (the one whose id matches is used);
* the older handshake is ``initialize`` then the ``notifications/initialized``
  notification; the ``Mcp-Session-Id`` the server returns (if any) and the
  negotiated ``MCP-Protocol-Version`` are sent on every later request;
* a ``404`` to a request that carried a session id means the session
  expired: the client initializes again (once per expiry, at most
  :data:`MAX_REINITIALIZE` times) and resends;
* stateless servers (no session id) work the same way;
* ``tools/list`` pagination (``nextCursor``) stops at
  :data:`~chaos_kitten.ingest.mcp.MAX_MCP_TOOLS` tools or
  :data:`MAX_PAGES` pages, and on a repeated cursor.

Session ids are reported to ``on_secret`` (the executor's redactor) as soon as
they are seen, so audit logs and reports show ``[REDACTED]`` instead.

:class:`McpSessions` keeps one client per ``(endpoint, identity)`` for a scan
and routes requests the planner built for MCP tools (tagged
:data:`MCP_ENDPOINT_TAG`) through the right session.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from chaos_kitten._version import __version__
from chaos_kitten.http.redaction import REDACTED
from chaos_kitten.ingest.mcp import (
    MAX_MCP_TOOLS,
    MCP_ACCEPT,
    MCP_ENDPOINT_TAG,
    MCP_META_CAPABILITIES,
    MCP_META_CLIENT,
    MCP_META_SERVER,
    MCP_META_VERSION,
    MCP_METHOD_HEADER,
    MCP_MODERN_VERSION,
    MCP_NAME_HEADER,
    MCP_PARAM_PREFIX,
    MCP_PROTOCOL_HEADER,
    MCP_PROTOCOL_VERSION,
    MCP_SESSION_HEADER,
    find_response,
    jsonrpc_method,
    mcp_header_value,
    mcp_param_headers,
    mcp_param_values,
    parse_mcp_messages,
)
from chaos_kitten.models.http import ErrorKind, Exchange, JsonBody, RequestSpec

log = logging.getLogger(__name__)

SendFn = Callable[[RequestSpec], Awaitable[Exchange]]
SecretSink = Callable[[str], None]

MCP_METHOD_TAG: Final = "mcp"
"""Request tag with the JSON-RPC method of a client-internal request."""

MAX_PAGES: Final = 50
MAX_REINITIALIZE: Final = 5
_MAX_CURSOR: Final = 4_096
_MAX_SESSION_ID: Final = 1_024
_MAX_CLIENTS: Final = 64
_VERSION_RE: Final = re.compile(r"\d{4}-\d{2}-\d{2}")
# Statuses a server without ``initialize`` answers it with (never 401/403: a
# refusal for missing credentials says nothing about the protocol).
_NO_HANDSHAKE_STATUS: Final = frozenset({400, 404, 405, 406, 415, 422, 501})

#: ``{tool name: {header: property path}}``, shared by an endpoint's clients.
ParamHeaders = dict[str, dict[str, tuple[str, ...]]]

McpErrorKind = Literal[
    "transport", "blocked", "dry_run", "budget", "auth", "http", "protocol", "jsonrpc"
]


class McpError(Exception):
    """An MCP request failed. ``kind`` says how; ``exchange`` is the evidence."""

    def __init__(
        self,
        message: str,
        *,
        kind: McpErrorKind,
        exchange: Exchange | None = None,
    ) -> None:
        super().__init__(message)
        self.kind: McpErrorKind = kind
        self.exchange = exchange

    @property
    def status(self) -> int | None:
        """HTTP status of the failing response (``None`` when there was none)."""
        return self.exchange.status if self.exchange is not None else None


@dataclass
class McpServerInfo:
    """What ``initialize`` (or ``server/discover``) told us about the server."""

    protocol_version: str
    server_info: dict[str, Any] = field(default_factory=dict)
    capabilities: list[str] = field(default_factory=list)
    instructions: str | None = None
    stateful: bool = False
    exchanges: list[Exchange] = field(default_factory=list)


@dataclass
class McpToolListing:
    """Raw ``tools/list`` entries plus the exchanges that carried them."""

    tools: list[Any] = field(default_factory=list)
    exchanges: list[Exchange] = field(default_factory=list)
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)


def _set_header(headers: dict[str, str], name: str, value: str | None) -> None:
    for key in [k for k in headers if k.lower() == name.lower()]:
        del headers[key]
    if value is not None:
        headers[name] = value


def _valid_session_id(value: str | None) -> bool:
    # MCP: visible ASCII (0x21-0x7E) only.
    return (
        value is not None
        and 0 < len(value) <= _MAX_SESSION_ID
        and all(0x21 <= ord(ch) <= 0x7E for ch in value)
    )


_ERROR_KINDS: Final[dict[ErrorKind, McpErrorKind]] = {
    ErrorKind.DRY_RUN: "dry_run",
    ErrorKind.SAFETY_BLOCKED: "blocked",
    ErrorKind.SCOPE_BLOCKED: "blocked",
    ErrorKind.BUDGET_EXHAUSTED: "budget",
}


def _failure(exchange: Exchange, what: str) -> McpError | None:
    """The :class:`McpError` for an exchange that has no usable response."""
    kind = exchange.error_kind
    if exchange.response is None or kind not in (ErrorKind.NONE, ErrorKind.PROTOCOL):
        mapped = _ERROR_KINDS.get(kind, "transport")
        reason = exchange.error or kind.value
        return McpError(f"{what} failed: {reason}", kind=mapped, exchange=exchange)
    status = exchange.response.status
    if status in (401, 403):
        return McpError(
            f"{what} was refused with HTTP {status}", kind="auth", exchange=exchange
        )
    if not 200 <= status < 300:
        return McpError(
            f"{what} failed with HTTP {status}", kind="http", exchange=exchange
        )
    return None


def _mask_secret(exchange: Exchange, secret: str) -> None:
    """Mask ``secret`` in the response recorded in ``exchange`` (in place).

    The executor redacts a response before the client learns the session id
    it carries, so the ``initialize`` answer would otherwise keep the raw
    ``Mcp-Session-Id`` header in evidence, reports and the run store.
    """
    response = exchange.response
    if response is None:
        return
    headers = [
        (name, value.replace(secret, REDACTED)) for name, value in response.headers
    ]
    body = response.body.replace(secret, REDACTED)
    if headers != response.headers or body != response.body:
        exchange.response = response.model_copy(
            update={"headers": headers, "body": body}
        )


class McpClient:
    """JSON-RPC client for one Streamable HTTP MCP endpoint and one identity.

    Args:
        send: sends one request (scope/safety/budget are its business).
        endpoint: the MCP endpoint path (``/mcp``) or absolute in-scope URL.
        identity: the credentials to use (``None`` = anonymous).
        on_secret: called with every session id the server hands out.
        client_version: version reported in ``clientInfo``.
        param_headers: ``x-mcp-header`` annotations per tool, shared between
            the clients of one endpoint (filled by :meth:`list_tools`).
    """

    def __init__(
        self,
        send: SendFn,
        endpoint: str,
        *,
        identity: str | None = "default",
        on_secret: SecretSink | None = None,
        client_version: str = __version__,
        param_headers: ParamHeaders | None = None,
    ) -> None:
        self._send = send
        self.endpoint = endpoint
        self._param_headers: ParamHeaders = (
            param_headers if param_headers is not None else {}
        )
        self._modern = False
        self.identity = identity
        self._on_secret = on_secret
        self._client_version = client_version
        self._lock = asyncio.Lock()
        self._next_id = 0
        self._session_id: str | None = None
        self._protocol_version: str | None = None
        self._state: Literal["new", "ready", "failed"] = "new"
        self._generation = 0
        self._reinitialized = 0
        self.info: McpServerInfo | None = None
        self.failure: McpError | None = None

    # ----------------------------------------------------------- properties

    @property
    def server_key(self) -> str:
        """Endpoint key of the MCP server pseudo-operation (``POST /mcp``)."""
        return f"POST {self.endpoint}"

    @property
    def session_id(self) -> str | None:
        return self._session_id

    @property
    def protocol_version(self) -> str | None:
        """The negotiated protocol version (``None`` before ``initialize``)."""
        return self._protocol_version

    @property
    def modern(self) -> bool:
        """Whether the server speaks a revision without the handshake."""
        return self._modern

    @property
    def ready(self) -> bool:
        return self._state == "ready"

    # ------------------------------------------------------------ building

    def _new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _headers(
        self, base: Mapping[str, str] | None = None, body: Any = None
    ) -> dict[str, str]:
        headers = {
            name: value
            for name, value in (base or {}).items()
            if not name.lower().startswith(MCP_PARAM_PREFIX.lower())
        }
        _set_header(headers, "Accept", MCP_ACCEPT)
        _set_header(headers, MCP_SESSION_HEADER, self._session_id)
        _set_header(headers, MCP_PROTOCOL_HEADER, self._protocol_version)
        method = jsonrpc_method(body) if self._modern else None
        _set_header(headers, MCP_METHOD_HEADER, method)
        name: str | None = None
        if method is not None:
            params = body.get("params")
            params = params if isinstance(params, Mapping) else {}
            key = "uri" if method == "resources/read" else "name"
            if method in ("tools/call", "prompts/get", "resources/read"):
                value = params.get(key)
                name = value if isinstance(value, str) else None
            if method == "tools/call" and name is not None:
                headers.update(
                    mcp_param_values(
                        self._param_headers.get(name, {}), params.get("arguments")
                    )
                )
        _set_header(
            headers, MCP_NAME_HEADER, None if name is None else mcp_header_value(name)
        )
        return headers

    def _describe(self, body: dict[str, Any]) -> dict[str, Any]:
        """``body`` with the per-request ``_meta`` of revision 2026-07-28."""
        if not self._modern:
            return body
        params = body.get("params")
        if params is not None and not isinstance(params, Mapping):
            return body
        meta = {
            MCP_META_VERSION: self._protocol_version,
            MCP_META_CLIENT: {"name": "chaos-kitten", "version": self._client_version},
            MCP_META_CAPABILITIES: {},
        }
        return {**body, "params": {**(params or {}), "_meta": meta}}

    def build(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        notification: bool = False,
    ) -> RequestSpec:
        """A request (or notification) for ``method`` on the current session."""
        body: dict[str, Any] = {"jsonrpc": "2.0"}
        if not notification:
            body["id"] = self._new_id()
        body["method"] = method
        if params is not None:
            body["params"] = dict(params)
        body = self._describe(body)
        return RequestSpec(
            method="POST",
            path=self.endpoint,
            headers=self._headers(body=body),
            body=JsonBody(value=body),
            identity=self.identity,
            tags={"endpoint": self.server_key, MCP_METHOD_TAG: method},
        )

    def prepare(self, spec: RequestSpec) -> RequestSpec:
        """``spec`` with this session's headers and a fresh JSON-RPC id.

        Only the protocol headers (``Accept``, ``Mcp-*``,
        ``MCP-Protocol-Version``), the body's ``id`` and, from revision
        2026-07-28, ``params._meta`` change; payloads stay as built.
        """
        body = spec.body
        value: Any = None
        update: dict[str, Any] = {}
        if (
            isinstance(body, JsonBody)
            and isinstance(body.value, dict)
            and "id" in body.value
            and jsonrpc_method(body.value) is not None
        ):
            value = self._describe({**body.value, "id": self._new_id()})
            update["body"] = JsonBody(value=value)
        update["headers"] = self._headers(spec.headers, value)
        return spec.model_copy(update=update)

    # ----------------------------------------------------------- handshake

    def _remember_session(self, exchange: Exchange) -> None:
        if exchange.response is None:
            return
        value = exchange.response.header(MCP_SESSION_HEADER)
        if value is None or value == REDACTED:
            return  # absent (stateless) or a value we already know
        value = value.strip()
        if not _valid_session_id(value):
            log.debug("ignoring an invalid Mcp-Session-Id from %s", self.endpoint)
            return
        if self._on_secret is not None:
            self._on_secret(value)
        self._session_id = value
        _mask_secret(exchange, value)

    async def _call(
        self, spec: RequestSpec, what: str
    ) -> tuple[Mapping[str, Any], Exchange]:
        return self._parse(spec, await self._send(spec), what)

    @staticmethod
    def _parse(
        spec: RequestSpec, exchange: Exchange, what: str
    ) -> tuple[Mapping[str, Any], Exchange]:
        error = _failure(exchange, what)
        if error is not None:
            raise error
        assert exchange.response is not None  # _failure checked it
        messages = parse_mcp_messages(
            exchange.response.body, exchange.response.content_type
        )
        request_id = (
            spec.body.value.get("id") if isinstance(spec.body, JsonBody) else None
        )
        message = find_response(messages, request_id)
        if message is None:
            raise McpError(
                f"{what}: the response holds no JSON-RPC answer",
                kind="protocol",
                exchange=exchange,
            )
        error_obj = message.get("error")
        if error_obj is not None:
            text = error_obj.get("message") if isinstance(error_obj, Mapping) else None
            raise McpError(
                f"{what} returned a JSON-RPC error: {str(text or error_obj)[:200]}",
                kind="jsonrpc",
                exchange=exchange,
            )
        if not isinstance(message.get("result"), Mapping):
            raise McpError(
                f"{what}: the result is not an object",
                kind="protocol",
                exchange=exchange,
            )
        return message, exchange

    async def initialize(self) -> McpServerInfo:
        """Open the conversation with the server and return its facts.

        Runs the ``initialize`` handshake (a new session). A server that
        rejects it may speak revision 2026-07-28 or later, which has none, so
        ``server/discover`` is tried once before giving up.

        Raises:
            McpError: the server refused, failed or answered nonsense.
        """
        self._modern = False
        self._session_id = None
        self._protocol_version = None
        spec = self.build(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "chaos-kitten", "version": self._client_version},
            },
        )
        try:
            message, exchange = await self._call(spec, "MCP initialize")
        except McpError as exc:
            info = await self._discover(exc)
            if info is not None:
                return info
            self._state = "failed"
            self.failure = exc
            raise
        self._remember_session(exchange)
        result = message["result"]
        version = result.get("protocolVersion")
        self._protocol_version = (
            version
            if isinstance(version, str) and _VERSION_RE.fullmatch(version)
            else MCP_PROTOCOL_VERSION
        )
        info = self._server_info(result, result.get("serverInfo"), exchange)
        # The notification gets "202 Accepted"; servers that answer anything
        # else still work, so a failure here is only logged.
        note = await self._send(
            self.build("notifications/initialized", notification=True)
        )
        info.exchanges.append(note)
        if _failure(note, "notifications/initialized") is not None:
            log.debug(
                "MCP %s: notifications/initialized was not accepted", self.endpoint
            )
        return self._ready(info)

    def _server_info(
        self, result: Mapping[str, Any], server_info: Any, exchange: Exchange
    ) -> McpServerInfo:
        capabilities = result.get("capabilities")
        instructions = result.get("instructions")
        return McpServerInfo(
            protocol_version=self._protocol_version or MCP_PROTOCOL_VERSION,
            server_info=dict(server_info) if isinstance(server_info, Mapping) else {},
            capabilities=sorted(str(k) for k in capabilities)[:32]
            if isinstance(capabilities, Mapping)
            else [],
            instructions=instructions[:4_000]
            if isinstance(instructions, str)
            else None,
            stateful=self._session_id is not None,
            exchanges=[exchange],
        )

    def _ready(self, info: McpServerInfo) -> McpServerInfo:
        self.info = info
        self.failure = None
        self._state = "ready"
        self._generation += 1
        return info

    async def _discover(self, refused: McpError) -> McpServerInfo | None:
        """Try revision 2026-07-28 after ``initialize`` was ``refused``.

        ``None`` means the server does not speak it either, and the caller
        reports the original failure.

        Raises:
            McpError: the server speaks it but wants credentials.
        """
        if refused.kind != "jsonrpc" and not (
            refused.kind == "http" and refused.status in _NO_HANDSHAKE_STATUS
        ):
            return None
        self._modern = True
        self._protocol_version = MCP_MODERN_VERSION
        try:
            message, exchange = await self._call(
                self.build("server/discover", {}), "MCP server/discover"
            )
        except McpError as exc:
            self._modern = False
            self._protocol_version = None
            log.debug("MCP %s: %s", self.endpoint, exc)
            if exc.kind == "auth":
                self._state = "failed"
                self.failure = exc
                raise
            return None
        result = message["result"]
        supported = result.get("supportedVersions")
        if not isinstance(supported, list) or MCP_MODERN_VERSION not in supported:
            self._modern = False
            self._protocol_version = None
            return None
        meta = result.get("_meta")
        server_info = meta.get(MCP_META_SERVER) if isinstance(meta, Mapping) else None
        return self._ready(self._server_info(result, server_info, exchange))

    async def ensure_initialized(self) -> bool:
        """Initialize once (lazily, concurrency-safe). False if it failed."""
        if self._state == "new":
            async with self._lock:
                if self._state == "new":
                    try:
                        await self.initialize()
                    except McpError as exc:
                        log.debug("MCP %s initialize failed: %s", self.endpoint, exc)
        return self._state == "ready"

    async def _reinitialize(self, generation: int) -> bool:
        async with self._lock:
            if self._generation != generation:
                return self._state == "ready"  # another task already did it
            if self._reinitialized >= MAX_REINITIALIZE:
                return False
            self._reinitialized += 1
            log.debug("MCP %s session expired; initializing again", self.endpoint)
            try:
                await self.initialize()
            except McpError:
                return False
            return True

    @staticmethod
    def _expired(exchange: Exchange) -> bool:
        return exchange.status == 404 and any(
            k.lower() == MCP_SESSION_HEADER.lower() for k in exchange.spec.headers
        )

    # ------------------------------------------------------------- sending

    async def send(self, spec: RequestSpec, *, via: SendFn | None = None) -> Exchange:
        """Send a prepared MCP request on this session (resending once on expiry).

        ``via`` defaults to the client's own ``send``; the engine passes the
        per-case sender so requests keep their attack-case tags.
        """
        via = via or self._send
        await self.ensure_initialized()
        generation = self._generation
        exchange = await via(self.prepare(spec))
        if self._expired(exchange) and await self._reinitialize(generation):
            exchange = await via(self.prepare(spec))
        return exchange

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None
    ) -> tuple[Mapping[str, Any], Exchange]:
        """Send one JSON-RPC request and return ``(response message, exchange)``.

        Raises:
            McpError: on transport, HTTP, protocol or JSON-RPC errors.
        """
        if not await self.ensure_initialized() and self.failure is not None:
            raise self.failure
        generation = self._generation
        spec = self.build(method, params)
        exchange = await self._send(spec)
        if self._expired(exchange) and await self._reinitialize(generation):
            spec = self.build(method, params)
            exchange = await self._send(spec)
        return self._parse(spec, exchange, method)

    async def list_tools(
        self, *, max_tools: int = MAX_MCP_TOOLS, max_pages: int = MAX_PAGES
    ) -> McpToolListing:
        """All tools of the server (following ``nextCursor``), within the caps.

        A failure on the first page raises :class:`McpError`; a failure on a
        later page returns what was read so far with a warning.
        """
        listing = McpToolListing()
        cursor: str | None = None
        seen: set[str] = set()
        for page in range(max_pages):
            params: dict[str, Any] = {} if cursor is None else {"cursor": cursor}
            try:
                message, exchange = await self.request("tools/list", params)
            except McpError as exc:
                if page == 0:
                    raise
                if exc.exchange is not None:
                    listing.exchanges.append(exc.exchange)
                listing.warnings.append(
                    f"MCP {self.endpoint}: tools/list page {page + 1} failed: {exc}"
                )
                listing.truncated = True
                return listing
            listing.exchanges.append(exchange)
            result = message["result"]
            tools = result.get("tools")
            if not isinstance(tools, list):
                if page == 0:
                    raise McpError(
                        "tools/list: result.tools is not a list",
                        kind="protocol",
                        exchange=exchange,
                    )
                break
            room = max_tools - len(listing.tools)
            listing.tools.extend(tools[:room])
            self._learn_param_headers(tools[:room])
            nxt = result.get("nextCursor")
            more = isinstance(nxt, str) and bool(nxt)
            if len(tools) > room or (more and len(listing.tools) >= max_tools):
                listing.truncated = True
                listing.warnings.append(
                    f"MCP {self.endpoint}: more than {max_tools} tools; the rest were not listed"
                )
                return listing
            if not more:
                return listing
            assert isinstance(nxt, str)
            if nxt in seen or len(nxt) > _MAX_CURSOR:
                listing.truncated = True
                listing.warnings.append(
                    f"MCP {self.endpoint}: tools/list returned a repeated or oversized cursor; stopped"
                )
                return listing
            seen.add(nxt)
            cursor = nxt
        listing.truncated = True
        listing.warnings.append(
            f"MCP {self.endpoint}: tools/list has more than {max_pages} pages; stopped"
        )
        return listing

    def _learn_param_headers(self, tools: Sequence[Any]) -> None:
        for tool in tools:
            name = tool.get("name") if isinstance(tool, Mapping) else None
            if isinstance(name, str):
                headers = mcp_param_headers(tool.get("inputSchema"))
                if headers:
                    self._param_headers[name] = headers

    def call_spec(self, name: str, arguments: Mapping[str, Any]) -> RequestSpec:
        """A ``tools/call`` request for ``name`` (safety decides if it is sent)."""
        return self.build("tools/call", {"name": name, "arguments": dict(arguments)})

    async def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Exchange:
        """Call tool ``name``. Non-read-only tools are refused in safe mode."""
        return await self.send(self.call_spec(name, arguments))


class McpSessions:
    """One :class:`McpClient` per ``(MCP endpoint, identity)`` for a scan.

    The planner tags requests it builds for MCP tools with
    :data:`MCP_ENDPOINT_TAG`; :meth:`route` sends those through the session of
    their identity (initializing it on first use) and passes every other
    request to ``via`` untouched.
    """

    def __init__(
        self,
        send: SendFn,
        endpoints: Sequence[str] = (),
        *,
        on_secret: SecretSink | None = None,
        client_version: str = __version__,
    ) -> None:
        self._send = send
        self._on_secret = on_secret
        self._client_version = client_version
        self._endpoints: list[str] = list(dict.fromkeys(endpoints))
        self._clients: dict[tuple[str, str | None], McpClient] = {}
        self._param_headers: dict[str, ParamHeaders] = {}

    @property
    def endpoints(self) -> list[str]:
        return list(self._endpoints)

    def add_endpoint(self, endpoint: str) -> None:
        if endpoint not in self._endpoints:
            self._endpoints.append(endpoint)

    def client(self, endpoint: str, identity: str | None = "default") -> McpClient:
        """The (cached) client of ``identity`` for ``endpoint``."""
        key = (endpoint, identity)
        client = self._clients.get(key)
        if client is None:
            client = McpClient(
                self._send,
                endpoint,
                identity=identity,
                on_secret=self._on_secret,
                client_version=self._client_version,
                param_headers=self._param_headers.setdefault(endpoint, {}),
            )
            if len(self._clients) < _MAX_CLIENTS:
                self._clients[key] = client
        return client

    def new_client(
        self, endpoint: str, identity: str | None = None, *, send: SendFn | None = None
    ) -> McpClient:
        """A fresh, uncached client (e.g. for an anonymous probe)."""
        return McpClient(
            send or self._send,
            endpoint,
            identity=identity,
            on_secret=self._on_secret,
            client_version=self._client_version,
            param_headers=self._param_headers.setdefault(endpoint, {}),
        )

    def handles(self, spec: RequestSpec) -> bool:
        """Whether ``spec`` was built for one of the MCP endpoints."""
        return spec.tags.get(MCP_ENDPOINT_TAG) in self._endpoints

    async def prepare(self, spec: RequestSpec) -> RequestSpec:
        """``spec`` with its identity's session headers (initializing it first)."""
        if not self.handles(spec):
            return spec
        client = self.client(spec.tags[MCP_ENDPOINT_TAG], spec.identity)
        await client.ensure_initialized()
        return client.prepare(spec)

    async def route(self, spec: RequestSpec, via: SendFn | None = None) -> Exchange:
        """Send ``spec``, through its MCP session when it targets an MCP endpoint."""
        via = via or self._send
        if not self.handles(spec):
            return await via(spec)
        client = self.client(spec.tags[MCP_ENDPOINT_TAG], spec.identity)
        return await client.send(spec, via=via)

    def routed(self, via: SendFn) -> SendFn:
        """A :data:`SendFn` that routes MCP requests and forwards the rest to ``via``."""

        async def send(spec: RequestSpec) -> Exchange:
            return await self.route(spec, via)

        return send


__all__ = [
    "MAX_PAGES",
    "MAX_REINITIALIZE",
    "MCP_ENDPOINT_TAG",
    "MCP_METHOD_TAG",
    "McpClient",
    "McpError",
    "McpServerInfo",
    "McpSessions",
    "McpToolListing",
]
