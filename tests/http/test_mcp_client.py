"""MCP client (Streamable HTTP) on the executor: handshake, sessions, safety, scope."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from chaos_kitten.http.mcp import (
    MAX_REINITIALIZE,
    McpClient,
    McpError,
    McpSessions,
)
from chaos_kitten.http.redaction import REDACTED
from chaos_kitten.http.safety import MCP_STATE_REASON, SafetyPolicy
from chaos_kitten.ingest.mcp import MCP_ENDPOINT_TAG, mcp_effective_text
from chaos_kitten.models.http import ErrorKind, JsonBody, RawBody, RequestSpec
from tests._mcp_server import (
    BASE_URL,
    Endpoint,
    McpServer,
    Tool,
    config_for,
    text_result,
)


def _register_all(executor: Any, endpoint: str = "/mcp") -> None:
    """What discovery does: only provably read-only tools may be called."""
    for name in ("get_weather", "lookup_order", "add_numbers", "fetch_url"):
        executor.safety.register_mcp_tool(endpoint, name, read_only=True)
    for name in ("purge_notes", "update_profile"):
        executor.safety.register_mcp_tool(endpoint, name, read_only=False)


# ------------------------------------------------------------------ handshake


@pytest.mark.parametrize("mode", ["json", "sse"])
async def test_handshake_then_requests_carry_session_and_version(mode: str) -> None:
    server = McpServer(Endpoint(mode=mode))
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        info = await client.initialize()
        assert info.protocol_version == "2025-06-18"
        assert info.server_info["name"] == "test-mcp"
        assert info.capabilities == ["tools"]
        assert info.stateful and client.session_id
        listing = await client.list_tools()
    assert [t["name"] for t in listing.tools][:2] == ["get_weather", "lookup_order"]
    init, note, tools_list = server.requests[:3]
    assert init.body["method"] == "initialize"
    assert init.body["params"]["protocolVersion"] == "2025-06-18"
    assert init.body["params"]["clientInfo"]["name"] == "chaos-kitten"
    assert note.body == {"jsonrpc": "2.0", "method": "notifications/initialized"}
    for seen in server.requests:
        assert seen.headers["accept"] == "application/json, text/event-stream"
        assert seen.headers["content-type"].startswith("application/json")
    assert "mcp-session-id" not in init.headers
    assert tools_list.headers["mcp-session-id"] == client.session_id
    assert tools_list.headers["mcp-protocol-version"] == "2025-06-18"
    # JSON-RPC ids are never reused within the session.
    ids = [s.body["id"] for s in server.requests if "id" in s.body]
    assert len(ids) == len(set(ids))


async def test_sse_keeps_the_message_whose_id_matches() -> None:
    server = McpServer(Endpoint(mode="sse"))
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        message, exchange = await client.request("tools/list", {})
    assert exchange.response is not None
    assert exchange.response.content_type == "text/event-stream"
    assert "notifications/progress" in exchange.response.body
    assert isinstance(message["result"]["tools"], list)


async def test_stateless_server() -> None:
    server = McpServer(Endpoint(stateful=False))
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        info = await client.initialize()
        listing = await client.list_tools()
    assert not info.stateful and client.session_id is None
    assert len(listing.tools) == 6
    assert all("mcp-session-id" not in s.headers for s in server.requests)


async def test_pagination_follows_next_cursor_with_caps() -> None:
    server = McpServer(Endpoint(page_size=2))
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        listing = await client.list_tools()
        assert len(listing.tools) == 6 and not listing.truncated
        assert len(listing.exchanges) == 3
        cursors = [
            s.body["params"].get("cursor")
            for s in server.requests
            if s.body.get("method") == "tools/list"
        ]
        assert cursors == [None, "2", "4"]

        capped = await client.list_tools(max_tools=3)
        assert len(capped.tools) == 3 and capped.truncated
        assert "more than 3 tools" in capped.warnings[0]

        server.repeat_cursor = True
        looping = await client.list_tools()
        assert looping.truncated and "repeated" in looping.warnings[0]
        assert len(looping.exchanges) == 2


async def test_expired_session_is_reinitialized_once() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        _register_all(executor)
        client = McpClient(executor.send, "/mcp")
        await client.initialize()
        first = client.session_id
        server.expire()
        message, _ = await client.request("tools/list", {})
        assert message["result"]["tools"]
        assert client.session_id != first
        assert server.initializations == 2

        server.expire()  # also for prepared tool calls
        exchange = await client.call_tool("get_weather", {"city": "Paris"})
        assert exchange.status == 200 and server.initializations == 3
        assert server.called() == ["get_weather"]


async def test_reinitialization_is_bounded() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        await client.initialize()
        for _ in range(MAX_REINITIALIZE + 3):
            server.expire()
            try:
                await client.request("tools/list", {})
            except McpError as exc:
                assert exc.status == 404
    assert server.initializations == 1 + MAX_REINITIALIZE


async def test_errors_are_classified() -> None:
    server = McpServer(Endpoint(token="s3cret-token-value"))
    async with server.executor(config_for()) as executor:
        with pytest.raises(McpError) as auth:
            await McpClient(executor.send, "/mcp").initialize()
        assert auth.value.kind == "auth" and auth.value.status == 401
        with pytest.raises(McpError) as missing:
            await McpClient(executor.send, "/nowhere").initialize()
        assert missing.value.kind == "http"
    rpc = McpServer()
    async with rpc.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        with pytest.raises(McpError) as jsonrpc:
            await client.request("resources/list", {})
        assert jsonrpc.value.kind == "jsonrpc" and "Method not found" in str(
            jsonrpc.value
        )
    async with rpc.executor(config_for(safety={"dry_run": True})) as executor:
        with pytest.raises(McpError) as dry:
            await McpClient(executor.send, "/mcp").initialize()
        assert dry.value.kind == "dry_run"


# ---------------------------------------------------------------- redaction


async def test_session_ids_and_tokens_are_redacted() -> None:
    token = "alice-token-for-tests"
    server = McpServer(Endpoint(token=token))
    config = config_for(
        auth={"identities": {"default": {"type": "bearer", "token": token}}}
    )
    async with server.executor(config) as executor:
        sessions = McpSessions(
            executor.send, ["/mcp"], on_secret=executor.redactor.add_secret
        )
        client = sessions.client("/mcp")
        info = await client.initialize()
        session = client.session_id
        assert session is not None
        message, exchange = await client.request("tools/list", {})
    # The handshake answer was recorded before the id was known: masked after.
    init = info.exchanges[0]
    assert init.response is not None
    assert init.response.header("Mcp-Session-Id") == REDACTED
    assert session not in json.dumps(init.model_dump(mode="json"))
    assert message["result"]["tools"]
    assert exchange.request is not None
    sent = dict(exchange.request.headers)
    shown = {k.lower(): v for k, v in sent.items()}
    assert shown["mcp-session-id"] == REDACTED
    assert token not in json.dumps(exchange.model_dump(mode="json"))
    assert session not in json.dumps(exchange.model_dump(mode="json"))
    # ...but the server received the real values.
    assert server.requests[-1].headers["mcp-session-id"] == session
    assert server.requests[-1].headers["authorization"] == f"Bearer {token}"


# ------------------------------------------------------------------- safety


def _envelope(name: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": name, "arguments": {}},
    }


def _call(name: Any, *, path: str = "/mcp") -> RequestSpec:
    return RequestSpec(method="POST", path=path, body=JsonBody(value=_envelope(name)))


def test_safety_gate_unit() -> None:
    policy = SafetyPolicy()
    policy.register_mcp_tool("/mcp", "get_weather", read_only=True)
    policy.register_mcp_tool("/mcp", "purge_notes", read_only=False)
    policy.register_mcp_tool("http://mcp.test/other", "shared", read_only=True)
    policy.register_mcp_tool("/other", "shared", read_only=False)  # deny wins

    assert policy.check(_call("get_weather")).allowed
    assert policy.check(_call("get_weather", path="/MCP/")).allowed
    for name in ("purge_notes", "never_listed", None, 7):
        decision = policy.check(_call(name))
        assert not decision.allowed and decision.kind == ErrorKind.SAFETY_BLOCKED
        assert MCP_STATE_REASON in decision.reason
    # Registered read-only on another path only.
    assert not policy.check(_call("get_weather", path="/elsewhere")).allowed
    assert not policy.check(_call("shared", path="/other")).allowed
    # Batches, method spelling and raw bodies.
    batch = RequestSpec(
        method="POST",
        path="/mcp",
        body=JsonBody(value=[_envelope("get_weather"), _envelope("purge_notes")]),
    )
    assert not policy.check(batch).allowed
    sneaky = RequestSpec(
        method="POST",
        path="/mcp",
        body=JsonBody(value={**_envelope("purge_notes"), "method": " TOOLS/CALL "}),
    )
    assert not policy.check(sneaky).allowed
    raw = RequestSpec(
        method="POST",
        path="/mcp",
        body=RawBody(
            content=json.dumps(_envelope("purge_notes")),
            content_type="application/json",
        ),
    )
    assert not policy.check(raw).allowed
    broken = RequestSpec(
        method="POST",
        path="/mcp",
        body=RawBody(
            content='{"method": "tools/call", "params": ', content_type="text/plain"
        ),
    )
    assert not policy.check(broken).allowed
    # initialize / tools/list / other bodies are never affected.
    for method in ("initialize", "tools/list", "notifications/initialized"):
        spec = RequestSpec(
            method="POST",
            path="/mcp",
            body=JsonBody(value={"jsonrpc": "2.0", "id": 1, "method": method}),
        )
        assert policy.check(spec).allowed
    # Destructive mode allows every call.
    assert SafetyPolicy(destructive_mode=True).check(_call("purge_notes")).allowed


def test_safety_registry_is_keyed_by_origin_and_path() -> None:
    policy = SafetyPolicy(base_url="http://api.test/v1")
    assert policy.base_origin == "http://api.test:80"
    policy.register_mcp_tool("/mcp", "lookup", read_only=True)
    policy.register_mcp_tool("https://tools.test/mcp", "search", read_only=True)
    policy.register_mcp_tool("http://other.test:8080/mcp", "run", read_only=False)
    policy.register_mcp_tool("http://api.test/mcp", "run", read_only=True)

    def allowed(name: str, path: str = "/mcp", origin: str | None = None) -> bool:
        return policy.check(_call(name, path=path), origin=origin).allowed

    # A relative registration holds for the target's origin only.
    assert allowed("lookup")
    assert allowed("lookup", origin="http://api.test:80")
    assert not allowed("lookup", origin="http://other.test:8080")
    assert not allowed("lookup", origin="https://api.test:443")  # other scheme
    # An absolute registration holds for that scheme, host and port.
    assert allowed("search", origin="https://tools.test:443")
    assert allowed("search", path="https://tools.test/mcp")
    assert allowed("search", path="https://TOOLS.test:443/mcp/")
    assert not allowed("search")  # same path on the target: never listed there
    assert not allowed("search", origin="http://tools.test:80")
    # The same tool name on two servers: each keeps its own verdict.
    assert allowed("run")
    assert not allowed("run", origin="http://other.test:8080")
    assert not allowed("run", path="http://other.test:8080/mcp")


def test_safety_registry_without_a_base_url_keeps_relative_registrations() -> None:
    policy = SafetyPolicy()
    policy.register_mcp_tool("/mcp", "lookup", read_only=True)
    assert policy.check(_call("lookup")).allowed
    assert policy.check(_call("lookup"), origin="http://any.test:80").allowed


def test_redirect_hops_that_keep_the_body_are_rechecked() -> None:
    policy = SafetyPolicy(base_url=BASE_URL)
    policy.register_mcp_tool("/mcp", "get_weather", read_only=True)
    spec = _call("get_weather")
    origin = "http://mcp.test:80"
    same = policy.check_redirect(spec, ["/mcp/"], origin=origin, keeps_body=True)
    assert same.allowed
    moved = policy.check_redirect(spec, ["/admin/mcp"], origin=origin, keeps_body=True)
    assert not moved.allowed and MCP_STATE_REASON in moved.reason
    away = policy.check_redirect(
        spec, ["/mcp"], origin="http://evil.test:80", keeps_body=True
    )
    assert not away.allowed
    # A 303 (or 301/302 of a POST) turns into a body-less GET: path rules only.
    assert policy.check_redirect(
        spec, ["/admin/mcp"], origin=origin, keeps_body=False
    ).allowed
    assert (
        SafetyPolicy(destructive_mode=True)
        .check_redirect(spec, ["/admin/mcp"], origin=origin, keeps_body=True)
        .allowed
    )


@pytest.mark.parametrize(("status", "reached"), [(307, False), (303, True)])
async def test_executor_rechecks_mcp_calls_on_redirect(
    status: int, reached: bool
) -> None:
    import httpx

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.url.path == "/mcp":
            return httpx.Response(status, headers={"location": "/admin/mcp"})
        return httpx.Response(200, json={"ok": True})

    from chaos_kitten.http import HttpExecutor

    config = config_for(executor={"follow_redirects": True})
    async with HttpExecutor(config, transport=httpx.MockTransport(handler)) as ex:
        ex.safety.register_mcp_tool("/mcp", "get_weather", read_only=True)
        exchange = await ex.send(_call("get_weather"))
    if reached:
        assert seen == ["POST /mcp", "GET /admin/mcp"]
        assert exchange.status == 200
    else:
        assert seen == ["POST /mcp"]
        assert exchange.error_kind == ErrorKind.SAFETY_BLOCKED
        assert "redirect to" in (exchange.error or "")


async def test_state_changing_tools_are_never_called_in_safe_mode() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        _register_all(executor)
        client = McpClient(executor.send, "/mcp")
        await client.initialize()
        results = {
            name: await client.call_tool(name, {})
            for name in ("purge_notes", "update_profile", "unknown_tool", "get_weather")
        }
    for name in ("purge_notes", "update_profile", "unknown_tool"):
        assert results[name].error_kind == ErrorKind.SAFETY_BLOCKED
    assert results["get_weather"].ok
    assert server.called() == ["get_weather"]


async def test_destructive_mode_allows_every_tool() -> None:
    server = McpServer()
    async with server.executor(
        config_for(safety={"destructive_mode": True})
    ) as executor:
        client = McpClient(executor.send, "/mcp")
        await client.initialize()
        for name in ("purge_notes", "update_profile"):
            assert (await client.call_tool(name, {})).ok
    assert server.called() == ["purge_notes", "update_profile"]


# -------------------------------------------------------------------- scope


def test_out_of_scope_mcp_url_is_rejected_by_the_config() -> None:
    with pytest.raises(ValidationError, match="out of scope"):
        config_for(target={"mcp_endpoints": ["http://evil.example/mcp"]})
    config = config_for(
        target={"mcp_endpoints": ["/mcp", f"{BASE_URL}/mcp", "/mcp"]},
    )
    assert config.target.mcp_endpoints == ["/mcp", f"{BASE_URL}/mcp"]
    for bad in (["mcp"], [""], ["//evil.example/mcp"], ["/a b"], ["/m#x"], ["/{x}"]):
        with pytest.raises(ValidationError):
            config_for(target={"mcp_endpoints": bad})
    with pytest.raises(ValidationError, match="at most 20"):
        config_for(target={"mcp_endpoints": [f"/m{i}" for i in range(21)]})


async def test_out_of_scope_absolute_endpoint_is_never_contacted() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        with pytest.raises(McpError) as exc:
            await McpClient(executor.send, "http://evil.example/mcp").initialize()
    assert exc.value.kind == "blocked"
    assert exc.value.exchange is not None
    assert exc.value.exchange.error_kind == ErrorKind.SCOPE_BLOCKED
    assert server.requests == []


async def test_absolute_in_scope_endpoint_works() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, f"{BASE_URL}/mcp")
        await client.initialize()
        listing = await client.list_tools()
    assert len(listing.tools) == 6


# ------------------------------------------------------------------ routing


async def test_sessions_route_by_endpoint_tag_and_identity() -> None:
    token = "bob-token-for-tests"
    server = McpServer(Endpoint(token=token, anonymous_tools={"get_weather"}))
    config = config_for(
        auth={"identities": {"default": {"type": "bearer", "token": token}}}
    )
    async with server.executor(config) as executor:
        _register_all(executor)
        sessions = McpSessions(
            executor.send, ["/mcp"], on_secret=executor.redactor.add_secret
        )
        default = sessions.client("/mcp", "default")
        anonymous = sessions.client("/mcp", None)
        assert sessions.client("/mcp", "default") is default

        call = _call("lookup_order").model_copy(
            update={"tags": {MCP_ENDPOINT_TAG: "/mcp"}, "identity": "default"}
        )
        routed = await sessions.route(call)
        assert routed.ok and default.ready and not anonymous.ready
        anon_call = call.model_copy(
            update={"identity": None, "body": _call("get_weather").body}
        )
        anon = await sessions.route(anon_call)
        assert anon.ok and anonymous.ready
        assert default.session_id != anonymous.session_id

        plain = RequestSpec(method="POST", path="/mcp", body=JsonBody(value={"x": 1}))
        assert not sessions.handles(plain)
        passthrough = await sessions.routed(executor.send)(plain)
        assert passthrough.status == 400  # sent as is, no session added
    assert "mcp-session-id" not in server.requests[-1].headers
    assert server.called() == ["lookup_order", "get_weather"]


async def test_effective_text_of_a_routed_tool_call_is_decoded() -> None:
    server = McpServer(Endpoint(mode="sse"))
    async with server.executor(config_for()) as executor:
        _register_all(executor)
        client = McpClient(executor.send, "/mcp")
        exchange = await client.call_tool("lookup_order", {"order_id": "A1'"})
    assert exchange.response is not None
    raw = exchange.response.body
    assert '\\"' in raw  # quotes are JSON-escaped on the wire
    body = exchange.spec.body
    assert isinstance(body, JsonBody)
    text = mcp_effective_text(raw, exchange.response.content_type, body.value)
    assert text == 'sqlite3.OperationalError: near "A1\'": syntax error'


async def test_tool_errors_are_results_not_failures() -> None:
    tool = Tool(
        "boom",
        "Fails.",
        {"x": {"type": "string"}},
        handler=lambda a: text_result("bad input", is_error=True),
    )
    server = McpServer(Endpoint(tools=[tool]))
    async with server.executor(config_for()) as executor:
        executor.safety.register_mcp_tool("/mcp", "boom", read_only=True)
        client = McpClient(executor.send, "/mcp")
        exchange = await client.call_tool("boom", {"x": "1"})
    assert exchange.ok and exchange.status == 200
