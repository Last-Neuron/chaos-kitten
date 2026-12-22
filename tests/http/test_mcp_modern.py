"""MCP revision 2026-07-28: no handshake, self-describing requests, mirrored headers."""

from __future__ import annotations

from typing import Annotated, Any

import httpx
import pytest
from pydantic import Field

from chaos_kitten.http import HttpExecutor
from chaos_kitten.http.mcp import McpClient, McpError, McpSessions
from chaos_kitten.ingest.mcp import (
    MCP_ENDPOINT_TAG,
    mcp_header_value,
    mcp_param_headers,
    mcp_param_values,
)
from chaos_kitten.models.http import Exchange, JsonBody, RequestSpec, ResponseRecord
from tests._mcp_server import (
    META,
    MODERN,
    Endpoint,
    McpServer,
    Tool,
    config_for,
    text_result,
)


def _region_tool() -> Tool:
    return Tool(
        "run_report",
        "Run a report in a region.",
        {
            "region": {"type": "string", "x-mcp-header": "Region"},
            "query": {"type": "string"},
        },
        handler=lambda a: text_result(f"{a.get('region')}: {a.get('query')}"),
    )


@pytest.mark.parametrize("mode", ["json", "sse"])
async def test_falls_forward_when_initialize_is_rejected(mode: str) -> None:
    server = McpServer(Endpoint(modern=True, mode=mode, page_size=2))
    async with server.executor(config_for()) as executor:
        executor.safety.register_mcp_tool("/mcp", "get_weather", read_only=True)
        client = McpClient(executor.send, "/mcp")
        info = await client.initialize()
        listing = await client.list_tools()
        called = await client.call_tool("get_weather", {"city": "Paris"})
    assert client.modern and client.ready
    assert info.protocol_version == MODERN
    assert info.server_info["name"] == "test-mcp"
    assert info.capabilities == ["tools"]
    assert not info.stateful
    assert len(listing.tools) == 6 and not listing.warnings
    assert called.status == 200 and server.called() == ["get_weather"]
    assert server.methods()[:3] == ["initialize", "server/discover", "tools/list"]
    assert "notifications/initialized" not in server.methods()
    for seen in server.requests[1:]:
        meta = seen.body["params"]["_meta"]
        assert meta[META + "protocolVersion"] == MODERN
        assert meta[META + "clientInfo"]["name"] == "chaos-kitten"
        assert meta[META + "clientCapabilities"] == {}
        assert seen.headers["mcp-method"] == seen.body["method"]
        assert "mcp-session-id" not in seen.headers


async def test_older_servers_see_nothing_new() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/mcp")
        await client.initialize()
        await client.list_tools()
    assert not client.modern
    assert "server/discover" not in server.methods()
    for seen in server.requests:
        assert "mcp-method" not in seen.headers
        assert "_meta" not in (seen.body.get("params") or {})


async def test_a_server_that_speaks_neither_keeps_the_first_error() -> None:
    server = McpServer()
    async with server.executor(config_for()) as executor:
        client = McpClient(executor.send, "/nowhere")
        with pytest.raises(McpError, match="MCP initialize failed with HTTP 404"):
            await client.initialize()
    assert server.methods() == ["initialize", "server/discover"]
    assert not client.modern and client.protocol_version is None


async def test_refused_credentials_are_not_a_protocol_problem() -> None:
    server = McpServer(Endpoint(modern=True, token="s3cret-token-value"))
    async with server.executor(config_for()) as executor:
        with pytest.raises(McpError) as refused:
            await McpClient(executor.send, "/mcp", identity=None).initialize()
    assert refused.value.kind == "auth"
    assert server.methods() == ["initialize"]


async def test_auth_that_only_guards_discover_is_reported_as_auth() -> None:
    answers = {
        "initialize": (400, '{"jsonrpc":"2.0","id":1,"error":{"code":-32020}}'),
        "server/discover": (401, "{}"),
    }
    seen: list[str] = []

    async def send(spec: RequestSpec) -> Any:
        assert isinstance(spec.body, JsonBody)
        seen.append(spec.body.value["method"])
        status, body = answers[seen[-1]]
        return Exchange(
            spec=spec,
            response=ResponseRecord(status=status, headers=[], body=body),
        )

    client = McpClient(send, "/mcp")
    with pytest.raises(McpError) as refused:
        await client.initialize()
    assert refused.value.kind == "auth" and seen == ["initialize", "server/discover"]
    assert client.failure is refused.value


async def test_planned_attacks_are_mirrored_for_every_identity() -> None:
    server = McpServer(Endpoint(modern=True, tools=[_region_tool()]))
    async with server.executor(config_for()) as executor:
        executor.safety.register_mcp_tool("/mcp", "run_report", read_only=True)
        sessions = McpSessions(executor.send, ["/mcp"])
        await sessions.client("/mcp").list_tools()
        payloads = [
            "us-west1",
            "x\r\nX-Injected: 1",
            " padded ",
            "日本",
            "=?base64?a?=",
        ]
        for payload in payloads:
            spec = RequestSpec(
                method="POST",
                path="/mcp",
                headers={"mcp-param-stale": "1"},
                body=JsonBody(
                    value={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "run_report",
                            "arguments": {"region": payload, "query": "q"},
                        },
                    }
                ),
                identity=None,  # not the identity that listed the tools
                tags={MCP_ENDPOINT_TAG: "/mcp"},
            )
            exchange = await sessions.route(spec)
            assert exchange.status == 200, exchange.response
    assert [args["region"] for _, args in server.calls] == payloads
    for request in server.requests:
        assert "x-injected" not in request.headers
        assert "mcp-param-stale" not in request.headers


async def test_official_sdk_server_accepts_the_requests() -> None:
    """The reference server validates every header and ``_meta`` field itself."""
    pytest.importorskip("mcp")
    from mcp.server import MCPServer

    calls: list[tuple[str, str]] = []
    sdk = MCPServer("sdk-server", version="9.9", instructions="Reports only.")

    @sdk.tool()
    def run_report(
        region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})],
        query: str,
    ) -> str:
        """Run a report in a region."""
        calls.append((region, query))
        return f"{region}: {query}"

    app = sdk.streamable_http_app(json_response=True, host="mcp.test")

    async def modern_only(scope: Any, receive: Any, send: Any) -> None:
        # The SDK also answers ``initialize``; a newer-only server refuses it.
        body = (message := await receive()).get("body", b"")
        if b'"initialize"' in body:
            start = {"type": "http.response.start", "status": 400, "headers": []}
            await send(start)
            await send({"type": "http.response.body", "body": b""})
            return
        pending = [message]

        async def replay() -> Any:
            return pending.pop() if pending else await receive()

        await app(scope, replay, send)

    transport = httpx.ASGITransport(app=modern_only)
    async with (
        app.router.lifespan_context(app),
        HttpExecutor(config_for(), transport=transport) as executor,
    ):
        executor.safety.register_mcp_tool("/mcp", "run_report", read_only=True)
        client = McpClient(executor.send, "/mcp")
        info = await client.initialize()
        listing = await client.list_tools()
        for region in ("eu", "' OR 1=1 --\n", "日本"):
            exchange = await client.call_tool(
                "run_report", {"region": region, "query": "q"}
            )
            assert exchange.status == 200, exchange.response
    assert client.modern and info.protocol_version == MODERN
    assert info.server_info["name"] == "sdk-server"
    assert info.instructions == "Reports only."
    assert [tool["name"] for tool in listing.tools] == ["run_report"]
    assert calls == [("eu", "q"), ("' OR 1=1 --\n", "q"), ("日本", "q")]


# -------------------------------------------------------------------- helpers


@pytest.mark.parametrize(
    ("value", "header"),
    [
        ("us-west1", "us-west1"),
        ("a b\tc", "a b\tc"),
        ("Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="),
        (" padded ", "=?base64?IHBhZGRlZCA=?="),
        ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
        ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="),
        ("\ud800", "=?base64?7aCA?="),
        ("", ""),
    ],
)
def test_header_values_follow_the_specification(value: str, header: str) -> None:
    assert mcp_header_value(value) == header


def test_param_headers_only_from_valid_annotations() -> None:
    def prop(name: Any, kind: str = "string") -> dict[str, Any]:
        return {"type": kind, "x-mcp-header": name}

    schema = {
        "type": "object",
        "properties": {
            "region": prop("Region"),
            "nested": {"type": "object", "properties": {"dry": prop("Dry", "boolean")}},
            "limit": prop("Limit", "integer"),
            "ratio": prop("Ratio", "number"),
            "bad": prop("Bad\r\nHost"),
            "empty": prop(""),
            "one": prop("Twice"),
            "two": prop("twice"),
            "list": {"type": "array", "items": prop("Item")},
        },
    }
    headers = mcp_param_headers(schema)
    assert headers == {
        "Mcp-Param-region": ("region",),
        "Mcp-Param-dry": ("nested", "dry"),
        "Mcp-Param-limit": ("limit",),
    }
    arguments = {"region": "eu", "nested": {"dry": True}, "limit": 2**60}
    assert mcp_param_values(headers, arguments) == {
        "Mcp-Param-region": "eu",
        "Mcp-Param-dry": "true",
    }
    assert mcp_param_values(headers, None) == {}
    assert mcp_param_headers("nonsense") == {}
