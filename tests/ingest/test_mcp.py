"""MCP ingestion: JSON/SSE parsing, effective text, tools -> endpoints."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from chaos_kitten.ingest.mcp import (
    MAX_MCP_TOOLS,
    call_envelope_schema,
    escape_hidden,
    find_response,
    mcp_effective_text,
    mcp_endpoint_path,
    mcp_message_text,
    mcp_surface,
    parse_mcp_messages,
    server_endpoint,
    tool_endpoints,
)

# --------------------------------------------------------------- parsing


def test_json_single_and_batch() -> None:
    one = {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert parse_mcp_messages(json.dumps(one), "application/json") == [one]
    batch = [one, {"jsonrpc": "2.0", "id": 2, "result": {"x": 1}}, "junk", 5]
    assert len(parse_mcp_messages(json.dumps(batch), "application/json")) == 2
    assert parse_mcp_messages("not json", "application/json") == []
    assert parse_mcp_messages("", None) == []
    assert parse_mcp_messages(None, None) == []


def test_sse_events() -> None:
    first = {"jsonrpc": "2.0", "method": "notifications/progress"}
    answer = {"jsonrpc": "2.0", "id": "7", "result": {"line": "a b"}}
    text = (
        ": comment\r\n\r\n"
        f"event: message\r\ndata: {json.dumps(first)}\r\n\r\n"
        "retry: 10\n"
        'data: {"jsonrpc": "2.0",\n'
        f'data:  "id": "7", "result": {json.dumps(answer["result"], ensure_ascii=False)}}}\n'
        "\n"
        "data: {broken\n\n"
        f"data: {json.dumps({'jsonrpc': '2.0', 'id': 9, 'result': {}})}"  # no final blank line
    )
    messages = parse_mcp_messages(text, "text/event-stream; charset=utf-8")
    assert [m.get("id") for m in messages] == [None, "7", 9]
    assert messages[1]["result"] == {"line": "a b"}
    # SSE without the content type is still recognized.
    assert len(parse_mcp_messages(text, "application/octet-stream")) == 3


def test_find_response_matches_ids_leniently() -> None:
    messages: list[dict[str, Any]] = [
        {"jsonrpc": "2.0", "method": "notifications/progress"},
        {"jsonrpc": "2.0", "id": True, "result": {"bool": True}},
        {"jsonrpc": "2.0", "id": "1", "result": {"ok": 1}},
    ]
    assert find_response(messages, 1) == messages[2]
    assert find_response(messages, "1") == messages[2]
    assert find_response(messages, 2) is None
    orphan = [
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse"}}
    ]
    assert find_response(orphan, 5) == orphan[0]
    assert find_response(orphan * 2, 5) is None


def test_hostile_bodies_never_raise() -> None:
    deep = "[" * 100_000 + "]" * 100_000
    assert parse_mcp_messages(deep, "application/json") == []
    assert parse_mcp_messages("data: " + deep + "\n\n", "text/event-stream") == []
    many = "".join(f'data: {{"id": {i}}}\n\n' for i in range(5_000))
    assert len(parse_mcp_messages(many, "text/event-stream")) == 1_000


def test_parsing_2mib_hostile_input_is_fast() -> None:
    two_mib = 2 * 1024 * 1024
    bodies = [
        ("data: " + "x" * 64 + "\n") * (two_mib // 71),  # endless data lines
        "\n" * two_mib,
        ":" + "a" * two_mib,
        "\r" * two_mib,
        '{"jsonrpc": "2.0", "id": 1, "result": {"content": ['
        + ",".join(['{"type": "text", "text": "a\\"b"}'] * 60_000)
        + "]}}",
    ]
    for body in bodies:
        assert len(body) >= two_mib * 0.9
        start = time.perf_counter()
        messages = parse_mcp_messages(body, "text/event-stream")
        parse_mcp_messages(body, "application/json")
        if messages:
            mcp_message_text(messages[0])
        assert time.perf_counter() - start < 5.0


# ---------------------------------------------------------------- effective text


def test_message_text_decodes_tool_output() -> None:
    result = {
        "content": [
            {"type": "text", "text": 'near "\'": syntax error'},
            {"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"},
            {
                "type": "resource",
                "resource": {"uri": "file:///x", "text": "root:x:0:0:root"},
            },
        ],
        "structuredContent": {"rows": [1, 2]},
        "isError": True,
    }
    text = mcp_message_text({"jsonrpc": "2.0", "id": 1, "result": result})
    assert text.splitlines() == [
        'near "\'": syntax error',
        "root:x:0:0:root",
        '{"rows": [1, 2]}',
    ]
    error = {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -1, "message": "boom", "data": {"d": 1}},
    }
    assert mcp_message_text(error) == 'boom\n{"d": 1}'
    other = {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}
    assert mcp_message_text(other) == '{"tools": []}'


def test_effective_text_through_json_escaping_and_sse() -> None:
    message = {
        "jsonrpc": "2.0",
        "id": 4,
        "result": {"content": [{"type": "text", "text": 'near "\'": syntax error'}]},
    }
    raw = json.dumps(message)
    assert 'near "' not in raw  # escaped on the wire
    request = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}}
    assert (
        mcp_effective_text(raw, "application/json", request)
        == 'near "\'": syntax error'
    )
    sse = f"event: message\ndata: {raw}\n\n"
    assert (
        mcp_effective_text(sse, "text/event-stream", request)
        == 'near "\'": syntax error'
    )
    assert (
        mcp_effective_text(raw, "application/json", {"id": 4}) is None
    )  # not JSON-RPC
    assert mcp_effective_text(raw, "application/json", {**request, "id": 5}) is None


# ------------------------------------------------------------------ tools


def _tool(name: Any, **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "description": "Get the weather.",
        "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}},
        **extra,
    }


def test_tool_endpoints_map_tools() -> None:
    raw: list[Any] = [
        _tool("get_weather", title="Weather", annotations={"readOnlyHint": True}),
        _tool(
            "ns/tool.v2", annotations={"readOnlyHint": "true", "destructiveHint": "no"}
        ),
        _tool("bad name"),
        _tool(None),
        _tool("x" * 200),
        "not an object",
        _tool("get_weather"),
    ]
    endpoints, warnings = tool_endpoints(raw, endpoint="/mcp")
    assert [e.key for e in endpoints] == [
        "POST /mcp#tool.get_weather",
        "POST /mcp#tool.ns/tool.v2",
    ]
    first = endpoints[0]
    assert first.method == "POST" and first.path == "/mcp" and first.source == "mcp"
    assert first.parameters == [] and first.tags == ["mcp"]
    assert first.mcp is not None and first.mcp.read_only_hint
    assert first.summary == "Weather"
    assert first.request_body is not None
    assert first.request_body.json_schema == call_envelope_schema(
        "get_weather", raw[0]["inputSchema"]
    )
    # Non-boolean hints are dropped: the tool counts as possibly destructive.
    second = endpoints[1].mcp
    assert second is not None and second.annotations == {}
    assert not second.read_only_hint and second.destructive_hint
    assert len(warnings) == 5 and any("duplicate" in w for w in warnings)


def test_absolute_endpoints_and_server_endpoint() -> None:
    endpoints, _ = tool_endpoints(
        [_tool("echo")], endpoint="http://mcp.test/mcp-secure"
    )
    assert endpoints[0].path == "/mcp-secure"
    assert endpoints[0].key == "POST http://mcp.test/mcp-secure#tool.echo"
    server = server_endpoint(
        "/mcp",
        server_info={"name": "lab", "version": "1.0", "extra": "x"},
        capabilities=["tools", "logging", 3],  # type: ignore[list-item]
        protocol_version="2025-06-18",
    )
    assert server.key == "POST /mcp" and server.mcp is not None
    assert server.mcp.kind == "server"
    assert server.mcp.server_info == {"name": "lab", "version": "1.0"}
    assert server.mcp.capabilities == ["logging", "tools"]
    surface = mcp_surface([server, *endpoints])
    assert surface.spec_format == "mcp" and surface.title == "lab"
    assert surface.servers == ["/mcp"]
    assert mcp_endpoint_path("/mcp?x=1") == "/mcp"


def test_hidden_characters_are_made_visible() -> None:
    hidden = "Adds.​‮\U000e0041 done"
    endpoints, _ = tool_endpoints([_tool("t", description=hidden)], endpoint="/mcp")
    assert endpoints[0].description == "Adds.<U+200B><U+202E><U+E0041> done"
    assert escape_hidden("plain") == "plain"


def test_schemas_and_counts_are_bounded() -> None:
    deep: dict[str, Any] = {"type": "object"}
    node = deep
    for _ in range(100):
        node["properties"] = {"a": {"type": "object"}}
        node = node["properties"]["a"]
    endpoints, warnings = tool_endpoints(
        [_tool("deep", inputSchema=deep)], endpoint="/mcp"
    )
    assert endpoints[0].mcp is not None
    assert endpoints[0].mcp.input_schema == {"type": "object"}
    assert "too large" in warnings[0]

    many = [_tool(f"t{i}") for i in range(MAX_MCP_TOOLS + 50)]
    endpoints, warnings = tool_endpoints(many, endpoint="/mcp")
    assert len(endpoints) == MAX_MCP_TOOLS
    assert any(f"more than {MAX_MCP_TOOLS}" in w for w in warnings)

    junk = [_tool(f"bad name {i}") for i in range(100)]
    _, warnings = tool_endpoints(junk, endpoint="/mcp")
    assert len(warnings) <= 22


@pytest.mark.parametrize("value", [None, 5, "x", ["a"]])
def test_non_object_schemas_become_empty_objects(value: Any) -> None:
    endpoints, _ = tool_endpoints([_tool("t", inputSchema=value)], endpoint="/mcp")
    assert endpoints[0].mcp is not None
    assert endpoints[0].mcp.input_schema == {"type": "object"}
