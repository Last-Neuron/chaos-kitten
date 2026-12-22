"""MCP (Model Context Protocol) servers as an API surface.

A Streamable HTTP MCP server exposes one HTTP endpoint (``/mcp``) that speaks
JSON-RPC 2.0. Its tools are the operations worth attacking, so this module
maps every entry of ``tools/list`` to an :class:`Endpoint`:

* method ``POST``, ``path`` = the MCP endpoint's URL path, ``source="mcp"``;
* ``Endpoint.mcp`` carries the tool (name, title, description, input/output
  schema, annotations), mirroring ``Endpoint.graphql``;
* ``Endpoint.key`` is ``"POST /mcp#tool.<name>"``;
* the request body is a JSON-RPC ``tools/call`` envelope whose
  ``params.arguments`` follow the tool's ``inputSchema``.

Each MCP endpoint also gets one *server* pseudo-operation (key
``"POST /mcp"``, ``McpTool.kind == "server"``) whose baseline request is a
``tools/list`` call. It anchors endpoint-wide checks (missing authentication,
CORS) and keeps an MCP-only scan meaningful when every tool is skipped.

The module also holds the pure parsing helpers the client and the detection
oracles share: JSON / Server-Sent-Events response parsing, response matching
by JSON-RPC id, and :func:`mcp_message_text`, the "effective text" of a tool
result that injection signatures are matched against.

Everything here treats server output as hostile: bounded sizes, bounded
schema depth, no regex backtracking, invisible characters made visible.
No network access happens in this module.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from typing import Any, Final
from urllib.parse import urlsplit

from chaos_kitten.models.surface import ApiSurface, Endpoint, McpTool, RequestBody

MCP_PROTOCOL_VERSION: Final = "2025-06-18"
"""Protocol revision the client asks for in ``initialize``."""

MCP_MODERN_VERSION: Final = "2026-07-28"
"""First revision without a handshake: every request describes itself."""

MCP_META_VERSION: Final = "io.modelcontextprotocol/protocolVersion"
MCP_META_CLIENT: Final = "io.modelcontextprotocol/clientInfo"
MCP_META_CAPABILITIES: Final = "io.modelcontextprotocol/clientCapabilities"
MCP_META_SERVER: Final = "io.modelcontextprotocol/serverInfo"

MCP_ACCEPT: Final = "application/json, text/event-stream"
"""``Accept`` header Streamable HTTP requires on every POST."""

MCP_SESSION_HEADER: Final = "Mcp-Session-Id"
MCP_PROTOCOL_HEADER: Final = "MCP-Protocol-Version"
MCP_METHOD_HEADER: Final = "Mcp-Method"
MCP_NAME_HEADER: Final = "Mcp-Name"
MCP_PARAM_PREFIX: Final = "Mcp-Param-"

MCP_ENDPOINT_TAG: Final = "mcp_endpoint"
"""Request tag naming the MCP endpoint a planner-built request belongs to."""

MAX_MCP_TOOLS: Final = 500
"""Cap on tools read from one server (``tools/list`` pagination stops here)."""

MAX_EFFECTIVE_TEXT: Final = 1_000_000
"""Cap on the characters :func:`mcp_message_text` returns."""

_MAX_MESSAGES: Final = 1_000
_MAX_WARNINGS: Final = 20
_MAX_PARSE_CHARS: Final = 16 * 1024 * 1024
_MAX_TEXT: Final = 4_000
_MAX_SCHEMA_DEPTH: Final = 24
_MAX_SCHEMA_NODES: Final = 5_000
_ANNOTATION_BOOLS: Final = (
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
)

# MCP tool-name guidance: 1-128 characters, case-sensitive, letters, digits,
# ``_``, ``-``, ``.`` and ``/``. ``:`` and ``@`` are tolerated because real
# servers namespace tools with them; anything else is skipped with a warning.
TOOL_NAME_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-/:@]{0,127}")

# Characters that render as nothing (or reorder text) in most UIs. They are
# escaped as ``<U+XXXX>`` wherever tool metadata is shown to a person.
HIDDEN_CHARS_RE: Final = re.compile(
    "[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁯ㅤ︀-️﻿ﾠ￹-￻\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


# --------------------------------------------------------------------------- text


def escape_hidden(text: str) -> str:
    """Return ``text`` with invisible / bidi-control characters as ``<U+XXXX>``."""
    return HIDDEN_CHARS_RE.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def _clean_text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    text = escape_hidden(value[: limit * 2]).strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or None


def mcp_endpoint_path(endpoint: str) -> str:
    """The URL path of a configured MCP endpoint (``/mcp`` for ``http://h/mcp``)."""
    if endpoint.startswith("/"):
        return endpoint.split("?", 1)[0] or "/"
    return urlsplit(endpoint).path or "/"


# ----------------------------------------------------------------------- JSON-RPC


def jsonrpc_method(value: Any) -> str | None:
    """The ``method`` of a JSON-RPC 2.0 request object, else ``None``."""
    if isinstance(value, Mapping) and value.get("jsonrpc") == "2.0":
        method = value.get("method")
        if isinstance(method, str):
            return method
    return None


def _id_key(value: Any) -> str | None:
    # bool is an int subclass: ``True == 1`` must not match id 1.
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    return str(value)


def _split_lines(text: str) -> list[str]:
    # SSE ends lines with CRLF, LF or CR. str.splitlines() would also split on
    # U+2028 and friends, which may legitimately occur inside JSON strings.
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _decode_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _collect(value: Any, out: list[dict[str, Any]]) -> None:
    if isinstance(value, dict):
        if len(out) < _MAX_MESSAGES:
            out.append(value)
    elif isinstance(value, list):
        for item in value[:_MAX_MESSAGES]:
            if isinstance(item, dict) and len(out) < _MAX_MESSAGES:
                out.append(item)


def sse_data(text: str, *, limit: int = _MAX_MESSAGES) -> list[str]:
    """The ``data`` payload of each event of a Server-Sent-Events stream.

    Follows the SSE parsing rules: events end at a blank line, ``data:``
    lines of one event are joined with newlines, one space after the colon is
    dropped, comments (``:``) and other fields are ignored, and a stream that
    ends without the final blank line still yields its last event. At most
    ``limit`` events are returned. Never raises.
    """
    out: list[str] = []
    data: list[str] = []
    for line in _split_lines(text):
        if not line:
            if data:
                out.append("\n".join(data))
                data = []
                if len(out) >= limit:
                    return out
            continue
        if line.startswith(":"):
            continue  # comment / keep-alive
        field, sep, value = line.partition(":")
        if field == "data":  # "data" without a colon is an empty data line
            data.append(value[1:] if sep and value.startswith(" ") else value)
    if data and len(out) < limit:
        out.append("\n".join(data))
    return out


def _parse_sse(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for data in sse_data(text):
        _collect(_decode_json(data), out)
        if len(out) >= _MAX_MESSAGES:
            break
    return out


def looks_like_sse(text: str) -> bool:
    """Whether ``text`` starts like a Server-Sent-Events stream."""
    return _looks_like_sse(text)


def _looks_like_sse(text: str) -> bool:
    head = text.lstrip()[:16]
    return head.startswith(("data:", "event:", "id:", ":", "retry:"))


def parse_mcp_messages(
    body: str | None, content_type: str | None = None
) -> list[dict[str, Any]]:
    """JSON-RPC messages in an MCP HTTP response body (JSON or SSE).

    Streamable HTTP servers answer a POST either with ``application/json``
    (one message or a batch) or with ``text/event-stream`` whose ``data:``
    lines carry the messages. Non-object items are dropped; at most 1000
    messages are returned. Never raises.
    """
    if not body:
        return []
    text = body[:_MAX_PARSE_CHARS]
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype == "text/event-stream":
        return _parse_sse(text)
    out: list[dict[str, Any]] = []
    _collect(_decode_json(text), out)
    if not out and _looks_like_sse(text):
        return _parse_sse(text)
    return out


def _is_response(message: Mapping[str, Any]) -> bool:
    return "result" in message or "error" in message


def find_response(
    messages: Iterable[Mapping[str, Any]], request_id: Any
) -> Mapping[str, Any] | None:
    """The response to ``request_id`` among ``messages``.

    Ids compare as strings (``1`` matches ``"1"``; booleans never match).
    When no message carries the id, a single response with ``id: null``
    (what servers send for errors they cannot attribute) is returned.
    """
    want = _id_key(request_id)
    orphans: list[Mapping[str, Any]] = []
    for message in messages:
        if not _is_response(message):
            continue
        got = message.get("id")
        if want is not None and _id_key(got) == want:
            return message
        if got is None:
            orphans.append(message)
    return orphans[0] if len(orphans) == 1 else None


# ---------------------------------------------- request headers (2026-07-28)

_HEADER_TOKEN_RE: Final = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}")
_MAX_PARAM_HEADERS: Final = 32
_MAX_SAFE_INTEGER: Final = 2**53 - 1


def mcp_header_value(text: str) -> str:
    """``text`` as an MCP request-metadata header value.

    Visible ASCII (and inner spaces or tabs) is sent as is. Anything else,
    and text that already looks encoded, becomes ``=?base64?...?=``, so a
    payload with a line break can never split the header.
    """
    plain = all(0x20 <= ord(ch) <= 0x7E or ch == "\t" for ch in text)
    marked = text.startswith("=?base64?") and text.endswith("?=")
    if plain and text == text.strip() and not marked:
        return text
    encoded = base64.b64encode(text.encode("utf-8", "surrogatepass")).decode("ascii")
    return f"=?base64?{encoded}?="


def mcp_param_headers(input_schema: Any) -> dict[str, tuple[str, ...]]:
    """``{header name: property path}`` for the ``x-mcp-header`` annotations.

    Follows ``properties`` only, as the specification requires. Annotations
    that break its rules (bad token, not a string, integer or boolean, a name
    used twice) are dropped: the tool is still worth testing.
    """
    out: dict[str, tuple[str, ...]] = {}
    clashes: set[str] = set()
    stack: list[tuple[tuple[str, ...], Any]] = [((), input_schema)]
    nodes = 0
    while stack and nodes < _MAX_SCHEMA_NODES:
        path, node = stack.pop()
        nodes += 1
        if not isinstance(node, Mapping) or len(path) > _MAX_SCHEMA_DEPTH:
            continue
        name = node.get("x-mcp-header")
        if (
            path
            and isinstance(name, str)
            and _HEADER_TOKEN_RE.fullmatch(name)
            and node.get("type") in ("string", "integer", "boolean")
        ):
            header = MCP_PARAM_PREFIX + name.lower()
            if header in out:
                clashes.add(header)
            elif len(out) < _MAX_PARAM_HEADERS:
                out[header] = path
        props = node.get("properties")
        if isinstance(props, Mapping):
            stack.extend(((*path, str(key)), sub) for key, sub in props.items())
    return {header: path for header, path in out.items() if header not in clashes}


def mcp_param_values(
    headers: Mapping[str, tuple[str, ...]], arguments: Any
) -> dict[str, str]:
    """The ``Mcp-Param-*`` headers that mirror ``arguments`` (absent ones omitted)."""
    out: dict[str, str] = {}
    for header, path in headers.items():
        value = arguments
        for key in path:
            value = value.get(key) if isinstance(value, Mapping) else None
        if isinstance(value, bool):
            out[header] = "true" if value else "false"
        elif isinstance(value, int) and abs(value) <= _MAX_SAFE_INTEGER:
            out[header] = str(value)
        elif isinstance(value, str):
            out[header] = mcp_header_value(value)
    return out


# ------------------------------------------------------------- effective text


def _json_text(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError, RecursionError):
        return ""


def _content_text(item: Any) -> str | None:
    if not isinstance(item, Mapping):
        return None
    kind = item.get("type")
    if kind == "text" and isinstance(item.get("text"), str):
        return str(item["text"])
    if kind == "resource":
        resource = item.get("resource")
        if isinstance(resource, Mapping) and isinstance(resource.get("text"), str):
            return str(resource["text"])
    return None


def mcp_message_text(message: Mapping[str, Any]) -> str:
    """The effective text of a JSON-RPC response, as an oracle should read it.

    For a tool result: the ``text`` of every ``content`` item (and the text of
    embedded resources), then ``structuredContent`` as JSON. For any other
    result: the result as JSON. For an error: ``error.message`` plus
    ``error.data``. The text is JSON-*decoded*, so signatures such as
    ``near "x": syntax error`` match although the wire form escaped the
    quotes. Capped at :data:`MAX_EFFECTIVE_TEXT` characters.

    ``isError: true`` is only a flag; the text is returned either way and it
    is the oracles' job to decide whether it proves anything.
    """
    parts: list[str] = []
    error = message.get("error")
    if isinstance(error, Mapping):
        if isinstance(error.get("message"), str):
            parts.append(str(error["message"]))
        data = error.get("data")
        if isinstance(data, str):
            parts.append(data)
        elif data is not None:
            parts.append(_json_text(data))
    result = message.get("result")
    if isinstance(result, Mapping):
        content = result.get("content")
        found = False
        if isinstance(content, list):
            for item in content[:_MAX_MESSAGES]:
                text = _content_text(item)
                if text is not None:
                    parts.append(text)
                    found = True
        if "structuredContent" in result:
            parts.append(_json_text(result["structuredContent"]))
            found = True
        if not found:
            parts.append(_json_text(result))
    elif result is not None:
        parts.append(_json_text(result))
    return "\n".join(parts)[:MAX_EFFECTIVE_TEXT]


@lru_cache(maxsize=32)
def _cached_effective_text(body: str, content_type: str, request_id: str) -> str | None:
    message = find_response(parse_mcp_messages(body, content_type), request_id)
    return None if message is None else mcp_message_text(message)


def mcp_effective_text(
    body: str | None, content_type: str | None, request: Any
) -> str | None:
    """Effective text of the response to the JSON-RPC ``request`` (a dict).

    Returns ``None`` when ``request`` is not a JSON-RPC request or the body
    holds no matching response; callers then fall back to the raw body.
    """
    if not body or jsonrpc_method(request) is None:
        return None
    request_id = _id_key(request.get("id"))
    if request_id is None:
        return None
    return _cached_effective_text(body, content_type or "", request_id)


# ------------------------------------------------------------------ tools -> API


class _TooLarge(Exception):
    pass


def _bounded_copy(value: Any, depth: int, budget: list[int]) -> Any:
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_SCHEMA_DEPTH:
        raise _TooLarge
    if isinstance(value, Mapping):
        return {str(k): _bounded_copy(v, depth + 1, budget) for k, v in value.items()}
    if isinstance(value, list):
        return [_bounded_copy(v, depth + 1, budget) for v in value]
    if isinstance(value, str):
        return value[:_MAX_TEXT]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:_MAX_TEXT]


def _schema(value: Any, what: str, warnings: list[str]) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    try:
        copied = _bounded_copy(value, 0, [_MAX_SCHEMA_NODES])
    except _TooLarge:
        warnings.append(
            f"{what} is too large or too deeply nested; it was replaced by an empty object schema"
        )
        return {"type": "object"}
    return copied if isinstance(copied, dict) else None


def _annotations(value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(value, Mapping):
        return out
    for key in _ANNOTATION_BOOLS:
        # Non-boolean hints are dropped: a missing readOnlyHint means "may
        # write" and a missing destructiveHint means "destructive", so a
        # malformed value can only make the tool look *more* dangerous.
        if isinstance(value.get(key), bool):
            out[key] = value[key]
    title = _clean_text(value.get("title"), 200)
    if title:
        out["title"] = title
    return out


def mcp_request_body(
    tool: McpTool, arguments: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """The JSON-RPC body that exercises ``tool``.

    ``tools/call`` with ``arguments`` for a tool; ``tools/list`` for the
    server pseudo-operation. The id is a placeholder: the MCP session
    assigns a fresh one when the request is sent.
    """
    if tool.kind == "server":
        return {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool.name, "arguments": dict(arguments or {})},
    }


def call_envelope_schema(name: str, input_schema: Mapping[str, Any]) -> dict[str, Any]:
    """JSON Schema of the ``tools/call`` request body for tool ``name``."""
    return {
        "type": "object",
        "required": ["jsonrpc", "id", "method", "params"],
        "properties": {
            "jsonrpc": {"type": "string", "enum": ["2.0"]},
            "id": {"type": "integer"},
            "method": {"type": "string", "enum": ["tools/call"]},
            "params": {
                "type": "object",
                "required": ["name", "arguments"],
                "properties": {
                    "name": {"type": "string", "enum": [name]},
                    "arguments": dict(input_schema),
                },
            },
        },
    }


def tool_endpoints(
    tools: Sequence[Any], *, endpoint: str
) -> tuple[list[Endpoint], list[str]]:
    """Map raw ``tools/list`` entries of one MCP endpoint to :class:`Endpoint` s.

    Tools with a missing or invalid name, or a name seen before, are skipped
    with a warning. At most :data:`MAX_MCP_TOOLS` tools are mapped.

    Returns:
        ``(endpoints, warnings)``.
    """
    path = mcp_endpoint_path(endpoint)
    endpoints: list[Endpoint] = []
    warnings: list[str] = []
    seen: set[str] = set()
    if len(tools) > MAX_MCP_TOOLS:
        warnings.append(
            f"MCP endpoint {endpoint} lists more than {MAX_MCP_TOOLS} tools; the rest were ignored"
        )
    for index, raw in enumerate(tools[:MAX_MCP_TOOLS]):
        if len(warnings) > _MAX_WARNINGS:
            warnings[-1] = (
                f"MCP endpoint {endpoint}: more problems with its tools were not reported"
            )
            break
        if not isinstance(raw, Mapping):
            warnings.append(
                f"MCP endpoint {endpoint}: tool #{index} is not an object; skipped"
            )
            continue
        name = raw.get("name")
        if not isinstance(name, str) or not TOOL_NAME_RE.fullmatch(name):
            shown = escape_hidden(str(name)[:60]) if name is not None else "(missing)"
            warnings.append(
                f"MCP endpoint {endpoint}: tool name {shown!r} is invalid; skipped"
            )
            continue
        if name in seen:
            warnings.append(
                f"MCP endpoint {endpoint}: duplicate tool {name!r}; only the first is used"
            )
            continue
        seen.add(name)
        what = f"MCP tool {name!r} inputSchema"
        input_schema = _schema(raw.get("inputSchema"), what, warnings)
        if input_schema is None:
            input_schema = {"type": "object"}
        output_schema = _schema(
            raw.get("outputSchema"), f"MCP tool {name!r} outputSchema", warnings
        )
        annotations = _annotations(raw.get("annotations"))
        title = _clean_text(raw.get("title"), 200) or annotations.get("title")
        description = _clean_text(raw.get("description"))
        summary = title or (
            description.split("\n", 1)[0][:200] if description else None
        )
        tool = McpTool(
            endpoint=endpoint,
            kind="tool",
            name=name,
            title=title,
            description=description,
            input_schema=input_schema,
            output_schema=output_schema,
            annotations=annotations,
        )
        endpoints.append(
            Endpoint(
                method="POST",
                path=path,
                operation_id=name,
                summary=summary,
                description=description,
                tags=["mcp"],
                request_body=RequestBody(
                    media_type="application/json",
                    schema=call_envelope_schema(name, input_schema),
                    required=True,
                ),
                response_codes=["200"],
                source="mcp",
                mcp=tool,
            )
        )
    return endpoints, warnings


def server_endpoint(
    endpoint: str,
    *,
    server_info: Mapping[str, Any] | None = None,
    capabilities: Iterable[str] = (),
    protocol_version: str | None = None,
) -> Endpoint:
    """The pseudo-operation for MCP ``endpoint`` itself (baseline: ``tools/list``)."""
    info = {
        key: text
        for key in ("name", "title", "version")
        if (text := _clean_text((server_info or {}).get(key), 200))
    }
    name = info.get("title") or info.get("name") or "MCP server"
    return Endpoint(
        method="POST",
        path=mcp_endpoint_path(endpoint),
        operation_id="tools/list",
        summary=f"{name} (MCP endpoint)",
        tags=["mcp"],
        request_body=RequestBody(
            media_type="application/json",
            schema={
                "type": "object",
                "properties": {"method": {"type": "string", "enum": ["tools/list"]}},
            },
            required=True,
        ),
        response_codes=["200"],
        source="mcp",
        mcp=McpTool(
            endpoint=endpoint,
            kind="server",
            server_info=info,
            capabilities=sorted({c for c in capabilities if isinstance(c, str)})[:32],
            protocol_version=protocol_version,
        ),
    )


def mcp_surface(
    endpoints: Sequence[Endpoint], warnings: Sequence[str] = ()
) -> ApiSurface:
    """An :class:`ApiSurface` for an MCP-only scan."""
    servers = [
        e.mcp.endpoint
        for e in endpoints
        if e.mcp is not None and e.mcp.kind == "server"
    ]
    titles = [
        e.mcp.server_info.get("title") or e.mcp.server_info.get("name")
        for e in endpoints
        if e.mcp is not None and e.mcp.kind == "server"
    ]
    names = [t for t in titles if t]
    return ApiSurface(
        title=", ".join(names[:5]) or "MCP server",
        spec_format="mcp",
        servers=servers,
        endpoints=list(endpoints),
        warnings=list(warnings),
    )


__all__ = [
    "HIDDEN_CHARS_RE",
    "MAX_EFFECTIVE_TEXT",
    "MAX_MCP_TOOLS",
    "MCP_ACCEPT",
    "MCP_ENDPOINT_TAG",
    "MCP_META_CAPABILITIES",
    "MCP_META_CLIENT",
    "MCP_META_SERVER",
    "MCP_META_VERSION",
    "MCP_METHOD_HEADER",
    "MCP_MODERN_VERSION",
    "MCP_NAME_HEADER",
    "MCP_PARAM_PREFIX",
    "MCP_PROTOCOL_HEADER",
    "MCP_PROTOCOL_VERSION",
    "MCP_SESSION_HEADER",
    "TOOL_NAME_RE",
    "call_envelope_schema",
    "escape_hidden",
    "find_response",
    "jsonrpc_method",
    "looks_like_sse",
    "mcp_effective_text",
    "mcp_endpoint_path",
    "mcp_header_value",
    "mcp_message_text",
    "mcp_param_headers",
    "mcp_param_values",
    "mcp_request_body",
    "mcp_surface",
    "parse_mcp_messages",
    "server_endpoint",
    "sse_data",
    "tool_endpoints",
]
