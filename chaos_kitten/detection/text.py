"""What oracles read from a response: one definition shared by every check.

Responses reach the checks in many shapes: plain text, HTML, JSON (where quotes
and newlines are escaped), Server-Sent-Events streams (where a chat answer is
split into deltas) and MCP JSON-RPC results (where the tool output sits inside
``result.content[].text``). Two helpers turn an :class:`Exchange` into text:

* :func:`response_text` — the response *content*: the decoded tool output for
  an MCP / JSON-RPC call (see :func:`chaos_kitten.ingest.mcp.mcp_message_text`),
  otherwise the raw body. Use it to compare responses (similarity) or to parse
  them.
* :func:`effective_text` — what an *oracle* matches signatures, markers and
  canaries against: :func:`response_text` followed by every string decoded from
  it when it is JSON or an SSE stream (:func:`decoded_strings`) and by the text
  of streamed deltas re-assembled per JSON path (:func:`stream_text`). So a
  ``near "x": syntax error`` inside a JSON string, a ``### Instructions``
  heading behind an escaped newline, or a token an LLM streamed in two chunks
  all match, whatever the transport.

Both are pure, bounded and never raise: decoding is skipped above
:data:`MAX_DECODE_CHARS`, the JSON walk is iterative with node, string and
character budgets, and recent results are cached (checks read the same
baseline many times).
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any, Final

from chaos_kitten.ingest.mcp import looks_like_sse, mcp_effective_text, sse_data
from chaos_kitten.models.http import Exchange, JsonBody

#: Bodies longer than this are not JSON-decoded (the raw text is still used).
MAX_DECODE_CHARS: Final = 1024 * 1024
#: Strings collected from one body, and their total size.
_MAX_DECODED_STRINGS: Final = 4096
_MAX_DECODED_CHARS: Final = 512 * 1024
#: Containers visited while walking one decoded document.
_MAX_NODES: Final = 50_000
#: Events decoded from one Server-Sent-Events stream.
_MAX_SSE_EVENTS: Final = 2048
#: Distinct JSON paths re-assembled by :func:`stream_text`.
_MAX_STREAM_PATHS: Final = 256

_Path = tuple[Any, ...]


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _walk(document: Any, budget: list[int]) -> list[tuple[_Path, str]]:
    """``(json path, string)`` leaves of ``document`` in document order (capped).

    ``budget`` is ``[strings_left, chars_left]``, shared across documents.
    """
    out: list[tuple[_Path, str]] = []
    stack: list[tuple[_Path, Any]] = [((), document)]
    nodes = 0
    while stack and budget[0] > 0 and budget[1] > 0:
        path, node = stack.pop()
        if isinstance(node, str):
            piece = node[: budget[1]]
            out.append((path, piece))
            budget[0] -= 1
            budget[1] -= len(piece)
            continue
        nodes += 1
        if nodes > _MAX_NODES:
            break
        if isinstance(node, dict):
            # Reverse so that the walk visits members in document order.
            items = list(node.items())
            stack.extend((path + (str(k),), v) for k, v in reversed(items))
        elif isinstance(node, list):
            stack.extend((path + (i,), v) for i, v in reversed(list(enumerate(node))))
    return out


def _documents(body: str) -> tuple[list[Any], bool]:
    """The JSON documents of ``body`` and whether it was an SSE stream."""
    if not body or len(body) > MAX_DECODE_CHARS:
        return [], False
    if body.lstrip()[:1] in ("{", "[", '"'):
        document = _loads(body)
        if document is not None:
            return [document], False
    if "data:" not in body or not looks_like_sse(body):
        return [], False
    documents: list[Any] = []
    for data in sse_data(body, limit=_MAX_SSE_EVENTS):
        document = _loads(data.strip())
        if document is not None:
            documents.append(document)
        elif "\n" in data:
            # Some servers put one JSON document per ``data:`` line of an event.
            documents.extend(
                doc for doc in map(_loads, data.split("\n")) if doc is not None
            )
    return documents, True


@lru_cache(maxsize=64)
def _decoded(body: str) -> tuple[tuple[str, ...], str]:
    documents, streamed = _documents(body)
    if not documents:
        return (), ""
    budget = [_MAX_DECODED_STRINGS, _MAX_DECODED_CHARS]
    leaves = [leaf for doc in documents for leaf in _walk(doc, budget)]
    strings = tuple(text for _, text in leaves)
    if not streamed:
        return strings, ""
    # Streamed deltas: the same JSON path in several events, concatenated in
    # stream order, is what a chat client shows the user.
    per_path: dict[_Path, list[str]] = {}
    for path, text in leaves:
        parts = per_path.get(path)
        if parts is None:
            if len(per_path) >= _MAX_STREAM_PATHS:
                continue
            parts = per_path[path] = []
        parts.append(text)
    joined = [
        "".join(parts) for parts in per_path.values() if len(parts) > 1 and any(parts)
    ]
    return strings, "\n".join(joined)


def decoded_strings(body: str) -> list[str]:
    """String values of a JSON body or of the JSON ``data`` events of an SSE body.

    Returns ``[]`` for bodies that are neither, that exceed
    :data:`MAX_DECODE_CHARS`, or that cannot be parsed. Never raises.
    """
    return list(_decoded(body or "")[0])


def stream_text(body: str) -> str:
    """The streamed text of an SSE body: string deltas re-assembled per JSON path.

    ``data: {"delta": "Hel"}`` / ``data: {"delta": "lo"}`` gives ``"Hello"``
    (one line per JSON path that occurs in several events). ``""`` for
    anything that is not an SSE stream of JSON events.
    """
    return _decoded(body or "")[1]


def text_forms(text: str) -> str:
    """``text`` followed by its decoded JSON / SSE strings and streamed text."""
    strings, streamed = _decoded(text or "")
    if not strings and not streamed:
        return text
    return "\n".join([text, *strings, *([streamed] if streamed else [])])


def response_text(exchange: Exchange | None) -> str:
    """The response content of ``exchange`` (``""`` if none), for comparisons.

    The body; for an MCP ``tools/call`` (any JSON-RPC request) the decoded
    tool output instead, so signatures match through JSON escaping. Read
    ``exchange.response.body`` for the raw wire form.
    """
    if exchange is None or exchange.response is None:
        return ""
    body = exchange.response.body or ""
    request = exchange.spec.body
    if isinstance(request, JsonBody) and isinstance(request.value, dict):
        text = mcp_effective_text(body, exchange.response.content_type, request.value)
        if text is not None:
            return text
    return body


def effective_text(exchange: Exchange | None) -> str:
    """The text an oracle matches (see the module docstring); ``""`` if none."""
    return text_forms(response_text(exchange))


__all__ = [
    "MAX_DECODE_CHARS",
    "decoded_strings",
    "effective_text",
    "response_text",
    "stream_text",
    "text_forms",
]
