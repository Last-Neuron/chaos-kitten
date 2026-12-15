"""The shared oracle text helpers (chaos_kitten.detection.text)."""

from __future__ import annotations

import json
import time

import pytest

from chaos_kitten.detection.text import (
    MAX_DECODE_CHARS,
    decoded_strings,
    effective_text,
    response_text,
    stream_text,
    text_forms,
)
from chaos_kitten.models.http import Exchange, JsonBody, RequestSpec, ResponseRecord


def _exchange(body: str, *, request: object = None, ctype: str = "") -> Exchange:
    spec = RequestSpec(
        method="POST",
        path="/x",
        body=JsonBody(value=request) if request is not None else None,
    )
    headers = [("content-type", ctype)] if ctype else []
    return Exchange(
        spec=spec, response=ResponseRecord(status=200, headers=headers, body=body)
    )


def test_plain_text_is_returned_as_is() -> None:
    assert text_forms("hello") == "hello"
    assert effective_text(_exchange("<b>hi</b>")) == "<b>hi</b>"
    assert effective_text(None) == ""
    assert response_text(None) == ""


def test_json_strings_are_decoded_after_the_raw_body() -> None:
    body = json.dumps({"error": 'near "x": syntax error', "n": [1, {"m": "\\n#"}]})
    assert decoded_strings(body) == ['near "x": syntax error', "\\n#"]
    text = effective_text(_exchange(body))
    assert text.startswith(body)
    assert 'near "x": syntax error' in text


def test_sse_events_are_decoded_and_deltas_joined() -> None:
    stream = (
        ": keep-alive\n"
        'data: {"delta": "Hel"}\n\n'
        "event: message\n"
        'data: {"delta": "lo wor"}\n\n'
        'data: {"delta": "ld", "done": "yes"}\n'  # no final blank line
    )
    assert decoded_strings(stream) == ["Hel", "lo wor", "ld", "yes"]
    assert stream_text(stream) == "Hello world"
    assert "Hello world" in effective_text(_exchange(stream))


def test_one_json_document_per_data_line_is_tolerated() -> None:
    stream = 'data: {"a": "one"}\ndata: {"a": "two"}\n\n'
    assert decoded_strings(stream) == ["one", "two"]
    assert stream_text(stream) == "onetwo"


def test_non_sse_text_with_data_colon_is_not_decoded() -> None:
    body = 'The field is called data: {"a": "b"}'
    assert decoded_strings(body) == []
    assert stream_text(body) == ""


def test_mcp_tool_output_is_the_response_text() -> None:
    request = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "t", "arguments": {}},
    }
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {"content": [{"type": "text", "text": 'say "hi"'}]},
    }
    exchange = _exchange(json.dumps(message), request=request, ctype="application/json")
    assert response_text(exchange) == 'say "hi"'
    assert effective_text(exchange) == 'say "hi"'
    sse = f"event: message\ndata: {json.dumps(message)}\n\n"
    streamed = _exchange(sse, request=request, ctype="text/event-stream")
    assert response_text(streamed) == 'say "hi"'


@pytest.mark.parametrize(
    "body",
    [
        "{broken",
        "[" * 200_000 + "]" * 200_000,
        "x" * (MAX_DECODE_CHARS + 1),
        '"a' + "\\" * 10,
    ],
    ids=["broken", "deep", "huge", "bad-escape"],
)
def test_garbage_never_raises(body: str) -> None:
    assert decoded_strings(body) == []
    assert stream_text(body) == ""
    assert text_forms(body) == body


def test_decoding_is_bounded() -> None:
    many = "".join(f'data: {{"d": "{i}"}}\n\n' for i in range(10_000))
    started = time.perf_counter()
    strings = decoded_strings(many)
    assert len(strings) <= 2048
    wide = json.dumps({f"k{i}": {"a": [1, 2, {"b": "c"}]} for i in range(30_000)})
    decoded_strings(wide)
    assert time.perf_counter() - started < 2.0
