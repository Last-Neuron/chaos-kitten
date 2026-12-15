"""Plain-text views of recorded HTTP exchanges for human-readable reports.

Produces raw-HTTP-like text ("GET /x HTTP/1.1\\nHeader: v\\n\\nbody") with
credentials masked, bodies capped around the interesting part, and hostile
characters neutralised. The result is still *untrusted text*: renderers must
escape it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from chaos_kitten.models.http import (
    Exchange,
    MultipartBody,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.reporting._redact import mask_body, mask_header_value
from chaos_kitten.reporting._text import Excerpt, excerpt, json_text, neutralize
from chaos_kitten.reporting.poc import serialize_spec_body

__all__ = ["ExchangeText", "exchange_text"]

_PRETTY_JSON_MAX = 512 * 1024
_PRETTY_SSE_EVENTS = 3
_LINE_RE = re.compile(r"\r\n|\r|\n")


@dataclass(frozen=True)
class ExchangeText:
    """Display text for one exchange."""

    request: str
    request_omitted: int
    response: str | None
    response_omitted: int
    status: int | None
    reason: str
    error: str | None
    elapsed_ms: float | None
    url: str
    request_truncated_by_scanner: bool = False
    response_truncated_by_scanner: bool = False
    response_size: int = 0


def _header_lines(
    headers: Sequence[tuple[str, str]], keep: Collection[str]
) -> list[str]:
    return [
        f"{name}: {mask_header_value(name, value, keep)}" for name, value in headers
    ]


def _spec_request_lines(spec: RequestSpec) -> tuple[list[str], str]:
    path = spec.path
    for name, value in spec.path_params.items():
        path = path.replace("{" + name + "}", str(value))
    if spec.query:
        path += "?" + "&".join(f"{k}={v}" for k, v in spec.query)
    lines = [f"{spec.method.upper()} {path} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in spec.headers.items())
    if spec.cookies:
        lines.append(
            "Cookie: " + "; ".join(f"{k}={v}" for k, v in spec.cookies.items())
        )
    body, content_type = serialize_spec_body(spec)
    if content_type and not any(k.lower() == "content-type" for k in spec.headers):
        lines.append(f"Content-Type: {content_type}")
    if isinstance(spec.body, MultipartBody):
        parts = [f"[form field] {k}={v}" for k, v in spec.body.fields]
        parts += [
            f"[file] {f.field}: {f.filename} ({f.content_type})\n{f.content}"
            for f in spec.body.files
        ]
        body = "\n".join(parts)
    return lines, body or ""


def _keeps_focus(raw: str, pretty: str, focus: Sequence[str]) -> bool:
    low_raw, low_pretty = raw.lower(), pretty.lower()
    for needle in focus:
        n = needle.lower()
        if len(n) >= 2 and n in low_raw and n not in low_pretty:
            return False  # pretty-printing would hide a highlighted match
    return True


def _pretty_sse(body: str) -> str:
    """Indent the JSON of each ``data:`` line of a server-sent event stream.

    MCP servers answer a JSON-RPC request with a short stream of
    ``data: {...}`` messages. The result is still a valid stream: every line
    of the indented document keeps its ``data: `` prefix, which SSE joins back
    with newlines. Long streams (LLM token deltas) stay one event per line,
    which reads better than hundreds of indented fragments.
    """
    out: list[str] = []
    events = 0
    for line in _LINE_RE.split(body):
        name, sep, value = line.partition(":")
        if name == "data" and sep:
            raw = value[1:] if value.startswith(" ") else value
            try:
                doc = json.loads(raw)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, (dict, list)) and doc:
                events += 1
                if events > _PRETTY_SSE_EVENTS:
                    return body
                out.extend(
                    "data: " + part for part in json_text(doc, indent=2).split("\n")
                )
                continue
        out.append(line)
    return "\n".join(out) if events else body


def _pretty_json(body: str, response: ResponseRecord, focus: Sequence[str]) -> str:
    if response.body_truncated or len(body) > _PRETTY_JSON_MAX:
        return body
    if response.content_type == "text/event-stream":
        pretty = _pretty_sse(body)
        return pretty if _keeps_focus(body, pretty, focus) else body
    if not response.is_json:
        return body
    try:
        pretty = json_text(json.loads(body), indent=2)
    except (ValueError, RecursionError):
        return body
    return pretty if _keeps_focus(body, pretty, focus) else body


def _with_body(head: list[str], body: str, limit: int, focus: Sequence[str]) -> Excerpt:
    head_text = "\n".join(head)
    if not body:
        return Excerpt(neutralize(head_text))
    cut = excerpt(body, limit, focus=focus)
    text = head_text + "\n\n"
    if cut.omitted_before:
        text += f"… [{cut.omitted_before:,} characters omitted]\n"
    text += cut.text
    if cut.omitted_after:
        text += f"\n… [{cut.omitted_after:,} more characters omitted]"
    return Excerpt(neutralize(text), cut.omitted_before, cut.omitted_after)


def exchange_text(
    exchange: Exchange,
    *,
    keep: Collection[str] = (),
    focus: Sequence[str] = (),
    request_limit: int = 4_000,
    response_limit: int = 8_000,
) -> ExchangeText:
    """Build display text for ``exchange``.

    ``keep`` values are never masked (the payload); ``focus`` strings steer
    body excerpts so matched evidence stays visible.
    """
    record = exchange.request
    if record is not None:
        try:
            parts = urlsplit(record.url)
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            host = parts.netloc.rpartition("@")[2]
        except ValueError:
            target, host = record.url, ""
        head = [f"{record.method.upper()} {target} HTTP/1.1"]
        if host and not any(n.lower() == "host" for n, _ in record.headers):
            head.append(f"Host: {host}")
        head.extend(_header_lines(record.headers, keep))
        req_ct = next((v for n, v in record.headers if n.lower() == "content-type"), "")
        req = _with_body(
            head, mask_body(record.body, req_ct, keep), request_limit, focus
        )
        url = record.url
        req_truncated = record.body_truncated
    else:
        lines, body = _spec_request_lines(exchange.spec)
        spec_ct = next(
            (
                ln.split(":", 1)[1]
                for ln in lines
                if ln.lower().startswith("content-type:")
            ),
            "",
        )
        req = _with_body(
            lines, mask_body(body, spec_ct.strip(), keep), request_limit, focus
        )
        url = exchange.spec.path
        req_truncated = False

    response = exchange.response
    resp_text: str | None = None
    resp_omitted = 0
    if response is not None:
        head = [f"{response.http_version} {response.status} {response.reason}".rstrip()]
        head.extend(_header_lines(response.headers, keep))
        masked = mask_body(response.body, response.header("content-type") or "", keep)
        body = _pretty_json(masked, response, focus)
        resp = _with_body(head, body, response_limit, focus)
        resp_text = resp.text
        resp_omitted = resp.omitted_before + resp.omitted_after

    error = None
    if exchange.error_kind.value != "none":
        error = neutralize(
            f"{exchange.error_kind.value}: {exchange.error}"
            if exchange.error
            else exchange.error_kind.value
        )
    return ExchangeText(
        request=req.text,
        request_omitted=req.omitted_before + req.omitted_after,
        response=resp_text,
        response_omitted=resp_omitted,
        status=response.status if response is not None else None,
        reason=neutralize(response.reason) if response is not None else "",
        error=error,
        elapsed_ms=response.elapsed_ms if response is not None else None,
        url=neutralize(url),
        request_truncated_by_scanner=req_truncated,
        response_truncated_by_scanner=bool(response and response.body_truncated),
        response_size=response.body_size if response is not None else 0,
    )
