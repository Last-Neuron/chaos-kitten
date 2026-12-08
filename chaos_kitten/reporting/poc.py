"""Shell-safe ``curl`` proof-of-concept commands built from recorded requests.

Security properties (each covered by tests):

* **No shell injection.** Every literal is quoted with :func:`shlex.quote`
  (the primitive behind :func:`shlex.join`); the only unquoted shell syntax we
  ever emit is ``"$CHAOS_…"`` with a name from a fixed character set.
* **No curl option injection.** Bodies use ``--data-raw`` and multipart text
  fields ``--form-string`` (neither interprets a leading ``@``/``<`` as "read a
  local file"); header names must be RFC 9110 tokens; non-URL first words are
  passed via ``--url``.
* **No credential leaks.** Authorization/API-key headers, session cookies,
  credential-looking query/body fields and URL user-info are replaced by
  environment-variable placeholders such as ``"$CHAOS_TOKEN"`` — set them
  before running the command. Values containing a ``keep`` string (the
  finding's payload) are preserved, because sometimes the forged credential is
  the proof.
* **Reproducible.** The command is rendered from what was actually sent
  (``Exchange.request``); ``--path-as-is`` and ``--globoff`` are added when the
  URL contains dot-segments or ``[]{}`` so curl does not rewrite payloads.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from shlex import quote
from typing import Any, Union
from urllib.parse import quote as urlquote
from urllib.parse import unquote_plus, urlencode, urlsplit

from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import (
    Exchange,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestRecord,
    RequestSpec,
)
from chaos_kitten.reporting._redact import (
    auth_scheme,
    credential_kind,
    header_kind,
    keeps,
    sensitive_cookie,
)

__all__ = [
    "PLACEHOLDERS",
    "TARGET_VARIABLE",
    "curl_command",
    "finding_poc",
    "placeholders_in",
]

log = logging.getLogger(__name__)

#: Credential kind -> environment variable used as a placeholder.
PLACEHOLDERS: dict[str, str] = {
    "token": "CHAOS_TOKEN",
    "basic": "CHAOS_BASIC_AUTH",
    "api_key": "CHAOS_API_KEY",
    "password": "CHAOS_PASSWORD",
    "secret": "CHAOS_SECRET",
    "otp": "CHAOS_OTP",
    "userinfo": "CHAOS_USERINFO",
}
#: Placeholder for the target base URL when a request has no absolute URL.
TARGET_VARIABLE = "CHAOS_TARGET"

_VAR_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_DOT_SEGMENT_RE = re.compile(r"(^|/)\.\.?(/|$)")
_MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
_PLACEHOLDER_RE = re.compile(r'"\$([A-Z_][A-Z0-9_]*)"')
_SKIP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "accept-encoding",
    }
)
_MAX_JSON_NODES = 10_000
_MAX_JSON_DEPTH = 32


@dataclass(frozen=True)
class _Var:
    """A shell variable reference rendered as ``"$NAME"``."""

    name: str

    def __post_init__(self) -> None:
        if not _VAR_NAME_RE.match(self.name):  # pragma: no cover - internal guard
            raise ValueError(f"invalid placeholder name {self.name!r}")


_Part = Union[str, _Var]
_Word = tuple[_Part, ...]


def _render_word(word: _Word) -> str:
    out: list[str] = []
    for part in word:
        if isinstance(part, _Var):
            out.append(f'"${part.name}"')
        elif part:
            out.append(quote(part))
    return "".join(out) or "''"


def _lit(text: str) -> _Word:
    return (text,)


def _cookie_var(name: str) -> _Var:
    slug = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()[:40] or "VALUE"
    return _Var(f"CHAOS_COOKIE_{slug}")


# ----------------------------------------------------------------- redaction


def _redact_pairs(raw: str, keep: Collection[str]) -> list[_Part]:
    """Redact credential values in an ``a=b&c=d`` string, keeping raw encoding."""
    parts: list[_Part] = []
    for i, piece in enumerate(raw.split("&")):
        if i:
            parts.append("&")
        key, eq, value = piece.partition("=")
        kind = credential_kind(unquote_plus(key)) if eq else None
        if kind and value and not keeps(unquote_plus(value), keep):
            parts.extend([f"{key}=", _Var(PLACEHOLDERS[kind])])
        else:
            parts.append(piece)
    return parts


def _url_word(url: str, keep: Collection[str]) -> _Word:
    try:
        parts = urlsplit(url)
    except ValueError:
        return _lit(url)
    if not parts.scheme or not parts.netloc:
        return _lit(url)
    out: list[_Part] = [f"{parts.scheme}://"]
    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, _, host = netloc.rpartition("@")
        out.extend([_Var(PLACEHOLDERS["userinfo"]), "@"])
        netloc = host
    out.append(netloc + parts.path)
    if parts.query:
        out.append("?")
        out.extend(_redact_pairs(parts.query, keep))
    return _merge(out)


def _merge(parts: Iterable[_Part]) -> _Word:
    """Merge adjacent literals so each is quoted once."""
    merged: list[_Part] = []
    for part in parts:
        if isinstance(part, str) and merged and isinstance(merged[-1], str):
            merged[-1] = merged[-1] + part
        elif part != "":
            merged.append(part)
    return tuple(merged)


def _redact_json(text: str, keep: Collection[str]) -> _Word:
    """Replace credential-looking JSON string values by placeholders."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return _lit(text)
    if not isinstance(doc, (dict, list)):
        return _lit(text)
    marker = "ckph" + secrets.token_hex(8)
    found: dict[str, str] = {}
    budget = [_MAX_JSON_NODES]

    def walk(node: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0 or depth > _MAX_JSON_DEPTH:
            return node
        if isinstance(node, dict):
            out: dict[Any, Any] = {}
            for key, value in node.items():
                kind = credential_kind(str(key))
                if kind and isinstance(value, str) and value and not keeps(value, keep):
                    token = f"{marker}{len(found)}x"
                    found[token] = PLACEHOLDERS[kind]
                    out[key] = token
                else:
                    out[key] = walk(value, depth + 1)
            return out
        if isinstance(node, list):
            return [walk(item, depth + 1) for item in node]
        return node

    redacted = walk(doc, 0)
    if not found:
        return _lit(text)
    serialized = json.dumps(redacted, ensure_ascii=False)
    pieces = re.split(f"({marker}\\d+x)", serialized)
    return _merge(_Var(found[p]) if p in found else p for p in pieces)


def _body_word(body: str, content_type: str, keep: Collection[str]) -> _Word:
    ct = content_type.split(";", 1)[0].strip().lower()
    if ct == "application/json" or ct.endswith("+json"):
        return _redact_json(body, keep)
    if ct == "application/x-www-form-urlencoded":
        return _merge(_redact_pairs(body, keep))
    return _lit(body)


def _header_word(name: str, value: str, keep: Collection[str]) -> _Word:
    value = value.replace("\r", " ").replace("\n", " ")
    if value == "":
        return _lit(f"{name};")  # curl syntax for "send this header empty"
    low = name.lower()
    kind = header_kind(name)
    if kind is None or keeps(value, keep):
        return _lit(f"{name}: {value}")
    if kind == "cookie":
        parts: list[_Part] = [f"{name}: "]
        for i, raw in enumerate(p.strip() for p in value.split(";") if p.strip()):
            if i:
                parts.append("; ")
            cname, eq, cval = raw.partition("=")
            if eq and sensitive_cookie(cname, cval) and not keeps(cval, keep):
                parts.extend([f"{cname}=", _cookie_var(cname)])
            else:
                parts.append(raw)
        return _merge(parts)
    if low in ("authorization", "proxy-authorization"):
        scheme = auth_scheme(value)
        var = _Var(PLACEHOLDERS["basic" if (scheme or "").lower() == "basic" else "token"])
        prefix = f"{name}: {scheme} " if scheme else f"{name}: "
        return (prefix, var)
    return (f"{name}: ", _Var(PLACEHOLDERS[kind]))


# ------------------------------------------------------------------ building


@dataclass
class _Request:
    method: str
    url: _Word
    raw_url: str
    headers: list[tuple[str, str]]
    body: str | None
    multipart: MultipartBody | None = None


def _content_type(headers: Sequence[tuple[str, str]]) -> str:
    for name, value in headers:
        if name.lower() == "content-type":
            return value
    return ""


def serialize_spec_body(spec: RequestSpec) -> tuple[str | None, str | None]:
    """Serialize a spec body; returns ``(body, default content type)``."""
    body = spec.body
    if body is None:
        return None, None
    if isinstance(body, JsonBody):
        return json.dumps(body.value, ensure_ascii=False), "application/json"
    if isinstance(body, FormBody):
        return urlencode(body.fields), "application/x-www-form-urlencoded"
    if isinstance(body, RawBody):
        return body.content, body.content_type
    if isinstance(body, GraphQLBody):
        doc: dict[str, Any] = {"query": body.query}
        if body.variables is not None:
            doc["variables"] = body.variables
        if body.operation_name:
            doc["operationName"] = body.operation_name
        return json.dumps(doc, ensure_ascii=False), "application/json"
    return None, None  # multipart is rendered with -F / --form-string


def _spec_url(spec: RequestSpec, base_url: str | None, keep: Collection[str]) -> tuple[_Word, str]:
    path = spec.path
    for name, value in spec.path_params.items():
        path = path.replace("{" + name + "}", urlquote(str(value), safe=""))
    query = "&".join(
        f"{urlquote(k, safe='')}={urlquote(v, safe='')}" for k, v in spec.query
    )
    if path.lower().startswith(("http://", "https://")):
        full = path + (("&" if "?" in path else "?") + query if query else "")
        return _url_word(full, keep), full
    if base_url:
        full = base_url.rstrip("/") + "/" + path.lstrip("/")
        if query:
            full += "?" + query
        return _url_word(full, keep), full
    rel = "/" + path.lstrip("/")
    parts: list[_Part] = [_Var(TARGET_VARIABLE), rel]
    if query:
        parts.append("?")
        parts.extend(_redact_pairs(query, keep))
    return _merge(parts), rel + ("?" + query if query else "")


def _from_spec(spec: RequestSpec, base_url: str | None, keep: Collection[str]) -> _Request:
    url, raw = _spec_url(spec, base_url, keep)
    headers = list(spec.headers.items())
    if spec.cookies:
        headers.append(("Cookie", "; ".join(f"{k}={v}" for k, v in spec.cookies.items())))
    body, default_ct = serialize_spec_body(spec)
    if default_ct and not _content_type(headers):
        headers.append(("Content-Type", default_ct))
    if spec.identity is not None and not any(header_kind(n) for n, _ in headers):
        # Credentials are attached by the executor, so the spec has none:
        # show where the user's own token goes.
        headers.append(("Authorization", "Bearer <credential>"))
    multipart = spec.body if isinstance(spec.body, MultipartBody) else None
    return _Request(spec.method.upper(), url, raw, headers, body, multipart)


def _from_record(
    record: RequestRecord, spec: RequestSpec | None, keep: Collection[str]
) -> _Request:
    headers = list(record.headers)
    body: str | None = record.body or None
    multipart: MultipartBody | None = None
    if spec is not None and isinstance(spec.body, MultipartBody):
        multipart = spec.body
        body = None
        headers = [(n, v) for n, v in headers if n.lower() != "content-type"]
    elif record.body_truncated and spec is not None:
        serialized, _ = serialize_spec_body(spec)
        if serialized is not None:
            body = serialized
    return _Request(
        record.method.upper(), _url_word(record.url, keep), record.url, headers, body, multipart
    )


def _multipart_lines(body: MultipartBody) -> list[list[_Word]]:
    lines: list[list[_Word]] = []
    for name, value in body.fields:
        field = name.replace("=", "_")
        lines.append([_lit("--form-string"), _lit(f"{field}={value}")])
    for i, part in enumerate(body.files, start=1):
        field = re.sub(r"[=;\"\r\n]", "_", part.field)
        filename = re.sub(r"[\r\n]", " ", part.filename).replace("\\", "\\\\")
        filename = filename.replace('"', '\\"')
        spec = f"{field}=@chaos-kitten-upload-{i}.bin;filename=\"{filename}\""
        if _MIME_RE.match(part.content_type or ""):
            spec += f";type={part.content_type}"
        lines.append([_lit("-F"), _lit(spec)])
    return lines


def _render(req: _Request, keep: Collection[str], multiline: bool) -> str:
    first: list[_Word] = [_lit("curl")]
    has_body = bool(req.body) or req.multipart is not None
    if req.method == "HEAD":
        first.append(_lit("--head"))
    elif not (req.method == "GET" and not has_body) and not (
        req.method == "POST" and has_body
    ):
        first.extend([_lit("-X"), _lit(req.method)])
    try:
        path = urlsplit(req.raw_url).path
    except ValueError:
        path = req.raw_url
    if _DOT_SEGMENT_RE.search(path):
        first.append(_lit("--path-as-is"))
    if any(ch in req.raw_url for ch in "[]{}"):
        first.append(_lit("--globoff"))
    head = req.url[0] if req.url else ""
    if isinstance(head, str) and not head.lower().startswith(("http://", "https://")):
        # Never let a hostile "URL" such as "-o/tmp/x" be parsed as an option.
        first.append(_lit("--url"))
    first.append(req.url)

    lines: list[list[_Word]] = [first]
    for name, value in req.headers:
        if name.lower() in _SKIP_HEADERS:
            continue
        if not _TOKEN_RE.match(name):
            log.debug("dropping header with invalid name from PoC: %r", name)
            continue
        lines.append([_lit("-H"), _header_word(name, value, keep)])
    if req.multipart is not None:
        lines.extend(_multipart_lines(req.multipart))
    elif req.body and req.method != "HEAD":
        lines.append(
            [_lit("--data-raw"), _body_word(req.body, _content_type(req.headers), keep)]
        )

    rendered = [" ".join(_render_word(w) for w in line) for line in lines]
    return (" \\\n  " if multiline else " ").join(rendered)


def curl_command(
    source: RequestSpec | Exchange | RequestRecord,
    *,
    base_url: str | None = None,
    keep: Iterable[str] = (),
    multiline: bool = False,
) -> str:
    """Render a shell-safe ``curl`` command reproducing a request.

    Args:
        source: an :class:`Exchange` (preferred: renders what was actually
            sent), a :class:`RequestRecord`, or a :class:`RequestSpec` (used
            with ``base_url``; without one the URL starts with
            ``"$CHAOS_TARGET"``).
        base_url: target base URL for relative :class:`RequestSpec` paths.
        keep: strings (e.g. the attack payload) whose values must never be
            replaced by credential placeholders.
        multiline: put each option on its own line (``\\`` continuations).

    Returns:
        A single POSIX-shell command. Credentials appear as ``"$CHAOS_TOKEN"``,
        ``"$CHAOS_API_KEY"``, ``"$CHAOS_COOKIE_<NAME>"`` … placeholders.
    """
    keep_set = frozenset(k for k in keep if isinstance(k, str) and len(k) >= 3)
    if isinstance(source, Exchange):
        if source.request is not None:
            req = _from_record(source.request, source.spec, keep_set)
        else:
            req = _from_spec(source.spec, base_url, keep_set)
    elif isinstance(source, RequestRecord):
        req = _from_record(source, None, keep_set)
    elif isinstance(source, RequestSpec):
        req = _from_spec(source, base_url, keep_set)
    else:
        raise TypeError(f"cannot build a curl command from {type(source).__name__}")
    return _render(req, keep_set, multiline)


def finding_poc(
    finding: Finding, *, base_url: str | None = None, multiline: bool = False
) -> str | None:
    """PoC for a finding, rendered from its first evidence exchange.

    Falls back to ``finding.poc`` when the finding carries no exchange.
    """
    keep = [finding.payload] if finding.payload else []
    for exchange in finding.evidence.exchanges:
        return curl_command(exchange, base_url=base_url, keep=keep, multiline=multiline)
    return finding.poc


def placeholders_in(command: str) -> list[str]:
    """Environment variables a PoC expects (``["CHAOS_TOKEN", ...]``), in order."""
    seen: dict[str, None] = {}
    for match in _PLACEHOLDER_RE.finditer(command):
        seen.setdefault(match.group(1), None)
    return list(seen)
