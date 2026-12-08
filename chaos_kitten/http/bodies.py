"""Request body encoding for every :data:`~chaos_kitten.models.http.Body` variant.

* :class:`~chaos_kitten.models.http.JsonBody` → UTF-8 JSON (non-ASCII kept;
  falls back to ``\\u`` escapes for lone surrogates). ``NaN``/``Infinity`` are
  emitted as-is, which fuzzers may want.
* :class:`~chaos_kitten.models.http.FormBody` → ``application/x-www-form-urlencoded``
  (repeated keys and order preserved).
* :class:`~chaos_kitten.models.http.MultipartBody` → ``multipart/form-data``
  even without files (httpx would silently fall back to urlencoded). File
  contents use latin-1 round-tripping when possible, so binary uploads survive.
* :class:`~chaos_kitten.models.http.RawBody` → the text verbatim, encoded with
  the charset of its content type (UTF-8 by default). XXE, malformed JSON, YAML…
* :class:`~chaos_kitten.models.http.GraphQLBody` → JSON for POST-like
  methods, ``?query=&variables=&operationName=`` for ``GET``/``HEAD``.

Encoding never changes payload *values*: a server decoding the body with a
standard parser sees exactly the strings in the spec.
"""

from __future__ import annotations

import codecs
import json
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from chaos_kitten.models.http import (
    Body,
    FilePart,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
)


class BodyEncodingError(ValueError):
    """The body cannot be serialised (e.g. non-JSON-serialisable value)."""


@dataclass(frozen=True)
class EncodedBody:
    """Serialised body plus the query parameters some encodings need."""

    content: bytes = b""
    content_type: str | None = None
    query: tuple[tuple[str, str], ...] = ()

    @property
    def empty(self) -> bool:
        return not self.content and self.content_type is None


EMPTY_BODY = EncodedBody()

_QUERY_STRING_METHODS = frozenset({"GET", "HEAD"})


def charset_param(content_type: str | None) -> str | None:
    """The ``charset`` parameter of a content type, if it names a text codec."""
    if not content_type:
        return None
    for part in content_type.split(";")[1:]:
        key, _, value = part.partition("=")
        if key.strip().lower() == "charset":
            name = value.strip().strip("\"'")
            if not name or len(name) > 40:
                return None
            try:
                info = codecs.lookup(name)
            except LookupError:
                return None
            # Exclude bytes-to-bytes / text transforms (base64, zlib, rot13, …).
            if not getattr(info, "_is_text_encoding", True):
                return None
            return info.name
    return None


def utf8(text: str) -> bytes:
    """UTF-8 encode, keeping lone surrogates (fuzz payloads) instead of failing."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        try:
            return text.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            return text.encode("utf-8", "surrogatepass")


def _encode_text(text: str, charset: str | None) -> bytes:
    if charset:
        try:
            return text.encode(charset)
        except (UnicodeError, LookupError):
            pass
    return utf8(text)


def _json_bytes(value: Any) -> bytes:
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise BodyEncodingError(f"JSON body is not serialisable: {exc}") from exc
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates: let JSON escape them
        return json.dumps(value, ensure_ascii=True).encode("ascii")


def _file_bytes(part: FilePart) -> bytes:
    try:
        return part.content.encode("latin-1")
    except UnicodeEncodeError:
        return utf8(part.content)


def _form_param(value: str) -> str:
    """Escape a multipart parameter value the way browsers do (HTML5)."""
    return value.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


def _header_safe(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ")


def encode_multipart(
    body: MultipartBody, *, boundary: str | None = None
) -> EncodedBody:
    """Encode ``multipart/form-data`` with a boundary absent from the content."""
    fields = [(k, utf8(v)) for k, v in body.fields]
    files = [(f, _file_bytes(f)) for f in body.files]
    blobs = [v for _, v in fields] + [b for _, b in files]
    chosen = boundary
    while chosen is None or any(chosen.encode() in blob for blob in blobs):
        chosen = "ck-" + secrets.token_hex(16)
    sep = f"--{chosen}".encode()
    out = bytearray()
    for name, value in fields:
        out += sep + b"\r\n"
        out += utf8(
            f'Content-Disposition: form-data; name="{_form_param(name)}"\r\n\r\n'
        )
        out += value + b"\r\n"
    for part, data in files:
        out += sep + b"\r\n"
        out += utf8(
            f'Content-Disposition: form-data; name="{_form_param(part.field)}"; '
            f'filename="{_form_param(part.filename)}"\r\n'
        )
        out += utf8(f"Content-Type: {_header_safe(part.content_type)}\r\n\r\n")
        out += data + b"\r\n"
    out += sep + b"--\r\n"
    return EncodedBody(bytes(out), f"multipart/form-data; boundary={chosen}")


def encode_body(body: Body | None, method: str = "POST") -> EncodedBody:
    """Serialise ``body`` for ``method``. Raises :class:`BodyEncodingError`."""
    if body is None:
        return EMPTY_BODY
    if isinstance(body, JsonBody):
        return EncodedBody(_json_bytes(body.value), "application/json")
    if isinstance(body, FormBody):
        content = urlencode(body.fields, errors="surrogatepass").encode("ascii")
        return EncodedBody(content, "application/x-www-form-urlencoded")
    if isinstance(body, MultipartBody):
        return encode_multipart(body)
    if isinstance(body, RawBody):
        return EncodedBody(
            _encode_text(body.content, charset_param(body.content_type)),
            body.content_type,
        )
    if isinstance(body, GraphQLBody):
        if method.upper() in _QUERY_STRING_METHODS:
            params: list[tuple[str, str]] = [("query", body.query)]
            if body.variables is not None:
                params.append(
                    ("variables", _json_bytes(body.variables).decode("utf-8"))
                )
            if body.operation_name:
                params.append(("operationName", body.operation_name))
            return EncodedBody(query=tuple(params))
        doc: dict[str, Any] = {"query": body.query}
        if body.variables is not None:
            doc["variables"] = body.variables
        if body.operation_name:
            doc["operationName"] = body.operation_name
        return EncodedBody(_json_bytes(doc), "application/json")
    raise BodyEncodingError(
        f"unsupported body type: {type(body).__name__}"
    )  # pragma: no cover


__all__ = [
    "EMPTY_BODY",
    "BodyEncodingError",
    "EncodedBody",
    "charset_param",
    "encode_body",
    "encode_multipart",
    "utf8",
]
