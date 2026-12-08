"""Low-level wire helpers: method/header validation, capped reads, text decoding.

Everything here treats its input as hostile: header values with CR/LF/NUL are
refused before anything is sent (no header injection *by accident*; a check
that wants raw bytes on the wire must use a raw socket), response bodies are
read up to a byte cap, and text decoding never raises.
"""

from __future__ import annotations

import codecs
import re

import httpx

from chaos_kitten.http.bodies import charset_param, utf8

_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_COOKIE_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_FORBIDDEN_VALUE_CHARS = ("\r", "\n", "\x00")


class InvalidRequestError(ValueError):
    """The request cannot be put on the wire as specified."""


def validate_method(method: str) -> str:
    """Return the upper-cased method if it is an RFC 9110 token (any verb is allowed)."""
    m = method.strip().upper()
    if not m or len(m) > 32 or not _TOKEN.fullmatch(m):
        raise InvalidRequestError(f"invalid HTTP method {method!r}")
    return m


def encode_header(name: str, value: str) -> tuple[bytes, bytes]:
    """Validate and encode one header (values are sent as UTF-8)."""
    if not name or len(name) > 256 or not _TOKEN.fullmatch(name):
        raise InvalidRequestError(f"invalid header name {name!r}")
    if any(c in value for c in _FORBIDDEN_VALUE_CHARS):
        raise InvalidRequestError(f"header {name!r} contains CR, LF or NUL")
    return name.encode("ascii"), utf8(value)


def validate_cookie(name: str, value: str) -> None:
    if not name or not _COOKIE_NAME.fullmatch(name):
        raise InvalidRequestError(f"invalid cookie name {name!r}")
    if any(c in value for c in _FORBIDDEN_VALUE_CHARS):
        raise InvalidRequestError(f"cookie {name!r} contains CR, LF or NUL")


def cookie_pair(name: str, value: str) -> str:
    """``name=value`` for a ``Cookie`` header; ``;`` in values is escaped as ``%3B``."""
    return f"{name}={value.replace(';', '%3B')}"


def parse_cookie_header(header: str) -> list[tuple[str, str]]:
    """Split a ``Cookie`` header into pairs (lenient)."""
    pairs: list[tuple[str, str]] = []
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if name and sep:
            pairs.append((name.strip(), value.strip()))
    return pairs


async def read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool, int]:
    """Read at most ``limit`` decoded body bytes.

    Returns ``(body, truncated, size)`` where ``size`` is the number of bytes
    seen (a lower bound when truncated). Decompression is chunk-bounded, so a
    compression bomb cannot exhaust memory.
    """
    buf = bytearray()
    seen = 0
    truncated = False
    async for chunk in response.aiter_bytes():
        seen += len(chunk)
        room = limit - len(buf)
        if len(chunk) > room:
            buf += chunk[: max(room, 0)]
            truncated = True
            break
        buf += chunk
    if truncated:
        declared = response.headers.get("content-length", "")
        if declared.isdigit() and len(declared) < 19:
            seen = max(seen, int(declared))
    return bytes(buf), truncated, seen


def decode_text(body: bytes, content_type: str | None) -> str:
    """Decode a body using its declared charset, a BOM, or UTF-8 (never raises)."""
    if not body:
        return ""
    charset = charset_param(content_type)
    if charset:
        try:
            return body.decode(charset, errors="replace")
        except (UnicodeError, LookupError, ValueError, TypeError):
            pass
    if body.startswith(codecs.BOM_UTF8):
        return body[len(codecs.BOM_UTF8) :].decode("utf-8", errors="replace")
    if body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return body.decode("utf-16", errors="replace")
    return body.decode("utf-8", errors="replace")


__all__ = [
    "InvalidRequestError",
    "cookie_pair",
    "decode_text",
    "encode_header",
    "parse_cookie_header",
    "read_capped",
    "validate_cookie",
    "validate_method",
]
