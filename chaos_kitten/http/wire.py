"""Low-level wire helpers: method/header validation, capped reads, text decoding.

Everything here treats its input as hostile: header values with CR/LF/NUL are
refused before anything is sent (no header injection *by accident*; a check
that wants raw bytes on the wire must use a raw socket), response bodies are
read up to a byte cap, and text decoding never raises.
"""

from __future__ import annotations

import codecs
import re
import zlib
from dataclasses import dataclass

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


#: Output produced per decompression step (bounds every intermediate buffer).
DECODE_STEP = 64 * 1024
#: Stacked content-codings decoded at most; longer stacks are kept as raw bytes.
MAX_CODINGS = 3
_GZIP_CODINGS = frozenset({"gzip", "x-gzip"})
_DEFLATE_CODINGS = frozenset({"deflate"})
_IGNORED_CODINGS = frozenset({"", "identity"})


class _DecodeError(Exception):
    """A content-coding layer could not decode its input."""


class _Inflater:
    """One gzip/deflate layer with bounded output (``max_length`` per call)."""

    def __init__(self, coding: str) -> None:
        self._raw_fallback = coding in _DEFLATE_CODINGS
        # gzip: accept gzip and zlib headers; deflate: zlib, falling back to raw
        # deflate (what some servers send), decided on the first bytes.
        wbits = zlib.MAX_WBITS | 32 if coding in _GZIP_CODINGS else zlib.MAX_WBITS
        self._d = zlib.decompressobj(wbits)
        self._probe = b""

    @property
    def unconsumed_tail(self) -> bytes:
        return self._d.unconsumed_tail

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._d.eof:
            return b""  # trailing garbage after the stream end is ignored
        try:
            if self._raw_fallback:
                self._probe += data
                out = self._d.decompress(data, max_length)
                if len(self._probe) >= 2:
                    self._raw_fallback, self._probe = False, b""
                return out
            return self._d.decompress(data, max_length)
        except zlib.error as exc:
            if not self._raw_fallback:
                raise _DecodeError(str(exc)) from exc
            probe, self._probe, self._raw_fallback = self._probe, b"", False
            self._d = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                return self._d.decompress(probe, max_length)
            except zlib.error as exc2:
                raise _DecodeError(str(exc2)) from exc2


class _Sink:
    """Collects at most ``limit`` output bytes."""

    def __init__(self, limit: int) -> None:
        self.limit = max(limit, 0)
        self.buf = bytearray()
        self.seen = 0
        self.full = False

    def push(self, data: bytes) -> bool:
        """Append ``data``; True once more output arrived than fits (truncated)."""
        self.seen += len(data)
        room = self.limit - len(self.buf)
        if len(data) > room:
            self.buf += data[: max(room, 0)]
            self.full = True
        else:
            self.buf += data
        return self.full


class _Decoder:
    """Bounded decoder for a stack of content-codings (applied in listed order)."""

    def __init__(self, codings: list[str], sink: _Sink) -> None:
        self._layers = [_Inflater(c) for c in reversed(codings)]
        self._sink = sink

    def feed(self, data: bytes) -> bool:
        """Decode ``data``; True when the sink is full (stop reading)."""
        return self._push(0, data)

    def _push(self, level: int, data: bytes) -> bool:
        if level == len(self._layers):
            return self._sink.push(data)
        layer = self._layers[level]
        while True:
            out = layer.decompress(data, DECODE_STEP)
            data = layer.unconsumed_tail
            if out and self._push(level + 1, out):
                return True
            if not data and len(out) < DECODE_STEP:
                return False  # input consumed and no output pending
            if not out:
                return False  # defensive: no progress


def content_codings(response: httpx.Response) -> list[str]:
    """The ``Content-Encoding`` stack, lower-cased (``identity`` dropped)."""
    codings: list[str] = []
    for value in response.headers.get_list("content-encoding", split_commas=True):
        coding = value.strip().lower()
        if coding not in _IGNORED_CODINGS:
            codings.append(coding)
    return codings


@dataclass
class BodyRead:
    """Result of :func:`read_body`."""

    body: bytes
    truncated: bool
    size: int  # decoded bytes seen (a lower bound when truncated)
    #: Exception that interrupted the read *after* the headers arrived
    #: (connection reset mid-body, …); ``body`` holds what was read before.
    error: Exception | None = None
    #: The body was kept as raw bytes because its content-coding is unknown,
    #: stacked too deep or undecodable.
    raw: bool = False


async def read_body(response: httpx.Response, limit: int) -> BodyRead:
    """Read and decode at most ``limit`` body bytes, never raising transport errors.

    The body is read as raw bytes and decoded here (gzip / deflate, stacked
    up to :data:`MAX_CODINGS` deep) with a bounded output per step, so a
    compression bomb (``Content-Encoding: gzip, gzip`` of gigabytes of zeros)
    costs at most ``limit`` plus a few small buffers. Unknown codings (``br``,
    ``zstd`` — never requested) and bodies that fail to decode from the first
    byte are kept as raw bytes. A transport error after the headers (peer
    closed mid-body) ends the read and is returned in :attr:`BodyRead.error`
    together with the bytes read so far; programming errors propagate.
    """
    sink = _Sink(limit)
    if response.is_stream_consumed:
        # An in-memory response (mock transports) that httpx already loaded
        # and decoded: there is no network stream left to bound.
        try:
            content = response.content
        except httpx.ResponseNotRead:
            content = b""
        sink.push(content)
        return BodyRead(bytes(sink.buf), sink.full, sink.seen)
    codings = content_codings(response)
    decoder: _Decoder | None = None
    if (
        codings
        and len(codings) <= MAX_CODINGS
        and all(c in _GZIP_CODINGS or c in _DEFLATE_CODINGS for c in codings)
    ):
        decoder = _Decoder(codings, sink)
    raw_mode = decoder is None and bool(codings)
    #: Raw bytes kept until the first decoded byte, for the undecodable fallback.
    pending: bytearray | None = bytearray() if decoder is not None else None
    raw_read = 0
    raw_cap = limit + limit // 4 + DECODE_STEP  # compressed input never needs more
    error: Exception | None = None
    try:
        async for chunk in response.aiter_raw():
            raw_read += len(chunk)
            if decoder is None:
                if sink.push(chunk):
                    break
                continue
            if pending is not None and len(pending) <= limit:
                pending += chunk[: limit + 1 - len(pending)]
            try:
                full = decoder.feed(chunk)
            except _DecodeError:
                if sink.buf or sink.seen:
                    sink.full = True  # corrupt tail: keep what was decoded
                    break
                # Mislabelled body (``Content-Encoding: gzip`` over plain text):
                # keep the raw bytes, as a browser showing an error page would.
                decoder, raw_mode = None, True
                sink.push(bytes(pending or b""))
                pending = None
                if sink.full:
                    break
                continue
            if sink.seen:
                pending = None
            if full:
                break
            if raw_read > raw_cap:
                sink.full = True
                break
    except httpx.TransportError as exc:  # mid-body failure: keep what we have
        error = exc
    truncated = sink.full or error is not None
    seen = sink.seen
    if sink.full and not codings:
        declared = response.headers.get("content-length", "")
        if declared.isdigit() and len(declared) < 19:
            seen = max(seen, int(declared))
    return BodyRead(bytes(sink.buf), truncated, seen, error, raw_mode)


async def read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool, int]:
    """Read at most ``limit`` decoded body bytes (see :func:`read_body`).

    Returns ``(body, truncated, size)`` where ``size`` is the number of bytes
    seen (a lower bound when truncated). Decoding is bounded per step, so a
    compression bomb cannot exhaust memory. A transport error while reading
    the body is re-raised (use :func:`read_body` to keep the partial body).
    """
    result = await read_body(response, limit)
    if result.error is not None:
        raise result.error
    return result.body, result.truncated, result.size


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
    "DECODE_STEP",
    "MAX_CODINGS",
    "BodyRead",
    "InvalidRequestError",
    "content_codings",
    "cookie_pair",
    "decode_text",
    "encode_header",
    "parse_cookie_header",
    "read_body",
    "read_capped",
    "validate_cookie",
    "validate_method",
]
