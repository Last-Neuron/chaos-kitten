"""Bounded body reading: decompression bombs, stacked codings, broken bodies."""

from __future__ import annotations

import gzip
import random
import tracemalloc
import zlib
from collections.abc import AsyncIterator, Sequence

import httpx
import pytest

from chaos_kitten.http.wire import MAX_CODINGS, content_codings, read_body, read_capped

LIMIT = 64 * 1024


class Chunks(httpx.AsyncByteStream):
    """A real (unread) response stream, optionally failing after the chunks."""

    def __init__(self, chunks: Sequence[bytes], fail: bool = False) -> None:
        self._chunks = list(chunks)
        self._fail = fail

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk
        if self._fail:
            raise httpx.RemoteProtocolError("peer closed connection mid-body")


def streamed(
    body: bytes | Sequence[bytes],
    encoding: str | None = None,
    *,
    fail: bool = False,
    step: int = 16 * 1024,
) -> httpx.Response:
    headers = {"content-encoding": encoding} if encoding else {}
    if isinstance(body, bytes):
        chunks = [body[i : i + step] for i in range(0, len(body), step)] or [b""]
    else:
        chunks = list(body)
    return httpx.Response(200, headers=headers, stream=Chunks(chunks, fail))


def gz(data: bytes) -> bytes:
    return gzip.compress(data, compresslevel=9)


def zeros_gz(size: int) -> bytes:
    co = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = b"\0" * (1 << 20)
    parts = [co.compress(block) for _ in range(size >> 20)]
    return b"".join(parts) + co.flush()


async def test_plain_body_capped() -> None:
    read = await read_body(streamed(b"a" * 100_000), LIMIT)
    assert read.body == b"a" * LIMIT and read.truncated and read.error is None


async def test_gzip_body_decoded() -> None:
    payload = b'{"ok": true, "msg": "' + b"x" * 5000 + b'"}'
    read = await read_body(streamed(gz(payload), "gzip"), LIMIT)
    assert read.body == payload and not read.truncated and not read.raw


async def test_stacked_gzip_bomb_is_bounded() -> None:
    """``gzip, gzip`` of 256 MiB of zeros: a few KiB on the wire."""
    bomb = gz(zeros_gz(256 << 20))
    assert len(bomb) < 64 * 1024
    tracemalloc.start()
    try:
        read = await read_body(streamed(bomb, "gzip, gzip"), LIMIT)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert read.truncated and read.body == b"\0" * LIMIT
    assert peak < 8 << 20  # never the whole decoded body


async def test_single_gzip_bomb_is_bounded() -> None:
    bomb = zeros_gz(64 << 20)
    tracemalloc.start()
    try:
        read = await read_body(streamed(bomb, "gzip"), LIMIT)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert read.truncated and len(read.body) == LIMIT
    assert peak < 8 << 20


@pytest.mark.parametrize(
    "wbits", [zlib.MAX_WBITS, -zlib.MAX_WBITS], ids=["zlib", "raw"]
)
async def test_deflate_zlib_and_raw(wbits: int) -> None:
    payload = b"hello deflate " * 200
    co = zlib.compressobj(6, zlib.DEFLATED, wbits)
    read = await read_body(
        streamed(co.compress(payload) + co.flush(), "deflate", step=7), LIMIT
    )
    assert read.body == payload and not read.truncated


async def test_mislabelled_gzip_falls_back_to_raw_bytes() -> None:
    text = b"SQLSTATE[42000]: Syntax error or access violation"
    read = await read_body(streamed(text, "gzip"), LIMIT)
    assert read.body == text and read.raw and read.error is None


async def test_unknown_or_too_deep_codings_kept_raw() -> None:
    read = await read_body(streamed(b"\x8b\x00brotli?", "br"), LIMIT)
    assert read.body == b"\x8b\x00brotli?" and read.raw
    deep = ", ".join(["gzip"] * (MAX_CODINGS + 1))
    read = await read_body(streamed(b"opaque", deep), LIMIT)
    assert read.body == b"opaque" and read.raw


async def test_identity_coding_ignored() -> None:
    response = streamed(b"plain", "identity")
    assert content_codings(response) == []
    read = await read_body(response, LIMIT)
    assert read.body == b"plain" and not read.raw


async def test_mid_body_failure_keeps_partial_body() -> None:
    read = await read_body(streamed([b"<h1>500</h1>", b"Trace"], fail=True), LIMIT)
    assert read.body == b"<h1>500</h1>Trace"
    assert read.truncated and isinstance(read.error, httpx.RemoteProtocolError)
    with pytest.raises(httpx.RemoteProtocolError):  # legacy API re-raises
        await read_capped(streamed([b"x"], fail=True), LIMIT)


async def test_corrupt_gzip_tail_keeps_decoded_prefix() -> None:
    payload = random.Random(7).randbytes(40_000)  # incompressible: output per chunk
    broken = gz(payload)[:-8] + b"\xff" * 8  # bad CRC/length trailer
    read = await read_body(streamed(broken, "gzip", step=4096), LIMIT)
    assert read.error is None and not read.raw
    assert read.truncated and len(read.body) > 30_000
    assert payload.startswith(read.body)


async def test_corrupt_small_gzip_never_raises() -> None:
    broken = gz(b"A" * 1000)[:-8] + b"\xff" * 8
    read = await read_body(streamed(broken, "gzip"), LIMIT)
    assert read.error is None and read.body  # kept (as raw bytes), not an exception


async def test_already_loaded_response() -> None:
    response = httpx.Response(200, content=b"z" * 10)
    read = await read_body(response, 4)
    assert read.body == b"zzzz" and read.truncated and read.size == 10
