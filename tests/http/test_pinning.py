"""Connection pinning for spec downloads made outside a scan.

A host *name* that resolves to a cloud-metadata / link-local address must be
refused at connect time, on every redirect hop, by the server's
:class:`SpecFetcher` and by ``chaos-kitten diff``'s ``fetch_text``. Names are
resolved by a fake resolver (no DNS); allowed connections go to a local
(loopback) test server.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpcore
import pytest

from chaos_kitten.cli import net
from chaos_kitten.exceptions import SpecError
from chaos_kitten.http.pinning import BlockedAddressError, MetadataGuardBackend
from chaos_kitten.server.specs import SpecFetcher

SPEC = '{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {}}'
Route = Callable[[str, str], tuple[int, dict[str, str], str]]


@dataclass
class Hit:
    host: str  # Host header (name:port)
    path: str
    authorization: str


@asynccontextmanager
async def local_server(route: Route) -> AsyncIterator[tuple[int, list[Hit]]]:
    """A one-request-per-connection HTTP/1.1 server on 127.0.0.1."""
    seen: list[Hit] = []

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        headers = {
            name.strip().lower(): value.strip()
            for name, sep, value in (ln.partition(":") for ln in lines[1:])
            if sep
        }
        hit = Hit(
            headers.get("host", ""),
            lines[0].split(" ")[1],
            headers.get("authorization", ""),
        )
        seen.append(hit)
        status, extra, body = route(hit.host, hit.path)
        data = body.encode()
        out = [
            f"HTTP/1.1 {status} X",
            f"Content-Length: {len(data)}",
            "Connection: close",
        ]
        out += [f"{k}: {v}" for k, v in extra.items()]
        writer.write(("\r\n".join(out) + "\r\n\r\n").encode() + data)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port, seen
    finally:
        server.close()
        await server.wait_closed()


class FakeDns:
    """``host -> answers``; a list of answer lists is returned one per lookup."""

    def __init__(self, table: dict[str, Sequence[str] | list[Sequence[str]]]) -> None:
        self.table = table
        self.lookups: list[str] = []
        self._iters: dict[str, Iterator[Sequence[str]]] = {}

    async def __call__(self, host: str, port: int) -> Sequence[str]:
        self.lookups.append(host)
        answer = self.table[host]
        if answer and isinstance(answer[0], (list, tuple)):
            it = self._iters.setdefault(host, iter(answer))  # type: ignore[arg-type]
            return next(it)
        return answer  # type: ignore[return-value]


class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Inner backend that must never be reached for a refused address."""

    def __init__(self) -> None:
        self.connects: list[str] = []
        self._real = httpcore.AnyIOBackend()

    async def connect_tcp(
        self, host: str, port: int, **kwargs: object
    ) -> httpcore.AsyncNetworkStream:  # type: ignore[override]
        self.connects.append(host)
        return await self._real.connect_tcp(host, port, **kwargs)  # type: ignore[arg-type]

    async def sleep(self, seconds: float) -> None:
        await self._real.sleep(seconds)


# ---------------------------------------------------------------- the backend


@pytest.mark.parametrize(
    "answers",
    [
        ["169.254.169.254"],
        ["127.0.0.1", "169.254.169.254"],  # any bad answer refuses the name
        ["::ffff:169.254.169.254"],
        ["fd00:ec2::254"],
        ["fe80::1"],
        ["100.100.100.200"],
    ],
)
async def test_backend_refuses_names_resolving_to_metadata(answers: list[str]) -> None:
    inner = RecordingBackend()
    backend = MetadataGuardBackend(
        inner, resolver=FakeDns({"imds.attacker.test": answers})
    )
    with pytest.raises(BlockedAddressError, match="cloud metadata or link-local"):
        await backend.connect_tcp("imds.attacker.test", 80)
    assert inner.connects == []


async def test_backend_refuses_literal_metadata_without_resolving() -> None:
    dns = FakeDns({})
    backend = MetadataGuardBackend(RecordingBackend(), resolver=dns)
    with pytest.raises(BlockedAddressError):
        await backend.connect_tcp("169.254.169.254", 80)
    assert dns.lookups == []


async def test_backend_connects_to_the_vetted_address() -> None:
    async with local_server(lambda h, p: (200, {}, "ok")) as (port, _seen):
        inner = RecordingBackend()
        backend = MetadataGuardBackend(
            inner, resolver=FakeDns({"api.local.test": ["127.0.0.1"]})
        )
        stream = await backend.connect_tcp("api.local.test", port, timeout=5)
        await stream.aclose()
        assert inner.connects == ["127.0.0.1"]  # the address checked, not the name


# --------------------------------------------------------------- SpecFetcher


async def test_spec_fetcher_refuses_a_name_resolving_to_metadata() -> None:
    dns = FakeDns({"imds.attacker.test": ["169.254.169.254"]})
    fetcher = SpecFetcher(timeout=5, resolver=dns)
    with pytest.raises(SpecError, match="resolves to a cloud metadata"):
        await fetcher.fetch("http://imds.attacker.test/latest/meta-data/")
    assert dns.lookups == ["imds.attacker.test"]


async def test_spec_fetcher_allows_loopback_names_and_keeps_the_host_header() -> None:
    async with local_server(lambda h, p: (200, {}, SPEC)) as (port, seen):
        fetcher = SpecFetcher(
            timeout=5, resolver=FakeDns({"spec.local.test": ["127.0.0.1"]})
        )
        assert (
            await fetcher.fetch(f"http://spec.local.test:{port}/openapi.json") == SPEC
        )
        assert [(h.host, h.path) for h in seen] == [
            (f"spec.local.test:{port}", "/openapi.json")
        ]


async def test_spec_fetcher_rechecks_every_redirect_hop() -> None:
    """DNS rebinding between hops: the same name resolves to IMDS the second time."""

    def route(host: str, path: str) -> tuple[int, dict[str, str], str]:
        if path == "/start":
            return 302, {"Location": "/latest/meta-data/"}, ""
        return 200, {}, "IMDS-CREDENTIALS"

    async with local_server(route) as (port, seen):
        dns = FakeDns({"rebind.attacker.test": [["127.0.0.1"], ["169.254.169.254"]]})
        fetcher = SpecFetcher(timeout=5, resolver=dns)
        with pytest.raises(SpecError, match="resolves to a cloud metadata"):
            await fetcher.fetch(f"http://rebind.attacker.test:{port}/start")
        assert [h.path for h in seen] == ["/start"]  # IMDS never reached
        assert dns.lookups == ["rebind.attacker.test", "rebind.attacker.test"]


# --------------------------------------------------------- diff's fetch_text


async def test_fetch_text_refuses_a_name_resolving_to_metadata() -> None:
    dns = FakeDns({"imds.attacker.test": ["169.254.169.254"]})
    with pytest.raises(SpecError, match="resolves to a cloud metadata"):
        await net.fetch_text(
            "http://imds.attacker.test/latest/meta-data/", resolver=dns
        )


async def test_fetch_text_follows_cross_host_redirects_but_not_to_metadata() -> None:
    def route(host: str, path: str) -> tuple[int, dict[str, str], str]:
        port = host.rsplit(":", 1)[1]
        if path == "/to-cdn":
            return 302, {"Location": f"http://cdn.local.test:{port}/spec.json"}, ""
        if path == "/to-imds-name":
            return 302, {"Location": f"http://imds.attacker.test:{port}/x"}, ""
        if path == "/to-imds-ip":
            return 302, {"Location": "http://169.254.169.254/latest/meta-data/"}, ""
        return 200, {}, SPEC

    async with local_server(route) as (port, seen):
        dns = FakeDns(
            {
                "spec.local.test": ["127.0.0.1"],
                "cdn.local.test": ["127.0.0.1"],
                "imds.attacker.test": ["169.254.169.254"],
            }
        )
        base = f"http://spec.local.test:{port}"
        assert await net.fetch_text(f"{base}/to-cdn", resolver=dns) == SPEC
        assert (seen[-1].host, seen[-1].path) == (
            f"cdn.local.test:{port}",
            "/spec.json",
        )
        with pytest.raises(SpecError, match="resolves to a cloud metadata"):
            await net.fetch_text(f"{base}/to-imds-name", resolver=dns)
        with pytest.raises(SpecError, match="cloud metadata address"):
            await net.fetch_text(f"{base}/to-imds-ip", resolver=dns)
        assert not any("imds" in h.host or "169.254" in h.host for h in seen)


async def test_fetch_text_sends_url_credentials_only_to_their_origin() -> None:
    def route(host: str, path: str) -> tuple[int, dict[str, str], str]:
        port = host.rsplit(":", 1)[1]
        if path == "/start":
            return 302, {"Location": "/spec.json"}, ""
        if path == "/spec.json":
            return 302, {"Location": f"http://cdn.local.test:{port}/final.json"}, ""
        return 200, {}, SPEC

    async with local_server(route) as (port, seen):
        dns = FakeDns(
            {"spec.local.test": ["127.0.0.1"], "cdn.local.test": ["127.0.0.1"]}
        )
        url = f"http://alice:PLACEHOLDER-PASSWORD@spec.local.test:{port}/start"
        assert await net.fetch_text(url, resolver=dns) == SPEC
    token = base64.b64encode(b"alice:PLACEHOLDER-PASSWORD").decode()
    assert [(h.host.split(":")[0], h.authorization) for h in seen] == [
        ("spec.local.test", f"Basic {token}"),
        ("spec.local.test", f"Basic {token}"),  # a same-origin hop keeps them
        ("cdn.local.test", ""),  # another origin never gets them
    ]


async def test_fetch_text_errors_never_show_url_credentials() -> None:
    dns = FakeDns({"down.local.test": ["127.0.0.1"]})
    with pytest.raises(SpecError) as info:
        await net.fetch_text(
            "http://alice:PLACEHOLDER-PASSWORD@down.local.test:9/openapi.json",
            resolver=dns,
            timeout=2,
        )
    assert "PLACEHOLDER-PASSWORD" not in str(info.value)
    assert "alice:***@down.local.test" in str(info.value)
