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
import time
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import anyio
import httpcore
import pytest

from chaos_kitten.cli import net
from chaos_kitten.exceptions import SpecError
from chaos_kitten.http.pinning import (
    CONNECTION_ATTEMPT_DELAY,
    BlockedAddressError,
    MetadataGuardBackend,
    PinnedTransport,
    interleave_families,
)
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


# ----------------------------------------------- racing several addresses


class FakeStream(httpcore.AsyncNetworkStream):
    def __init__(self, address: str) -> None:
        self.address = address
        self.closed = False

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return b""

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        return None

    async def aclose(self) -> None:
        self.closed = True


class FakeBackend(httpcore.AsyncNetworkBackend):
    """Inner backend: per address ``"ok"``, ``"refuse"``, ``"hang"``, a delay
    before connecting (``0.05``) or ``("late", delay)``: connects after the
    delay even when cancelled (a connection that completes after the winner).
    """

    def __init__(self, behaviour: dict[str, Any]) -> None:
        self.behaviour = behaviour
        self.started: list[tuple[str, float]] = []
        self.cancelled: list[str] = []
        self.streams: dict[str, FakeStream] = {}
        self.t0 = time.monotonic()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.started.append((host, time.monotonic() - self.t0))
        how = self.behaviour[host]
        try:
            if how == "refuse":
                raise httpcore.ConnectError(f"{host}: connection refused")
            if how == "hang":
                await anyio.sleep(3600)
            elif isinstance(how, tuple):
                with anyio.CancelScope(shield=True):
                    await anyio.sleep(how[1])
            elif isinstance(how, float):
                await anyio.sleep(how)
        except anyio.get_cancelled_exc_class():
            self.cancelled.append(host)
            raise
        self.streams[host] = FakeStream(host)
        return self.streams[host]

    async def sleep(self, seconds: float) -> None:
        await anyio.sleep(seconds)

    @property
    def order(self) -> list[str]:
        return [address for address, _at in self.started]


def guard(
    answers: list[str], behaviour: dict[str, Any]
) -> tuple[MetadataGuardBackend, FakeBackend]:
    inner = FakeBackend(behaviour)
    backend = MetadataGuardBackend(inner, resolver=FakeDns({"api.test": answers}))
    return backend, inner


def test_address_families_are_interleaved() -> None:
    v6 = ["2001:db8::1", "2001:db8::2", "2001:db8::3"]
    v4 = ["192.0.2.1", "192.0.2.2"]
    assert interleave_families([*v6, *v4]) == [
        "2001:db8::1",
        "192.0.2.1",
        "2001:db8::2",
        "192.0.2.2",
        "2001:db8::3",
    ]
    # the resolver's first family leads
    assert interleave_families([*v4, *v6]) == [
        "192.0.2.1",
        "2001:db8::1",
        "192.0.2.2",
        "2001:db8::2",
        "2001:db8::3",
    ]
    assert interleave_families(v4) == v4
    assert interleave_families([]) == []


async def test_a_hanging_address_does_not_hold_up_the_next() -> None:
    """Blackholed IPv6, working IPv4: connected one attempt delay later, not
    after the connect timeout; the hanging attempt is cancelled."""
    backend, inner = guard(
        ["2001:db8::1", "2001:db8::2", "192.0.2.1"],
        {"2001:db8::1": "hang", "2001:db8::2": "hang", "192.0.2.1": "ok"},
    )
    started = time.monotonic()
    stream = await backend.connect_tcp("api.test", 443, timeout=5)
    elapsed = time.monotonic() - started
    assert stream is inner.streams["192.0.2.1"]
    assert CONNECTION_ATTEMPT_DELAY * 0.8 <= elapsed < 1.0, elapsed
    assert inner.order == ["2001:db8::1", "192.0.2.1"]  # interleaved; v6 #2 unused
    assert inner.cancelled == ["2001:db8::1"]


async def test_a_failed_attempt_starts_the_next_at_once() -> None:
    backend, inner = guard(
        ["2001:db8::1", "192.0.2.1"],
        {"2001:db8::1": "refuse", "192.0.2.1": "ok"},
    )
    started = time.monotonic()
    stream = await backend.connect_tcp("api.test", 443, timeout=5)
    assert time.monotonic() - started < CONNECTION_ATTEMPT_DELAY
    assert stream is inner.streams["192.0.2.1"]


async def test_the_first_connection_wins_and_the_others_are_closed() -> None:
    """The second attempt connects first; the first one completes late (it
    ignores cancellation) and is closed, never leaked."""
    backend, inner = guard(
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        {"192.0.2.1": ("late", 0.4), "192.0.2.2": 0.05, "192.0.2.3": "hang"},
    )
    stream = await backend.connect_tcp("api.test", 443, timeout=5)
    assert stream is inner.streams["192.0.2.2"]
    assert not inner.streams["192.0.2.2"].closed
    assert inner.streams["192.0.2.1"].closed  # completed after the winner
    assert inner.order == ["192.0.2.1", "192.0.2.2"]  # won before the third began


async def test_all_addresses_failing_raises_the_last_error() -> None:
    backend, inner = guard(
        ["2001:db8::1", "192.0.2.1", "192.0.2.2"],
        {"2001:db8::1": "refuse", "192.0.2.1": "refuse", "192.0.2.2": "refuse"},
    )
    with pytest.raises(
        httpcore.ConnectError, match=r"192\.0\.2\.2: connection refused"
    ):
        await backend.connect_tcp("api.test", 443, timeout=5)
    assert inner.order == ["2001:db8::1", "192.0.2.1", "192.0.2.2"]


async def test_the_connect_timeout_bounds_the_whole_race() -> None:
    backend, inner = guard(
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        {"192.0.2.1": "hang", "192.0.2.2": "hang", "192.0.2.3": "hang"},
    )
    started = time.monotonic()
    with pytest.raises(httpcore.ConnectTimeout, match="connecting to api.test"):
        # The third attempt starts at 0.5 s; leave a slow machine time to get there.
        await backend.connect_tcp("api.test", 443, timeout=1.5)
    assert 1.4 <= time.monotonic() - started < 3
    assert sorted(inner.cancelled) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert inner.streams == {}


async def test_only_vetted_addresses_are_connected() -> None:
    """Every answer is vetted before the first attempt: one metadata address
    refuses the name, even if a good address would answer first."""
    backend, inner = guard(
        ["192.0.2.1", "192.0.2.1", "2001:db8::1"],
        {"192.0.2.1": "refuse", "2001:db8::1": "refuse"},
    )
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("api.test", 443, timeout=5)
    assert inner.order == ["192.0.2.1", "2001:db8::1"]  # deduplicated, no name
    refused, refused_inner = guard(
        ["192.0.2.1", "169.254.169.254"], {"192.0.2.1": "ok"}
    )
    with pytest.raises(BlockedAddressError):
        await refused.connect_tcp("api.test", 443, timeout=5)
    assert refused_inner.started == []


async def test_spec_fetcher_survives_a_blackholed_ipv6_address() -> None:
    """End to end: the IPv6 answer never connects, IPv4 serves the spec."""

    class Blackhole(httpcore.AsyncNetworkBackend):
        def __init__(self) -> None:
            self.real = httpcore.AnyIOBackend()

        async def connect_tcp(
            self, host: str, port: int, **kwargs: Any
        ) -> httpcore.AsyncNetworkStream:
            if host.startswith("2001:db8:"):
                await anyio.sleep(3600)  # packets dropped
            return await self.real.connect_tcp(host, port, **kwargs)

        async def sleep(self, seconds: float) -> None:
            await anyio.sleep(seconds)

    async with local_server(lambda h, p: (200, {}, SPEC)) as (port, _seen):
        dns = FakeDns({"dual.local.test": ["2001:db8::1", "127.0.0.1"]})
        fetcher = SpecFetcher(
            timeout=10, transport=PinnedTransport(resolver=dns, inner=Blackhole())
        )
        started = time.monotonic()
        assert await fetcher.fetch(f"http://dual.local.test:{port}/x.json") == SPEC
        assert time.monotonic() - started < 2.0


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
