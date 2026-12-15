"""The MCP target guard: who may be scanned, checked before the scan and at every connect."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

import httpcore
import httpx
import pytest

from chaos_kitten.config.schema import ExecutorConfig
from chaos_kitten.exceptions import ConfigError
from chaos_kitten.mcp_server.guard import (
    LOCALHOST_ADDRESSES,
    GuardedNetworkBackend,
    GuardedTransport,
    TargetGuard,
    TargetNotAllowedError,
    parse_allow_target,
)
from tests.mcp_server._support import FakeResolver
from tests.mcp_server._target import RunningTarget


def guard(
    resolver: FakeResolver, *entries: str, loopback_only: bool = False
) -> TargetGuard:
    return TargetGuard.from_entries(
        entries, loopback_only=loopback_only, resolver=resolver
    )


# ------------------------------------------------------------ --allow-target


@pytest.mark.parametrize(
    ("entry", "glob", "network", "port"),
    [
        ("staging.example.com", "staging.example.com", None, None),
        ("*.dev.example.com", "*.dev.example.com", None, None),
        ("API.Example.COM.", "api.example.com", None, None),
        ("staging.example.com:8443", "staging.example.com", None, 8443),
        ("https://staging.example.com:9000/api", "staging.example.com", None, 9000),
        ("http://staging.example.com", "staging.example.com", None, None),
        ("203.0.113.7", None, "203.0.113.7/32", None),
        ("203.0.113.7:8080", None, "203.0.113.7/32", 8080),
        ("[2001:db8::1]:8443", None, "2001:db8::1/128", 8443),
        ("2001:db8::1", None, "2001:db8::1/128", None),
        ("10.20.0.0/16", None, "10.20.0.0/16", None),
        ("*", "*", None, None),
    ],
)
def test_parse_allow_target(
    entry: str, glob: str | None, network: str | None, port: int | None
) -> None:
    rule = parse_allow_target(entry)
    assert rule.host_glob == glob
    assert (str(rule.network) if rule.network else None) == network
    assert rule.port == port
    assert rule.source == entry


@pytest.mark.parametrize(
    "entry",
    [
        "",
        "   ",
        "ftp://host",
        "host:99999",
        "host:abc",
        "[::1",
        "10.0.0.0/99",
        "a b",
        "h/x",
    ],
)
def test_invalid_allow_target(entry: str) -> None:
    with pytest.raises(ConfigError):
        parse_allow_target(entry)


# ------------------------------------------------------------- defaults


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000",
        "http://127.10.0.1",
        "http://[::1]:8080/api",
        "http://10.0.0.8",
        "http://172.20.1.1",
        "http://192.168.1.10:3000",
        "http://[fd00::1]",
        "http://[::ffff:127.0.0.1]",  # IPv4-mapped loopback
        "http://localhost:8000",
        "http://api.localhost:8000",
        "http://LOCALHOST.:8000",
        "http://api.internal:8080",  # resolves to 10.1.2.3
    ],
)
async def test_default_allows_local_and_private(
    url: str, resolver: FakeResolver
) -> None:
    decision = await guard(resolver).check_url(url)
    assert decision.allowed, decision.reason


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://8.8.8.8", "not a loopback or private address"),
        ("http://[2001:4860::8888]", "not a loopback or private address"),
        ("http://evil.example", "resolves to 93.184.216.34"),
        ("http://mixed.example", "resolves to 93.184.216.34"),  # one public answer
        ("http://nowhere.example", "does not resolve"),
        ("http://169.254.169.254/latest", "metadata"),
        ("http://metadata.google.internal", "metadata"),
        ("http://meta.example", "metadata"),
        ("http://0.0.0.0:8000", "not a destination address"),
        ("http://100.64.0.1", "not a loopback or private address"),  # CGNAT
        ("http://[fe80::1]", "metadata"),  # link-local is treated as metadata
        ("ftp://127.0.0.1", "only absolute http(s) URLs"),
        ("/relative", "only absolute http(s) URLs"),
        ("http://user:pw@127.0.0.1", "credentials in the URL"),
        ("http://", "only absolute http(s) URLs"),
    ],
)
async def test_default_refuses(url: str, reason: str, resolver: FakeResolver) -> None:
    decision = await guard(resolver).check_url(url)
    assert not decision.allowed
    assert reason in decision.reason


async def test_localhost_names_never_hit_dns(resolver: FakeResolver) -> None:
    g = guard(resolver)
    assert await g.addresses_for("localhost", 80) == list(LOCALHOST_ADDRESSES)
    assert await g.addresses_for("a.b.localhost", 80) == list(LOCALHOST_ADDRESSES)
    assert resolver.calls == []


async def test_loopback_only_mode(resolver: FakeResolver) -> None:
    g = guard(resolver, loopback_only=True)
    assert await g.check_url("http://127.0.0.1:1")
    assert not await g.check_url("http://10.0.0.1")
    assert not await g.check_url("http://api.internal")
    assert "loopback only" in str(g.describe()["default"])


# ------------------------------------------------------------- --allow-target


async def test_allowlisted_glob_accepts_a_public_name(resolver: FakeResolver) -> None:
    g = guard(resolver, "*.example")
    decision = await g.check_url("http://staging.example/api")
    assert decision.allowed
    assert "--allow-target '*.example'" in decision.reason
    assert decision.addresses == ("93.184.216.40",)
    # A glob never unlocks cloud metadata.
    assert not await g.check_url("http://meta.example")


async def test_port_scoped_rule(resolver: FakeResolver) -> None:
    g = guard(resolver, "staging.example:8443", "203.0.113.7:9000")
    assert await g.check_url("https://staging.example:8443")
    assert not await g.check_url("https://staging.example")  # 443
    assert await g.check_url("http://203.0.113.7:9000")
    assert not await g.check_url("http://203.0.113.7:9001")


async def test_cidr_and_ip_rules(resolver: FakeResolver) -> None:
    g = guard(resolver, "93.184.216.0/24")
    assert await g.check_url("http://93.184.216.34")
    assert await g.check_url("http://evil.example")  # resolves inside the CIDR
    assert not await g.check_url("http://8.8.8.8")


async def test_star_allows_everything_but_metadata(resolver: FakeResolver) -> None:
    g = guard(resolver, "*")
    assert await g.check_url("http://8.8.8.8")
    assert await g.check_url("http://evil.example")
    assert not await g.check_url("http://169.254.169.254")
    assert not await g.check_url("http://[fd00:ec2::254]")  # AWS IPv6 metadata


async def test_rules_are_fixed_after_construction(resolver: FakeResolver) -> None:
    g = guard(resolver)
    assert isinstance(g.rules, tuple)  # nothing to append to
    assert not await g.check_url("http://evil.example")


async def test_resolver_timeout_refuses() -> None:
    async def slow(host: str, port: int) -> list[str]:
        await asyncio.sleep(10)
        return ["127.0.0.1"]

    g = TargetGuard(resolver=slow, resolve_timeout=0.05)
    decision = await g.check_url("http://slow.example")
    assert not decision.allowed and "timed out" in decision.reason


def test_static_check(resolver: FakeResolver) -> None:
    g = guard(resolver, "*.corp.example")
    assert g.static_check("http://127.0.0.1").allowed
    assert not g.static_check("http://8.8.8.8").allowed
    assert not g.static_check("http://169.254.169.254").allowed
    assert g.static_check("http://localhost:1").reason == "loopback name"
    assert "--allow-target" in g.static_check("http://x.corp.example").reason
    assert "checked when the scan starts" in g.static_check("http://other").reason
    assert resolver.calls == []


# --------------------------------------------------------- connect-time guard


class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Records connects and refuses them (no real socket)."""

    def __init__(self) -> None:
        self.connects: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        self.connects.append((host, port))
        raise httpcore.ConnectError(f"recorded {host}")


async def test_backend_connects_to_the_validated_address(
    resolver: FakeResolver,
) -> None:
    inner = RecordingBackend()
    backend = GuardedNetworkBackend(guard(resolver), inner)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("api.internal", 8080)
    assert inner.connects == [("10.1.2.3", 8080)]


async def test_backend_tries_every_localhost_address(resolver: FakeResolver) -> None:
    inner = RecordingBackend()
    backend = GuardedNetworkBackend(guard(resolver), inner)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("localhost", 3000)
    assert inner.connects == [("127.0.0.1", 3000), ("::1", 3000)]


async def test_backend_refuses_before_connecting(resolver: FakeResolver) -> None:
    inner = RecordingBackend()
    backend = GuardedNetworkBackend(guard(resolver), inner)
    for host in ("evil.example", "8.8.8.8", "169.254.169.254", "nowhere.example"):
        with pytest.raises(
            httpcore.ConnectError, match="refused by the MCP target guard"
        ):
            await backend.connect_tcp(host, 80)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_unix_socket("/var/run/docker.sock")
    assert inner.connects == []


async def test_dns_rebinding_is_caught_at_connect(resolver: FakeResolver) -> None:
    g = guard(resolver)
    assert await g.check_url("http://rebind.example")  # validated: 127.0.0.1
    resolver.table["rebind.example"] = ["93.184.216.34"]  # the answer changes
    inner = RecordingBackend()
    with pytest.raises(httpcore.ConnectError, match="refused"):
        await GuardedNetworkBackend(g, inner).connect_tcp("rebind.example", 80)
    assert inner.connects == []


async def test_guarded_transport_against_a_real_loopback_server(
    live_target: RunningTarget, resolver: FakeResolver
) -> None:
    g = guard(resolver)
    transport = GuardedTransport(g, ExecutorConfig(), max_connections=4)
    async with httpx.AsyncClient(transport=transport) as client:
        ok = await client.get(f"{live_target.url}/health")
        assert ok.status_code == 200 and ok.json() == {"status": "ok"}
        # A name allowed by DNS answer: connects to the validated address.
        resolver.table["named.lan"] = ["127.0.0.1"]
        named = await client.get(f"http://named.lan:{live_target.port}/health")
        assert named.status_code == 200
        with pytest.raises(httpx.ConnectError, match="refused by the MCP target guard"):
            await client.get(f"http://evil.example:{live_target.port}/health")
    assert ("GET", "/health") in live_target.state.requests


def test_guarded_transport_has_no_proxy_and_checks_its_pool() -> None:
    transport = GuardedTransport(TargetGuard(), ExecutorConfig(), max_connections=2)
    assert isinstance(transport._pool, httpcore.AsyncConnectionPool)
    assert isinstance(transport._pool._network_backend, GuardedNetworkBackend)


def test_describe_lists_rules(resolver: FakeResolver) -> None:
    g = guard(resolver, "*.dev.example", "10.9.0.0/16")
    info = g.describe()
    assert info["allow_target"] == ["*.dev.example", "10.9.0.0/16"]
    assert "metadata" in str(info["never"])


def test_ip_allowed_canonicalises_mapped_addresses(resolver: FakeResolver) -> None:
    g = guard(resolver)
    mapped = ipaddress.ip_address("::ffff:10.0.0.1")
    assert g.ip_allowed(mapped, 80)
    assert not g.ip_allowed(ipaddress.ip_address("::ffff:8.8.8.8"), 80)
    assert not g.ip_allowed(ipaddress.ip_address("::ffff:169.254.169.254"), 80)


async def test_refusal_hint_names_the_human_flag(resolver: FakeResolver) -> None:
    with pytest.raises(TargetNotAllowedError) as info:
        await guard(resolver).addresses_for("evil.example", 443)
    assert "chaos-kitten mcp --allow-target evil.example" in (info.value.hint or "")
    assert "tool arguments cannot" in (info.value.hint or "")
