"""Which scan targets the MCP server accepts, checked before a scan *and* at every connect.

A coding agent decides what to scan, and an agent can be steered by text it
reads (a README, an issue, a scanned response). So the MCP server only scans
development targets unless the **human** who started it allowed more:

* by default: loopback (``127.0.0.0/8``, ``::1``) and private networks
  (RFC 1918 ``10/8``, ``172.16/12``, ``192.168/16`` and the IPv6 unique-local
  range ``fc00::/7``). ``localhost`` and ``*.localhost`` always mean loopback
  (RFC 6761) and are never looked up in DNS. Other host names such as
  ``*.local``, ``host.docker.internal`` or a docker-compose service name are
  accepted when *every* address they resolve to is in those networks;
* ``--allow-target`` entries given on the ``chaos-kitten mcp`` command line:
  host globs (``staging.example.com``, ``*.dev.example.com``, optionally with
  ``:port``), IP addresses and CIDR networks. A name matched by a glob may
  resolve to any address except a cloud metadata endpoint;
* never: cloud metadata endpoints (``169.254.0.0/16``, ``fe80::/10``,
  ``metadata.google.internal`` …), names that do not resolve, names that
  resolve to *any* public address, ``0.0.0.0``.

Tool arguments cannot change any of this: :class:`TargetGuard` is built once
from the command line and only read afterwards.

The check runs twice. :meth:`TargetGuard.check_url` validates a target before
a scan starts, and :class:`GuardedTransport` repeats it for every TCP
connection the scan opens, connecting to the exact address it validated. A
host name whose DNS answer changes during the scan (DNS rebinding) therefore
cannot redirect the scan to a public address.
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import logging
import re
import socket
import ssl
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final
from urllib.parse import urlsplit

import httpcore
import httpx

from chaos_kitten.exceptions import ConfigError, ScopeError
from chaos_kitten.http.scope import is_metadata_host, normalize_host, parse_ip

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ExecutorConfig

logger = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

#: ``resolver(host, port)`` → IP address strings (tests inject a fake one).
Resolver = Callable[[str, int], Awaitable[list[str]]]

LOOPBACK_NETWORKS: Final[tuple[IPNetwork, ...]] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
PRIVATE_NETWORKS: Final[tuple[IPNetwork, ...]] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
#: Names that conventionally mean "this machine / this LAN" (documentation and
#: the static check of ``validate_config``; scans still resolve them).
DEV_HOST_NAMES: Final = frozenset({"localhost", "host.docker.internal"})
DEV_HOST_SUFFIXES: Final = (".localhost", ".local")
#: Where ``localhost`` and ``*.localhost`` connect, in order (no DNS lookup).
LOCALHOST_ADDRESSES: Final = ("127.0.0.1", "::1")

_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
_HOST_GLOB_RE: Final = re.compile(r"[a-z0-9*?_.\-]+")
_RESOLVE_TIMEOUT: Final = 10.0
_MAX_ADDRESSES: Final = 32


class TargetNotAllowedError(ScopeError):
    """The MCP server refuses to scan or connect to this host."""


@dataclass(frozen=True)
class AllowRule:
    """One ``--allow-target`` entry."""

    source: str
    host_glob: str | None = None
    network: IPNetwork | None = None
    port: int | None = None

    def matches_name(self, host: str, port: int) -> bool:
        """Whether this rule allows the host *name* ``host`` on ``port``."""
        if self.host_glob is None or (self.port is not None and self.port != port):
            return False
        return fnmatch.fnmatchcase(host, self.host_glob)

    def matches_ip(self, ip: IPAddress, port: int) -> bool:
        """Whether this rule allows the address ``ip`` on ``port`` (``*`` allows any)."""
        if self.port is not None and self.port != port:
            return False
        if self.host_glob == "*":
            return True
        if self.network is None:
            return False
        return ip.version == self.network.version and ip in self.network


def _parse_port(text: str, entry: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ConfigError(f"invalid port in --allow-target {entry!r}")
    return int(text)


def parse_allow_target(entry: str) -> AllowRule:
    """Parse one ``--allow-target`` value.

    Accepted forms: ``host``, ``host:port``, ``*.example.com``,
    ``http(s)://host[:port][/path]`` (reduced to host and port), an IPv4/IPv6
    address (``[::1]:8080`` with a port) or a CIDR network (``10.1.0.0/16``).
    ``*`` alone allows every host (except cloud metadata endpoints).

    Raises:
        ConfigError: the entry cannot be parsed.
    """
    raw = (entry or "").strip()
    if not raw:
        raise ConfigError("empty --allow-target value")
    port: int | None = None
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme.lower() not in _DEFAULT_PORTS or not parts.hostname:
            raise ConfigError(
                f"invalid --allow-target {entry!r}: only http(s) URLs are accepted"
            )
        try:
            port = parts.port
        except ValueError as exc:
            raise ConfigError(f"invalid port in --allow-target {entry!r}") from exc
        host = parts.hostname
    elif "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ConfigError(
                f"invalid CIDR network in --allow-target {entry!r}"
            ) from exc
        return AllowRule(source=entry, network=network)
    elif raw.startswith("["):
        close = raw.find("]")
        if close < 0:
            raise ConfigError(f"invalid --allow-target {entry!r}: missing ']'")
        host, rest = raw[1:close], raw[close + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ConfigError(f"invalid --allow-target {entry!r}")
            port = _parse_port(rest[1:], entry)
    elif raw.count(":") == 1:
        host, port_text = raw.split(":", 1)
        port = _parse_port(port_text, entry)
    else:
        host = raw
    ip = parse_ip(host)
    if ip is not None and "*" not in host:
        network = ipaddress.ip_network(ip)
        return AllowRule(source=entry, network=network, port=port)
    glob = host.strip().rstrip(".").lower()
    if glob != "*" and not glob.isascii():
        glob = normalize_host(glob)
    if not glob or not _HOST_GLOB_RE.fullmatch(glob):
        raise ConfigError(
            f"invalid host in --allow-target {entry!r}",
            hint="Use 'api.example.com', '*.dev.example.com', 'host:8443', "
            "'10.1.0.0/16' or an http(s) URL.",
        )
    return AllowRule(source=entry, host_glob=glob, port=port)


def _canonical(ip: IPAddress) -> IPAddress:
    """The IPv4 address behind an IPv4-mapped IPv6 address, else ``ip``."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_localhost_name(host: str) -> bool:
    """Whether ``host`` is ``localhost`` or a name below it (RFC 6761 section 6.3)."""
    return host == "localhost" or host.endswith(".localhost")


def _url_port(url: httpx.URL) -> int:
    return url.port or _DEFAULT_PORTS.get(url.scheme, 0)


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` with the system resolver (in a worker thread)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


@dataclass(frozen=True)
class GuardDecision:
    """Outcome of a target check."""

    allowed: bool
    reason: str
    host: str = ""
    addresses: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.allowed


class TargetGuard:
    """Decides which hosts a scan started through MCP may contact.

    Args:
        rules: the human's ``--allow-target`` entries.
        loopback_only: drop the private networks from the defaults (only
            loopback stays allowed without an explicit rule).
        resolver: async ``resolver(host, port)`` → addresses (tests).
        resolve_timeout: seconds a DNS lookup may take.
    """

    def __init__(
        self,
        rules: Sequence[AllowRule] = (),
        *,
        loopback_only: bool = False,
        resolver: Resolver | None = None,
        resolve_timeout: float = _RESOLVE_TIMEOUT,
    ) -> None:
        self.rules: tuple[AllowRule, ...] = tuple(rules)
        self.loopback_only = loopback_only
        self.default_networks: tuple[IPNetwork, ...] = (
            LOOPBACK_NETWORKS if loopback_only else LOOPBACK_NETWORKS + PRIVATE_NETWORKS
        )
        self._resolver: Resolver = resolver or system_resolver
        self._resolve_timeout = resolve_timeout

    @classmethod
    def from_entries(
        cls,
        entries: Iterable[str],
        *,
        loopback_only: bool = False,
        resolver: Resolver | None = None,
    ) -> TargetGuard:
        """Build a guard from raw ``--allow-target`` strings (raises :class:`ConfigError`)."""
        return cls(
            [parse_allow_target(e) for e in entries],
            loopback_only=loopback_only,
            resolver=resolver,
        )

    def describe(self) -> dict[str, object]:
        """A JSON-safe description of the policy (shown to agents and humans)."""
        return {
            "default": "loopback only"
            if self.loopback_only
            else "loopback and private networks (127.0.0.0/8, ::1, 10/8, 172.16/12, "
            "192.168/16, fc00::/7); localhost and *.localhost are loopback; other host "
            "names must resolve only to such addresses",
            "allow_target": [r.source for r in self.rules],
            "never": "cloud metadata endpoints, public addresses not allowed by --allow-target",
        }

    # -------------------------------------------------------------- checks

    def ip_allowed(self, ip: IPAddress, port: int) -> bool:
        """Whether a connection to the address ``ip`` on ``port`` is allowed."""
        ip = _canonical(ip)
        if is_metadata_host(str(ip)):
            return False
        if any(ip.version == n.version and ip in n for n in self.default_networks):
            return True
        return any(rule.matches_ip(ip, port) for rule in self.rules)

    def _name_rule(self, host: str, port: int) -> AllowRule | None:
        for rule in self.rules:
            if rule.matches_name(host, port):
                return rule
        return None

    async def _resolve(self, host: str, port: int) -> list[str]:
        try:
            found = await asyncio.wait_for(
                self._resolver(host, port), timeout=self._resolve_timeout
            )
        except asyncio.TimeoutError as exc:
            raise TargetNotAllowedError(f"resolving {host} timed out") from exc
        except OSError as exc:
            raise TargetNotAllowedError(
                f"{host} does not resolve ({exc.strerror or exc})",
                hint="Check the host name; the MCP server only scans hosts it can verify.",
            ) from exc
        out: list[str] = []
        for address in found:
            if address not in out:
                out.append(address)
            if len(out) >= _MAX_ADDRESSES:
                break
        return out

    async def addresses_for(self, host: str, port: int) -> list[str]:
        """The addresses a connection to ``host:port`` may use, in resolver order.

        Raises:
            TargetNotAllowedError: the host (or one of its addresses) is not allowed.
        """
        name = normalize_host(host)
        if not name:
            raise TargetNotAllowedError("the URL has no host")
        if is_metadata_host(name):
            raise TargetNotAllowedError(
                f"{name} is a cloud metadata endpoint; the MCP server never scans it"
            )
        literal = parse_ip(name)
        if literal is not None:
            ip = _canonical(literal)
            if ip.is_unspecified:
                raise TargetNotAllowedError(
                    f"{name} is not a destination address",
                    hint="Use http://127.0.0.1:<port> (or http://[::1]:<port>) instead.",
                )
            if self.ip_allowed(ip, port):
                return [str(ip)]
            raise TargetNotAllowedError(
                f"{name} is not a loopback or private address",
                hint=self._allow_hint(name),
            )
        if is_localhost_name(name):
            return list(LOCALHOST_ADDRESSES)
        rule = self._name_rule(name, port)
        addresses = await self._resolve(name, port)
        if not addresses:
            raise TargetNotAllowedError(f"{name} does not resolve to any address")
        allowed: list[str] = []
        for address in addresses:
            try:
                ip = _canonical(ipaddress.ip_address(address.split("%", 1)[0]))
            except ValueError as exc:
                raise TargetNotAllowedError(
                    f"{name} resolved to an unusable address {address!r}"
                ) from exc
            if is_metadata_host(str(ip)):
                raise TargetNotAllowedError(
                    f"{name} resolves to {ip}, a cloud metadata address; the MCP "
                    "server never connects to it"
                )
            if rule is None and not self.ip_allowed(ip, port):
                raise TargetNotAllowedError(
                    f"{name} resolves to {ip}, which is not a loopback or private address",
                    hint=self._allow_hint(name),
                )
            allowed.append(str(ip))
        return allowed

    async def check_url(self, url: str) -> GuardDecision:
        """Whether a scan of ``url`` is allowed (resolves the host name)."""
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, TypeError, ValueError):
            return GuardDecision(False, "not a valid URL")
        if parsed.scheme not in _DEFAULT_PORTS or not parsed.host:
            return GuardDecision(False, "only absolute http(s) URLs can be scanned")
        if parsed.userinfo:
            return GuardDecision(
                False, "credentials in the URL are not accepted; use identities instead"
            )
        host = normalize_host(parsed.host)
        try:
            addresses = await self.addresses_for(host, _url_port(parsed))
        except TargetNotAllowedError as exc:
            reason = exc.message + (f" ({exc.hint})" if exc.hint else "")
            return GuardDecision(False, reason, host)
        rule = self._name_rule(host, _url_port(parsed))
        if is_localhost_name(host):
            reason = "loopback name"
        elif rule is not None:
            reason = f"allowed by --allow-target {rule.source!r}"
        else:
            reason = "loopback/private address"
        return GuardDecision(True, reason, host, tuple(addresses))

    def static_check(self, url: str) -> GuardDecision:
        """Like :meth:`check_url` but without DNS (names get a conditional answer)."""
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, TypeError, ValueError):
            return GuardDecision(False, "not a valid URL")
        if parsed.scheme not in _DEFAULT_PORTS or not parsed.host:
            return GuardDecision(False, "only absolute http(s) URLs can be scanned")
        host = normalize_host(parsed.host)
        port = _url_port(parsed)
        if is_metadata_host(host):
            return GuardDecision(False, "cloud metadata endpoint", host)
        literal = parse_ip(host)
        if literal is not None:
            ok = not _canonical(literal).is_unspecified and self.ip_allowed(
                literal, port
            )
            return GuardDecision(
                ok,
                "loopback/private address"
                if ok
                else "not a loopback or private address",
                host,
            )
        if is_localhost_name(host):
            return GuardDecision(True, "loopback name", host)
        rule = self._name_rule(host, port)
        if rule is not None:
            return GuardDecision(
                True, f"allowed by --allow-target {rule.source!r}", host
            )
        return GuardDecision(
            True,
            f"allowed if {host} resolves only to loopback/private addresses "
            "(checked when the scan starts)",
            host,
        )

    def _allow_hint(self, host: str) -> str:
        return (
            "The MCP server only scans local and private targets. If you own this "
            f"host, the human running the server can allow it with "
            f"`chaos-kitten mcp --allow-target {host}`; tool arguments cannot."
        )


# ------------------------------------------------------- connect-time guard


class GuardedNetworkBackend(httpcore.AsyncNetworkBackend):
    """An httpcore network backend that applies a :class:`TargetGuard` to every connect.

    It resolves the host itself, refuses the connection unless every address
    is allowed, and connects to a validated address (TLS still verifies the
    original host name, which httpcore passes to ``start_tls``).
    """

    def __init__(
        self, guard: TargetGuard, inner: httpcore.AsyncNetworkBackend | None = None
    ) -> None:
        self._guard = guard
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            addresses = await self._guard.addresses_for(host, port)
        except TargetNotAllowedError as exc:
            logger.warning("connection to %s:%s refused: %s", host, port, exc.message)
            raise httpcore.ConnectError(
                f"refused by the MCP target guard: {exc.message}"
            ) from exc
        last: Exception | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        if last is None:  # pragma: no cover - addresses_for never returns []
            raise httpcore.ConnectError(f"no address to connect to for {host}")
        raise last

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError(
            "unix sockets are not allowed by the MCP target guard"
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _ssl_context(executor: ExecutorConfig) -> ssl.SSLContext:
    """The TLS context the executor would use (see ``HttpExecutor._verify``)."""
    if not executor.verify_tls:
        return httpx.create_ssl_context(verify=False, trust_env=False)
    if executor.ca_bundle:
        try:
            return ssl.create_default_context(cafile=executor.ca_bundle)
        except (OSError, ssl.SSLError) as exc:
            raise ConfigError(
                f"cannot load CA bundle {executor.ca_bundle!r}: {exc}"
            ) from exc
    return httpx.create_ssl_context(trust_env=False)


class GuardedTransport(httpx.AsyncHTTPTransport):
    """``httpx.AsyncHTTPTransport`` whose connections go through :class:`GuardedNetworkBackend`.

    No proxy support (a proxy would hide the real destination from the
    guard). Raises :class:`RuntimeError` when the installed httpx no longer
    has the connection-pool attribute this relies on, so a scan fails closed
    instead of running unguarded.
    """

    def __init__(
        self,
        guard: TargetGuard,
        executor: ExecutorConfig,
        *,
        max_connections: int,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        limits = httpx.Limits(
            max_connections=max(1, max_connections),
            max_keepalive_connections=executor.max_concurrency,
        )
        context = _ssl_context(executor)
        super().__init__(
            verify=context, http2=executor.http2, limits=limits, trust_env=False
        )
        if not isinstance(getattr(self, "_pool", None), httpcore.AsyncConnectionPool):
            raise RuntimeError(
                "this httpx version is not supported by the MCP target guard"
            )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=executor.http2,
            network_backend=network_backend or GuardedNetworkBackend(guard),
        )


__all__ = [
    "DEV_HOST_NAMES",
    "DEV_HOST_SUFFIXES",
    "LOCALHOST_ADDRESSES",
    "LOOPBACK_NETWORKS",
    "PRIVATE_NETWORKS",
    "AllowRule",
    "GuardDecision",
    "GuardedNetworkBackend",
    "GuardedTransport",
    "Resolver",
    "TargetGuard",
    "TargetNotAllowedError",
    "is_localhost_name",
    "parse_allow_target",
    "system_resolver",
]
