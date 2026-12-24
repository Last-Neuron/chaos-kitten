"""Scope enforcement: which URLs the scanner is allowed to contact.

:class:`ScopePolicy` is consulted by the executor before every request *and*
before every redirect hop. It evaluates the exact :class:`httpx.URL` object
that will be sent, so parser differentials (``http://a.com\\@b.com``,
``http://a.com@b.com``) cannot smuggle a request to another host.

Rules:

* Only ``http`` and ``https`` URLs are ever in scope.
* The target host (from ``target.base_url``) is always in scope on the target
  port and on the default ports 80/443 (so http→https upgrades work). Other
  ports of the target host must be listed explicitly, which stops a hostile
  target from bouncing the scanner to e.g. ``localhost:6379``.
* ``safety.allowed_domains`` entries may be:

  - an exact host (``api.example.com``) — any port;
  - a host with port (``api.example.com:8443``, ``[::1]:8080``);
  - a wildcard (``*.example.com``) — subdomains only, *not* the apex;
  - an IP literal or a CIDR network (``10.0.0.0/8``);
  - ``*`` — any host (cloud metadata endpoints are still denied);
  - a URL (``https://api.example.com/v1``) — reduced to its host[:port].

* Cloud metadata endpoints (``169.254.0.0/16``, ``fe80::/10``,
  ``fd00:ec2::254``, ``100.100.100.200``, ``metadata.google.internal``, …) are
  **always** denied unless the exact host/IP is the target itself or is listed
  verbatim (not via wildcard or CIDR) in ``allowed_domains``. Legacy numeric
  IPv4 spellings that the OS resolver accepts (``2852039166``, ``0xa9fea9fe``,
  ``0251.0376.0251.0376``) and IPv4-embedding IPv6 forms (``::ffff:a.b.c.d``,
  NAT64, 6to4) are normalised before the check.

Known limitation: the policy works on host names, not on resolved addresses,
so a name inside an allowed wildcard that *resolves* to a metadata address
(DNS rebinding) is not detected.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

import httpx

from chaos_kitten.exceptions import ConfigError, ScopeError

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ChaosKittenConfig

logger = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}

#: Networks that host cloud instance-metadata services (credential theft via
#: SSRF/redirects). Denied unless explicitly allowed.
METADATA_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # link-local: AWS/GCP/Azure/OCI/DO/ECS
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud
    ipaddress.ip_network("192.0.0.192/32"),  # Oracle Cloud (classic)
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDS over IPv6
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
)

#: Host names of metadata services.
METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.tencentyun.com",
        "metadata.platformequinix.com",
    }
)

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
#: The addresses of the IPv6 internet.
_UNICAST = ipaddress.ip_network("2000::/3")
_HOSTNAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.\-]*[a-z0-9_])?")
_LOOSE_IPV4 = re.compile(
    r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}", re.I
)


@dataclass(frozen=True)
class ScopeDecision:
    """Outcome of a scope check."""

    allowed: bool
    reason: str
    url: str = ""
    host: str = ""

    def __bool__(self) -> bool:
        return self.allowed


# --------------------------------------------------------------------------- helpers


def normalize_host(host: str) -> str:
    """Lower-case, strip IPv6 brackets and trailing dots, IDNA-encode."""
    h = host.strip().strip("[]").rstrip(".").lower()
    if not h or h.isascii():
        return h
    try:
        return httpx.URL(f"http://{h}/").raw_host.decode("ascii").lower()
    except (httpx.InvalidURL, UnicodeError, ValueError):
        return h


def parse_ip(host: str) -> IPAddress | None:
    """Parse ``host`` as an IP address, accepting legacy numeric IPv4 forms.

    ``2852039166``, ``0xa9fea9fe`` and ``0251.0376.0251.0376`` all name
    169.254.169.254 to ``getaddrinfo``; so they do here.
    """
    h = normalize_host(host)
    if not h:
        return None
    try:
        return ipaddress.ip_address(h.split("%", 1)[0])
    except ValueError:
        pass
    if _LOOSE_IPV4.fullmatch(h):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h))
        except OSError:
            return None
    return None


def _ip_variants(ip: IPAddress) -> list[IPAddress]:
    """The address plus any IPv4 address embedded in an IPv6 form."""
    out: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            out.append(ip.sixtofour)
        if ip.teredo is not None:
            out.extend(ip.teredo)
        if ip in _NAT64 or (
            int(ip) >> 32 == 0 and int(ip) > 1
        ):  # NAT64 / IPv4-compatible
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def is_metadata_host(host: str) -> bool:
    """Whether ``host`` names a cloud metadata service."""
    h = normalize_host(host)
    if h in METADATA_HOSTNAMES:
        return True
    ip = parse_ip(h)
    if ip is None:
        return False
    return any(
        v in net
        for v in _ip_variants(ip)
        for net in METADATA_NETWORKS
        if v.version == net.version
    )


def is_public_address(address: str) -> bool:
    """Whether ``address`` is an IP address of the public internet.

    Loopback, private, link-local, shared (carrier) and reserved addresses are not, and
    neither is an IPv6 form that carries one of them.
    """
    ip = parse_ip(address)
    if (
        isinstance(ip, ipaddress.IPv6Address)
        and ip not in _NAT64
        and ip not in _UNICAST
    ):
        return False  # also site-local and translated addresses, which count as global
    return ip is not None and all(
        variant.is_global and not variant.is_multicast for variant in _ip_variants(ip)
    )


def url_port(url: httpx.URL) -> int:
    """Effective port of ``url`` (default port when not explicit)."""
    return url.port or DEFAULT_PORTS.get(url.scheme, 0)


def origin_of(url: httpx.URL) -> str:
    """``scheme://host:port`` with the effective port (used as a rate-limit key)."""
    host = normalize_host(url.raw_host.decode("ascii", "replace"))
    if ":" in host:
        host = f"[{host}]"
    return f"{url.scheme}://{host}:{url_port(url)}"


def same_origin(a: httpx.URL, b: httpx.URL) -> bool:
    """RFC 6454 origin equality (scheme, host, effective port)."""
    return origin_of(a) == origin_of(b)


# ----------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class _Rule:
    kind: Literal["host", "wildcard", "ip", "network", "any"]
    host: str = ""
    ip: IPAddress | None = None
    network: IPNetwork | None = None
    port: int | None = None
    source: str = ""

    @property
    def explicit(self) -> bool:
        """Exact host/IP rules may allow metadata endpoints; patterns may not."""
        return self.kind in ("host", "ip")

    def matches(self, host: str, ip: IPAddress | None, port: int) -> bool:
        if self.port is not None and self.port != port:
            return False
        if self.kind == "any":
            return True
        if self.kind == "host":
            return host == self.host
        if self.kind == "wildcard":
            return host.endswith("." + self.host)
        if ip is None:
            return False
        if self.kind == "ip":
            return any(v == self.ip for v in _ip_variants(ip))
        assert self.network is not None
        return any(
            v in self.network
            for v in _ip_variants(ip)
            if v.version == self.network.version
        )


def parse_scope_entry(entry: str) -> _Rule:
    """Parse one ``allowed_domains`` entry. Raises :class:`ConfigError`."""
    raw = entry.strip()
    if not raw:
        raise ConfigError("empty entry in safety.allowed_domains")
    if raw == "*":
        return _Rule("any", source=entry)
    if "/" in raw and "://" not in raw:
        try:
            return _Rule(
                "network", network=ipaddress.ip_network(raw, strict=False), source=entry
            )
        except ValueError as exc:
            raise ConfigError(
                f"invalid CIDR in safety.allowed_domains: {entry!r}"
            ) from exc
    try:
        ip = ipaddress.ip_address(raw.strip("[]"))
        return _Rule("ip", ip=ip, host=normalize_host(raw), source=entry)
    except ValueError:
        pass
    wildcard = False
    candidate = raw
    if "://" not in candidate:
        if candidate.startswith("*."):
            wildcard, candidate = True, candidate[2:]
        candidate = f"http://{candidate}"
    try:
        url = httpx.URL(candidate)
    except (httpx.InvalidURL, ValueError) as exc:
        raise ConfigError(f"invalid host in safety.allowed_domains: {entry!r}") from exc
    host = normalize_host(url.raw_host.decode("ascii", "replace"))
    if not host or not (_HOSTNAME.fullmatch(host) or parse_ip(host) is not None):
        raise ConfigError(
            f"invalid host in safety.allowed_domains: {entry!r}",
            hint="Use 'api.example.com', 'api.example.com:8443', '*.example.com' or a CIDR.",
        )
    port = url.port
    if wildcard:
        return _Rule("wildcard", host=host, port=port, source=entry)
    ip_val = parse_ip(host)
    if ip_val is not None:
        return _Rule("ip", ip=ip_val, host=host, port=port, source=entry)
    return _Rule("host", host=host, port=port, source=entry)


# ---------------------------------------------------------------------------- policy


class ScopePolicy:
    """Decides whether a URL may be contacted. Immutable after construction."""

    def __init__(self, target_url: str, allowed: Iterable[str] = ()) -> None:
        try:
            target = httpx.URL(target_url)
        except (httpx.InvalidURL, ValueError) as exc:
            raise ConfigError(f"invalid target URL: {target_url!r}") from exc
        if target.scheme not in ALLOWED_SCHEMES or not target.raw_host:
            raise ConfigError(
                f"target URL must be an absolute http(s) URL: {target_url!r}"
            )
        self.target_url = target
        self.target_host = normalize_host(target.raw_host.decode("ascii"))
        self.target_ip = parse_ip(self.target_host)
        self._target_ports = frozenset({url_port(target), 80, 443})
        self._rules: tuple[_Rule, ...] = tuple(parse_scope_entry(e) for e in allowed)
        if any(r.kind == "any" for r in self._rules):
            logger.warning(
                "safety.allowed_domains contains '*': every host is in scope"
            )

    @classmethod
    def from_config(cls, config: ChaosKittenConfig) -> ScopePolicy:
        """Build the policy from ``target.base_url`` + ``safety.allowed_domains``."""
        return cls(config.target.base_url, config.safety.allowed_domains)

    @property
    def allowed_entries(self) -> list[str]:
        return [r.source for r in self._rules]

    def check(self, url: str | httpx.URL) -> ScopeDecision:
        """Return whether ``url`` is in scope (never raises)."""
        try:
            u = url if isinstance(url, httpx.URL) else httpx.URL(url)
        except (httpx.InvalidURL, ValueError, TypeError):
            return ScopeDecision(False, "invalid URL", str(url))
        shown = str(u.copy_with(userinfo=b"")) if u.userinfo else str(u)
        scheme = u.scheme
        if scheme not in ALLOWED_SCHEMES:
            return ScopeDecision(
                False, f"scheme {scheme or '(none)'!r} is not allowed", shown
            )
        host = normalize_host(u.raw_host.decode("ascii", "replace"))
        if not host:
            return ScopeDecision(False, "URL has no host", shown)
        port = url_port(u)
        ip = parse_ip(host)

        target_match = self._matches_target(host, ip) and port in self._target_ports
        if is_metadata_host(host):
            explicit = target_match or any(
                r.explicit and r.matches(host, ip, port) for r in self._rules
            )
            if not explicit:
                return ScopeDecision(
                    False,
                    f"{host} is a cloud metadata endpoint (always blocked)",
                    shown,
                    host,
                )
        if target_match:
            return ScopeDecision(True, "target host", shown, host)
        for rule in self._rules:
            if rule.matches(host, ip, port):
                return ScopeDecision(True, f"allowed by {rule.source!r}", shown, host)
        if self._matches_target(host, ip):
            return ScopeDecision(
                False, f"port {port} of the target host is not in scope", shown, host
            )
        return ScopeDecision(False, f"host {host} is not in scope", shown, host)

    def require(self, url: str | httpx.URL) -> httpx.URL:
        """Return the parsed URL or raise :class:`ScopeError` if out of scope."""
        decision = self.check(url)
        if not decision.allowed:
            raise ScopeError(
                f"{decision.url or url} is outside the scan scope: {decision.reason}",
                hint="Add the host to safety.allowed_domains if you own it.",
            )
        return url if isinstance(url, httpx.URL) else httpx.URL(url)

    def _matches_target(self, host: str, ip: IPAddress | None) -> bool:
        if host == self.target_host:
            return True
        if ip is not None and self.target_ip is not None:
            return any(v == self.target_ip for v in _ip_variants(ip))
        return False


__all__ = [
    "METADATA_HOSTNAMES",
    "METADATA_NETWORKS",
    "ScopeDecision",
    "ScopePolicy",
    "is_metadata_host",
    "is_public_address",
    "normalize_host",
    "origin_of",
    "parse_ip",
    "parse_scope_entry",
    "same_origin",
    "url_port",
]
