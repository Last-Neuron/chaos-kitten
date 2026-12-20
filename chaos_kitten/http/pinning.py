"""Connection pinning for downloads made outside a scan (spec previews, ``diff``).

A check on the *name* in a URL cannot stop a host name that resolves to a
cloud metadata service (``169.254.169.254``), and a check that resolves the
name first is defeated by DNS rebinding: the connection resolves it again.
:class:`MetadataGuardBackend` therefore resolves the host itself, refuses to
connect when **any** address is a cloud-metadata or link-local address
(:func:`~chaos_kitten.http.scope.is_metadata_host`), and connects to the
vetted address it just checked. Every connection goes through it, so each
redirect hop (and each new connection to the same host) is checked again.
TLS still verifies the certificate against the host *name*: httpcore takes
the SNI / hostname from the request's origin, not from the connected address.

Loopback and private (RFC 1918 / ULA) addresses stay allowed: users scan
their local and development APIs.

Scans do not use this: their executor applies the scope policy
(:mod:`chaos_kitten.http.scope`) to every request.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Any

import httpcore
import httpx

from chaos_kitten.http.scope import is_metadata_host

#: ``(host, port) -> addresses`` (tests inject a fake resolver).
Resolver = Callable[[str, int], Awaitable[Sequence[str]]]


class BlockedAddressError(httpcore.ConnectError):
    """The host is, or resolves to, a cloud-metadata / link-local address."""


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` with the system resolver (``getaddrinfo``)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


class MetadataGuardBackend(httpcore.AsyncNetworkBackend):
    """A network backend that vets the resolved address before connecting.

    Args:
        inner: the backend that opens the vetted connection (default: the
            backend httpcore would use).
        resolver: name resolution (default :func:`system_resolver`).
    """

    def __init__(
        self,
        inner: httpcore.AsyncNetworkBackend | None = None,
        *,
        resolver: Resolver | None = None,
    ) -> None:
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()
        self._resolve = resolver if resolver is not None else system_resolver

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if is_metadata_host(host):
            raise BlockedAddressError(
                f"refusing to connect to a cloud metadata address ({host})"
            )
        try:
            found = await asyncio.wait_for(self._resolve(host, port), timeout)
        except asyncio.TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"resolving {host} timed out") from exc
        except OSError as exc:
            raise httpcore.ConnectError(f"cannot resolve {host}: {exc}") from exc
        addresses = _unique(found)
        if not addresses:
            raise httpcore.ConnectError(f"{host} did not resolve to any address")
        blocked = [address for address in addresses if is_metadata_host(address)]
        if blocked:
            raise BlockedAddressError(
                f"refusing to connect to {host}: it resolves to a cloud metadata "
                f"or link-local address ({blocked[0]})"
            )
        options = list(socket_options) if socket_options is not None else None
        error: httpcore.ConnectError | httpcore.ConnectTimeout | None = None
        for address in addresses:
            try:
                return await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                error = exc
        assert error is not None
        raise error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are not used for downloads")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """An :class:`httpx.AsyncHTTPTransport` whose connections go through
    :class:`MetadataGuardBackend` (no proxy, no environment settings)."""

    def __init__(
        self,
        *,
        verify: bool = True,
        resolver: Resolver | None = None,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        super().__init__(verify=verify, trust_env=False)
        # httpx has no public hook for the network backend: replace its pool
        # with an equivalent one (same TLS settings) that uses the guard.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=False),
            network_backend=MetadataGuardBackend(inner, resolver=resolver),
        )


def blocked_reason(exc: BaseException) -> str | None:
    """The message of a :class:`BlockedAddressError` behind ``exc`` (httpx wraps it)."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, BlockedAddressError):
            return str(current)
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


__all__ = [
    "BlockedAddressError",
    "MetadataGuardBackend",
    "PinnedTransport",
    "Resolver",
    "blocked_reason",
    "system_resolver",
]
