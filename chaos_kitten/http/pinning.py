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

A name with several addresses is connected like ``anyio.connect_tcp`` (and
RFC 8305 "Happy Eyeballs") would: once **all** of them are vetted, the
attempts race, families interleaved, each started
:data:`CONNECTION_ATTEMPT_DELAY` after the previous one (at once when that
one fails), all within the connect timeout. The first connection wins; the
others are cancelled or closed. An unreachable IPv6 address therefore cannot
stall a download that IPv4 would serve.

Loopback and private (RFC 1918 / ULA) addresses stay allowed: users scan
their local and development APIs. ``public_only`` refuses them too, for a download that
has no reason to reach them (:mod:`chaos_kitten.audit.fetch`).

Scans do not use this: their executor applies the scope policy
(:mod:`chaos_kitten.http.scope`) to every request.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from itertools import chain, zip_longest
from typing import Any, Final

import anyio
import httpcore
import httpx

from chaos_kitten.http.scope import is_metadata_host, is_public_address

#: ``(host, port) -> addresses`` (tests inject a fake resolver).
Resolver = Callable[[str, int], Awaitable[Sequence[str]]]

#: RFC 8305 "Connection Attempt Delay": seconds between the start of one
#: connection attempt and the next (unless the previous one fails sooner).
CONNECTION_ATTEMPT_DELAY: Final = 0.25


class BlockedAddressError(httpcore.ConnectError):
    """The host is, or resolves to, a cloud-metadata / link-local address."""


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` with the system resolver (``getaddrinfo``)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


def interleave_families(addresses: Sequence[str]) -> list[str]:
    """``addresses`` with IPv6 and IPv4 alternating (RFC 8305, section 4).

    The family of the first address (the resolver's preference, usually
    IPv6) leads: first IPv6, first IPv4, second IPv6, second IPv4, and so on;
    the order within a family is kept.
    """
    if not addresses:
        return []
    lead = ":" in addresses[0]
    first = [a for a in addresses if (":" in a) == lead]
    other = [a for a in addresses if (":" in a) != lead]
    return [a for a in chain.from_iterable(zip_longest(first, other)) if a]


async def _discard(stream: httpcore.AsyncNetworkStream) -> None:
    """Close a connection nobody will use, even inside a cancelled scope."""
    with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
        await stream.aclose()


class MetadataGuardBackend(httpcore.AsyncNetworkBackend):
    """A network backend that vets the resolved address before connecting.

    Args:
        inner: the backend that opens the vetted connection (default: the
            backend httpcore would use).
        resolver: name resolution (default :func:`system_resolver`).
        public_only: also refuse every address that is not on the public internet
            (:func:`~chaos_kitten.http.scope.is_public_address`).
    """

    def __init__(
        self,
        inner: httpcore.AsyncNetworkBackend | None = None,
        *,
        resolver: Resolver | None = None,
        public_only: bool = False,
    ) -> None:
        self._public_only = public_only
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
        step = "resolving"
        try:
            with anyio.fail_after(timeout):
                addresses = await self._vetted_addresses(host, port)
                step = "connecting to"
                return await self._race(
                    interleave_families(addresses),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=(
                        list(socket_options) if socket_options is not None else None
                    ),
                )
        except (TimeoutError, asyncio.TimeoutError) as exc:
            raise httpcore.ConnectTimeout(f"{step} {host} timed out") from exc

    async def _vetted_addresses(self, host: str, port: int) -> list[str]:
        """Every address of ``host``; refused if **any** of them is a metadata one."""
        try:
            found = await self._resolve(host, port)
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
        inside = [address for address in addresses if not is_public_address(address)]
        if self._public_only and inside:
            raise BlockedAddressError(
                f"refusing to connect to {host}: it resolves to an address that is not "
                f"on the public internet ({inside[0]})"
            )
        return addresses

    async def _race(
        self,
        addresses: Sequence[str],
        port: int,
        *,
        timeout: float | None,
        local_address: str | None,
        socket_options: list[Any] | None,
    ) -> httpcore.AsyncNetworkStream:
        """Connect to the first of ``addresses`` that answers (RFC 8305 style).

        Raises:
            Exception: the error of the attempt that failed last, when all fail.
        """
        winner: httpcore.AsyncNetworkStream | None = None
        errors: list[Exception] = []

        async def attempt(address: str, failed: anyio.Event) -> None:
            nonlocal winner
            try:
                stream = await self._inner.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:  # this address failed; the others go on
                errors.append(exc)
                failed.set()
                return
            if winner is None:
                winner = stream
                group.cancel_scope.cancel()  # stop the attempts still running
            else:  # connected after the winner
                await _discard(stream)

        try:
            async with anyio.create_task_group() as group:
                for address in addresses:
                    failed = anyio.Event()
                    # A partial, because mypy checks for Python 3.10 and cannot read how
                    # anyio 4.17 (for 3.11 and newer) passes arguments on.
                    group.start_soon(functools.partial(attempt, address, failed))
                    with anyio.move_on_after(CONNECTION_ATTEMPT_DELAY):
                        await failed.wait()
        except BaseException:  # timed out or cancelled: keep no connection open
            if winner is not None:
                await _discard(winner)
            raise
        if winner is not None:
            return winner
        raise errors[-1]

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
        public_only: bool = False,
    ) -> None:
        super().__init__(verify=verify, trust_env=False)
        # httpx has no public hook for the network backend: replace its pool
        # with an equivalent one (same TLS settings) that uses the guard.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=False),
            network_backend=MetadataGuardBackend(
                inner, resolver=resolver, public_only=public_only
            ),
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
    "CONNECTION_ATTEMPT_DELAY",
    "BlockedAddressError",
    "MetadataGuardBackend",
    "PinnedTransport",
    "Resolver",
    "blocked_reason",
    "interleave_families",
    "system_resolver",
]
