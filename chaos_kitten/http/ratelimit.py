"""Rate limiting and concurrency control.

* :class:`TokenBucket` — a fair (FIFO), cancellation-safe async token bucket
  with an injectable clock and sleep, so tests can use virtual time.
* :class:`HostLimiter` — per-host state: a token bucket, a concurrency
  semaphore and ``pause_until`` (set when the host answers 429/503 so that
  *every* worker backs off, not just the one that got the response).
* :class:`RateLimiter` — the registry of host limiters plus the global
  concurrency semaphore.

Acquisition order for a normal request is: global semaphore → host semaphore
→ wait for ``pause_until`` → token → (re-check pause) → send. Bursts (race
tests) take one global/host slot and charge all their tokens at once as
*debt*, so they start together but the long-run rate is still honoured.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ExecutorConfig

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]

_EPSILON = 1e-9


class TokenBucket:
    """Async token bucket: ``rate`` tokens/second, capacity ``burst``.

    Waiters are served strictly in arrival order (``asyncio.Lock`` is FIFO):
    the waiter at the head sleeps while holding the lock, so a stream of small
    requests cannot starve a large one. Cancellation while waiting releases
    the lock without consuming tokens.

    ``acquire(n)`` with ``n > burst`` waits for a full bucket and then goes
    into debt (``tokens`` becomes negative); later callers wait for the debt
    to be repaid. This is how bursts are charged.
    """

    def __init__(
        self,
        rate: float,
        burst: int,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")
        self.rate = float(rate)
        self.burst = int(burst)
        self._clock = clock
        self._sleep = sleep
        self._tokens = float(burst)
        self._updated = clock()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = self._clock()
        elapsed = now - self._updated
        if elapsed > 0:
            self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate)
        self._updated = max(self._updated, now)

    @property
    def tokens(self) -> float:
        """Currently available tokens (may be negative while in debt)."""
        self._refill()
        return self._tokens

    async def acquire(self, n: int = 1) -> float:
        """Take ``n`` tokens, waiting as needed. Returns the time waited (seconds)."""
        if n < 1:
            raise ValueError("n must be >= 1")
        need = float(min(n, self.burst))
        waited = 0.0
        async with self._lock:
            while True:
                self._refill()
                if self._tokens + _EPSILON >= need:
                    break
                delay = (need - self._tokens) / self.rate
                await self._sleep(delay)
                waited += delay
            self._tokens -= n
        return waited


class HostLimiter:
    """Per-host throttle: bucket + concurrency semaphore + shared pause."""

    def __init__(
        self,
        bucket: TokenBucket,
        concurrency: int,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self.bucket = bucket
        self.semaphore = asyncio.Semaphore(concurrency)
        self.pause_until = 0.0
        self._clock = clock
        self._sleep = sleep

    def pause(self, seconds: float) -> None:
        """Make every worker wait ``seconds`` before its next request to this host."""
        if seconds > 0:
            self.pause_until = max(self.pause_until, self._clock() + seconds)

    @property
    def paused_for(self) -> float:
        return max(0.0, self.pause_until - self._clock())

    async def wait_unpaused(self) -> float:
        """Sleep until the host is no longer paused. Returns the time waited."""
        waited = 0.0
        while True:
            delay = self.pause_until - self._clock()
            if delay <= _EPSILON:
                return waited
            await self._sleep(delay)
            waited += delay

    async def acquire_token(self, n: int = 1) -> None:
        """Honour the pause, take ``n`` tokens, and honour any pause set meanwhile."""
        await self.wait_unpaused()
        await self.bucket.acquire(n)
        await self.wait_unpaused()


class RateLimiter:
    """Registry of :class:`HostLimiter` objects plus the global semaphore."""

    def __init__(
        self,
        *,
        rate: float,
        burst: int,
        max_concurrency: int,
        per_host_concurrency: int,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if max_concurrency < 1 or per_host_concurrency < 1:
            raise ValueError("concurrency limits must be >= 1")
        self.rate = rate
        self.burst = burst
        self.max_concurrency = max_concurrency
        self.per_host_concurrency = per_host_concurrency
        self._clock = clock
        self._sleep = sleep
        self._global = asyncio.Semaphore(max_concurrency)
        self._hosts: dict[str, HostLimiter] = {}
        self._in_flight = 0
        self.peak_in_flight = 0

    @classmethod
    def from_config(
        cls,
        executor: ExecutorConfig,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> RateLimiter:
        return cls(
            rate=executor.rate_limit,
            burst=executor.burst,
            max_concurrency=executor.max_concurrency,
            per_host_concurrency=executor.per_host_concurrency,
            clock=clock,
            sleep=sleep,
        )

    def host(self, key: str) -> HostLimiter:
        """The limiter for ``key`` (an origin such as ``https://api:443``)."""
        limiter = self._hosts.get(key)
        if limiter is None:
            bucket = TokenBucket(
                self.rate, self.burst, clock=self._clock, sleep=self._sleep
            )
            limiter = HostLimiter(
                bucket, self.per_host_concurrency, clock=self._clock, sleep=self._sleep
            )
            self._hosts[key] = limiter
        return limiter

    def pause(self, key: str, seconds: float) -> None:
        self.host(key).pause(seconds)

    @property
    def in_flight(self) -> int:
        """Slots currently held (normal requests and bursts)."""
        return self._in_flight

    @asynccontextmanager
    async def slot(self, key: str) -> AsyncIterator[HostLimiter]:
        """Hold one global and one per-host concurrency slot for ``key``.

        Tokens are *not* taken here: the caller takes one per wire request
        (retries and redirect hops included) via :meth:`HostLimiter.acquire_token`.
        """
        host = self.host(key)
        async with self._global, host.semaphore:
            self._in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self._in_flight)
            try:
                yield host
            finally:
                self._in_flight -= 1

    @asynccontextmanager
    async def burst_slot(self, key: str, n: int) -> AsyncIterator[HostLimiter]:
        """Hold one slot for a whole burst of ``n`` requests and charge ``n`` tokens."""
        async with self.burst_slots({key: n}) as hosts:
            yield hosts[key]

    @asynccontextmanager
    async def burst_slots(
        self, counts: Mapping[str, int]
    ) -> AsyncIterator[dict[str, HostLimiter]]:
        """Hold slots for a burst spanning several hosts (``{origin: requests}``).

        The burst takes **one** global permit (it is one unit of work), then
        one per-host permit per origin in sorted order, then charges each
        host's tokens. Taking a global permit per origin would deadlock a
        multi-origin burst when ``max_concurrency`` is smaller than the
        number of origins; the fixed order prevents lock-order inversion
        between concurrent bursts.
        """
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self._global)
            hosts: dict[str, HostLimiter] = {}
            for key in sorted(counts):
                host = self.host(key)
                await stack.enter_async_context(host.semaphore)
                hosts[key] = host
            self._in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self._in_flight)
            try:
                for key in sorted(counts):
                    await hosts[key].acquire_token(max(1, counts[key]))
                yield hosts
            finally:
                self._in_flight -= 1


__all__ = ["Clock", "HostLimiter", "RateLimiter", "Sleep", "TokenBucket"]
