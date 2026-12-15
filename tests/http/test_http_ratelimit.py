"""Token bucket, host pause and concurrency limiter (virtual time)."""

from __future__ import annotations

import asyncio

import pytest

from chaos_kitten.http.ratelimit import HostLimiter, RateLimiter, TokenBucket

from .conftest import FakeClock


async def test_bucket_rate_respected_with_fake_clock() -> None:
    clock = FakeClock(start=0.0)
    bucket = TokenBucket(rate=2, burst=1, clock=clock, sleep=clock.sleep)
    times = []
    for _ in range(5):
        await bucket.acquire()
        times.append(clock())
    assert times == pytest.approx([0.0, 0.5, 1.0, 1.5, 2.0])


async def test_bucket_allows_initial_burst_then_rate() -> None:
    clock = FakeClock(start=0.0)
    bucket = TokenBucket(rate=10, burst=5, clock=clock, sleep=clock.sleep)
    for _ in range(5):
        await bucket.acquire()
    assert clock() == 0.0
    await bucket.acquire()
    assert clock() == pytest.approx(0.1)


async def test_bucket_is_fifo_fair_under_contention() -> None:
    clock = FakeClock(start=0.0)
    bucket = TokenBucket(rate=1, burst=1, clock=clock, sleep=clock.sleep)
    order: list[int] = []

    async def worker(i: int) -> None:
        await bucket.acquire()
        order.append(i)

    await asyncio.gather(*(worker(i) for i in range(6)))
    assert order == list(range(6))
    assert clock() == pytest.approx(5.0)


async def test_bucket_debt_for_bursts() -> None:
    clock = FakeClock(start=0.0)
    bucket = TokenBucket(rate=10, burst=2, clock=clock, sleep=clock.sleep)
    await bucket.acquire(6)  # waits for a full bucket only, then goes into debt
    assert clock() == 0.0
    assert bucket.tokens == pytest.approx(-4.0)
    await bucket.acquire()  # must repay 5 tokens at 10/s
    assert clock() == pytest.approx(0.5)


async def test_bucket_cancellation_releases_lock_without_consuming() -> None:
    bucket = TokenBucket(rate=1, burst=1)  # real clock
    await bucket.acquire()
    waiter = asyncio.ensure_future(bucket.acquire())
    await asyncio.sleep(0.01)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    assert not bucket._lock.locked()


def test_bucket_validation() -> None:
    with pytest.raises(ValueError):
        TokenBucket(rate=0, burst=1)
    with pytest.raises(ValueError):
        TokenBucket(rate=1, burst=0)


async def test_host_pause_blocks_every_worker() -> None:
    clock = FakeClock(start=0.0)
    host = HostLimiter(
        TokenBucket(1000, 1000, clock=clock, sleep=clock.sleep),
        10,
        clock=clock,
        sleep=clock.sleep,
    )
    host.pause(5)
    host.pause(2)  # never shortens an existing pause
    assert host.paused_for == 5
    started: list[float] = []

    async def worker() -> None:
        await host.acquire_token()
        started.append(clock())

    await asyncio.gather(*(worker() for _ in range(4)))
    assert min(started) >= 5.0


async def test_limiter_bounds_concurrency() -> None:
    limiter = RateLimiter(
        rate=1000, burst=1000, max_concurrency=3, per_host_concurrency=10
    )
    active = 0
    peak = 0

    async def job(key: str) -> None:
        nonlocal active, peak
        async with limiter.slot(key):
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.005)
            active -= 1

    await asyncio.gather(*(job(f"h{i % 2}") for i in range(20)))
    assert peak == 3 and limiter.peak_in_flight == 3 and limiter.in_flight == 0


async def test_limiter_per_host_concurrency() -> None:
    limiter = RateLimiter(
        rate=1000, burst=1000, max_concurrency=10, per_host_concurrency=2
    )
    active: dict[str, int] = {"a": 0, "b": 0}
    peak: dict[str, int] = {"a": 0, "b": 0}

    async def job(key: str) -> None:
        async with limiter.slot(key):
            active[key] += 1
            peak[key] = max(peak[key], active[key])
            await asyncio.sleep(0.005)
            active[key] -= 1

    await asyncio.gather(*(job("a" if i % 2 else "b") for i in range(12)))
    assert peak == {"a": 2, "b": 2}


async def test_limiter_host_registry_and_pause() -> None:
    clock = FakeClock(start=0.0)
    limiter = RateLimiter(
        rate=5,
        burst=1,
        max_concurrency=1,
        per_host_concurrency=1,
        clock=clock,
        sleep=clock.sleep,
    )
    assert limiter.host("x") is limiter.host("x")
    limiter.pause("x", 3)
    async with limiter.burst_slot("x", 4) as host:
        assert clock() >= 3.0
        assert host.bucket.tokens < 0  # burst charged as debt


def test_limiter_validation() -> None:
    with pytest.raises(ValueError):
        RateLimiter(rate=1, burst=1, max_concurrency=0, per_host_concurrency=1)
