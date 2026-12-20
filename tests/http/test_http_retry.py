"""Retry-After parsing and the retry policy."""

from __future__ import annotations

import random
from datetime import datetime, timezone

import pytest

from chaos_kitten.http.retry import RetryPolicy, parse_retry_after
from chaos_kitten.models.http import ErrorKind

NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("30", 30.0),
        (" 2 ", 2.0),
        ("1.5", 1.5),
        ("0", 0.0),
        ("86400", 86400.0),
        ("99999999999999", 99999999999999.0),
        ("Tue, 08 Dec 2026 12:00:10 GMT", 10.0),
        ("Tue, 08 Dec 2026 12:00:10 -0000", 10.0),  # naive → UTC
        ("Wed, 21 Oct 2015 07:28:00 GMT", 0.0),  # past
        ("inf", None),
        ("Infinity", None),
        ("nan", None),
        ("-5", None),
        ("1e9", None),
        ("garbage", None),
        ("", None),
        (None, None),
        ("9" * 100, None),
    ],
)
def test_parse_retry_after(value: str | None, expected: float | None) -> None:
    assert parse_retry_after(value, now=NOW) == expected


def test_far_future_date_is_parsed_not_clamped() -> None:
    value = parse_retry_after("Wed, 21 Oct 2099 07:28:00 GMT", now=NOW)
    assert value is not None and value > 1e9


def test_backoff_full_jitter_never_exceeds_cap() -> None:
    policy = RetryPolicy(base_backoff=1, max_backoff=10, jitter=True)
    rng = random.Random(1)
    delays = [policy.backoff(a, rng) for a in range(20) for _ in range(50)]
    assert max(delays) <= 10.0 and min(delays) >= 0.0
    assert RetryPolicy(base_backoff=1, max_backoff=10, jitter=False).backoff(2) == 4.0
    assert (
        RetryPolicy(base_backoff=1, max_backoff=10, jitter=False).backoff(500) == 10.0
    )


def test_429_with_retry_after_retries_and_pauses_host() -> None:
    d = RetryPolicy().on_status(
        method="POST", status=429, retry_after="3", attempt=0, now=NOW
    )
    assert d.retry and d.delay == 3.0 and d.pause_host == 3.0


def test_retry_after_above_cap_gives_up_and_pauses_for_cap() -> None:
    policy = RetryPolicy(max_retry_after=120)
    for header in ("86400", "Wed, 21 Oct 2099 07:28:00 GMT"):
        d = policy.on_status(
            method="GET", status=429, retry_after=header, attempt=0, now=NOW
        )
        assert not d.retry
        assert d.pause_host == 120
        assert d.give_up == ErrorKind.RATE_LIMITED
        assert "cap" in d.reason


@pytest.mark.parametrize("header", ["inf", "nan", "-1", "bogus"])
def test_invalid_retry_after_falls_back_to_backoff(header: str) -> None:
    policy = RetryPolicy(base_backoff=0.5, max_backoff=4, jitter=False)
    d = policy.on_status(
        method="GET", status=429, retry_after=header, attempt=1, now=NOW
    )
    assert d.retry and d.delay == 1.0


def test_503_retried_502_only_for_idempotent() -> None:
    policy = RetryPolicy(jitter=False)
    assert policy.on_status(
        method="POST", status=503, retry_after=None, attempt=0
    ).retry
    assert policy.on_status(method="GET", status=502, retry_after=None, attempt=0).retry
    assert not policy.on_status(
        method="POST", status=502, retry_after=None, attempt=0
    ).retry
    assert not policy.on_status(
        method="GET", status=500, retry_after=None, attempt=0
    ).retry
    assert (
        policy.on_status(
            method="GET", status=502, retry_after=None, attempt=0
        ).pause_host
        == 0
    )


def test_retry_disabled_or_exhausted_still_reports_rate_limit() -> None:
    policy = RetryPolicy(max_retries=2)
    d = policy.on_status(
        method="GET", status=429, retry_after="1", attempt=0, allowed=False
    )
    assert not d.retry and d.give_up == ErrorKind.RATE_LIMITED and d.pause_host == 1.0
    d = policy.on_status(method="GET", status=429, retry_after="1", attempt=2)
    assert not d.retry and d.give_up == ErrorKind.RATE_LIMITED
    d = policy.on_status(method="GET", status=503, retry_after="1", attempt=2)
    assert not d.retry and d.give_up is None


def test_error_retry_rules() -> None:
    policy = RetryPolicy(jitter=False)
    # never delivered → safe to retry any method
    assert policy.on_error(
        method="POST", kind=ErrorKind.CONNECT, maybe_delivered=False, attempt=0
    ).retry
    # maybe delivered → only idempotent
    assert not policy.on_error(
        method="POST", kind=ErrorKind.PROTOCOL, maybe_delivered=True, attempt=0
    ).retry
    assert policy.on_error(
        method="GET", kind=ErrorKind.PROTOCOL, maybe_delivered=True, attempt=0
    ).retry
    # timeouts / TLS / invalid requests are final
    for kind in (ErrorKind.TIMEOUT, ErrorKind.TLS, ErrorKind.INVALID_REQUEST):
        assert not policy.on_error(
            method="GET", kind=kind, maybe_delivered=False, attempt=0
        ).retry
    # spec.retry=False and exhaustion
    assert not policy.on_error(
        method="GET",
        kind=ErrorKind.CONNECT,
        maybe_delivered=False,
        attempt=0,
        allowed=False,
    ).retry
    assert not policy.on_error(
        method="GET", kind=ErrorKind.CONNECT, maybe_delivered=False, attempt=3
    ).retry
