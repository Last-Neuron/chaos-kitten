"""Retry policy and ``Retry-After`` parsing.

Design rules (each one fixes a bug in the pre-1.0 executor):

* ``Retry-After`` is validated: only finite, non-negative delay-seconds or a
  valid HTTP-date are accepted (``inf``, ``nan``, ``-5``, ``1e9`` → ``None``).
* A server may not stall the scanner: a ``Retry-After`` above
  ``max_retry_after`` is *not* slept; the request gives up (``RATE_LIMITED``
  for 429) and a pause of ``max_retry_after`` is suggested instead. The
  executor applies a suggested pause to the whole host only while a short,
  retried pause helps; a give-up or an endpoint that stays throttled only
  holds back *that endpoint* (``HttpExecutor._apply_throttle``), so one
  locked-out login cannot stall the scan of every other endpoint.
* Backoff uses *full jitter* clamped **after** jitter, so it never exceeds
  ``max_backoff``.
* 429 and 503 are retried for any method (the server did not process the
  request); 502/504 only for idempotent methods.
* Transport errors are retried only when the request cannot have reached the
  server (connect failures), or for idempotent methods when it might have
  (connection reset mid-response). Timeouts are never retried: for a scanner
  a timeout is signal (time-based checks) and retrying multiplies scan time.
* ``RequestSpec.retry=False`` (timing-sensitive checks) disables all retries.
"""

from __future__ import annotations

import math
import random
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING

from chaos_kitten.models.http import ErrorKind

if TYPE_CHECKING:
    from chaos_kitten.config.schema import RetryConfig

#: Methods that may be repeated without changing the outcome (RFC 9110 §9.2.2).
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"})

_DELAY_SECONDS = re.compile(r"[0-9]{1,15}(?:\.[0-9]{1,6})?")


def parse_retry_after(
    value: str | None, *, now: datetime | None = None
) -> float | None:
    """Parse a ``Retry-After`` header into seconds from ``now``.

    Returns ``None`` for missing or invalid values. Never returns a negative,
    infinite or NaN number; HTTP-dates in the past yield ``0.0``. The value
    is *not* clamped here — :class:`RetryPolicy` decides what to do with
    large values.
    """
    if value is None:
        return None
    text = value.strip()
    if not text or len(text) > 64:
        return None
    if _DELAY_SECONDS.fullmatch(text):
        seconds = float(text)
        return seconds if math.isfinite(seconds) else None
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:  # pragma: no cover - older Pythons returned None
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    delta = (when - reference).total_seconds()
    if not math.isfinite(delta):
        return None
    return max(0.0, delta)


@dataclass(frozen=True)
class RetryDecision:
    """What to do after an attempt."""

    retry: bool
    delay: float = 0.0
    #: Suggested pause in seconds (429/503), whether or not we retry. The
    #: executor decides whether it applies to the whole host or one endpoint.
    pause_host: float = 0.0
    #: Error kind to report when giving up on a retryable status (429 → RATE_LIMITED).
    give_up: ErrorKind | None = None
    reason: str = ""


NO_RETRY = RetryDecision(False)


@dataclass(frozen=True)
class RetryPolicy:
    """Retry/backoff configuration (see module docstring for the rules)."""

    max_retries: int = 3
    base_backoff: float = 0.5
    max_backoff: float = 30.0
    max_retry_after: float = 120.0
    jitter: bool = True
    retry_statuses: frozenset[int] = frozenset({429, 503})
    idempotent_retry_statuses: frozenset[int] = frozenset({502, 504})

    @classmethod
    def from_config(cls, cfg: RetryConfig) -> RetryPolicy:
        return cls(
            max_retries=cfg.max_retries,
            base_backoff=cfg.base_backoff,
            max_backoff=cfg.max_backoff,
            max_retry_after=cfg.max_retry_after,
            jitter=cfg.jitter,
        )

    def backoff(self, attempt: int, rng: random.Random | None = None) -> float:
        """Delay before retry number ``attempt + 1`` (``attempt`` is 0-based).

        Full jitter: ``uniform(0, min(max_backoff, base * 2**attempt))``.
        """
        exp = min(max(attempt, 0), 62)
        ceiling = min(self.max_backoff, self.base_backoff * (2.0**exp))
        if not self.jitter:
            return ceiling
        return (rng or random).uniform(0.0, ceiling)

    def on_status(
        self,
        *,
        method: str,
        status: int,
        retry_after: str | None,
        attempt: int,
        allowed: bool = True,
        now: datetime | None = None,
        rng: random.Random | None = None,
    ) -> RetryDecision:
        """Decide after receiving ``status`` on (0-based) ``attempt``."""
        retryable = status in self.retry_statuses or (
            status in self.idempotent_retry_statuses
            and method.upper() in IDEMPOTENT_METHODS
        )
        if not retryable:
            return NO_RETRY
        throttling = status in (429, 503)
        give_up = ErrorKind.RATE_LIMITED if status == 429 else None
        hint = parse_retry_after(retry_after, now=now) if throttling else None
        if hint is not None and hint > self.max_retry_after:
            return RetryDecision(
                False,
                pause_host=self.max_retry_after,
                give_up=give_up,
                reason=(
                    f"server asked to retry after {hint:g}s, above the "
                    f"{self.max_retry_after:g}s cap; giving up"
                ),
            )
        delay = hint if hint is not None else self.backoff(attempt, rng)
        pause = delay if throttling else 0.0
        if not allowed or attempt >= self.max_retries:
            why = (
                "retries disabled for this request"
                if not allowed
                else "retries exhausted"
            )
            return RetryDecision(
                False, pause_host=pause, give_up=give_up, reason=f"HTTP {status}: {why}"
            )
        return RetryDecision(
            True, delay=delay, pause_host=pause, reason=f"HTTP {status}"
        )

    def on_error(
        self,
        *,
        method: str,
        kind: ErrorKind,
        maybe_delivered: bool,
        attempt: int,
        allowed: bool = True,
        rng: random.Random | None = None,
    ) -> RetryDecision:
        """Decide after a transport error of ``kind``."""
        if not allowed or attempt >= self.max_retries:
            return NO_RETRY
        if kind not in (ErrorKind.CONNECT, ErrorKind.PROTOCOL, ErrorKind.PROXY):
            return NO_RETRY  # timeouts, TLS and invalid requests are final
        if maybe_delivered and method.upper() not in IDEMPOTENT_METHODS:
            return NO_RETRY  # could double-submit a non-idempotent request
        return RetryDecision(True, delay=self.backoff(attempt, rng), reason=kind.value)


__all__ = [
    "IDEMPOTENT_METHODS",
    "NO_RETRY",
    "RetryDecision",
    "RetryPolicy",
    "parse_retry_after",
]
