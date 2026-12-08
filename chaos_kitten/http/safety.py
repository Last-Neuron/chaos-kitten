"""Safety policy: the destructive-action guard, request budget and time limit.

:class:`SafetyPolicy` answers three questions for the executor:

1. *May this request be sent at all?* (:meth:`SafetyPolicy.check`)

   * ``exclude_paths`` globs are never touched (``/logout``, ``/admin/*``,
     ``*/delete*``). Matching is case-insensitive and also runs against the
     percent-decoded, dot-segment-normalised path so ``/api/../LOG%4fUT``
     cannot sneak past ``/logout``.
   * Unless ``destructive_mode`` is on: ``DELETE`` (and ``PURGE``) requests,
     specs flagged ``destructive=True`` and *method-override* tricks
     (``X-HTTP-Method-Override: DELETE``, ``?_method=DELETE``) are blocked.

2. *Is there budget left?* (:meth:`SafetyPolicy.try_reserve`) — the
   ``max_requests`` budget counts every request put on the wire (retries and
   redirect hops included) and is reserved atomically (all-or-nothing for
   bursts).

3. *Is there time left?* (:meth:`SafetyPolicy.check_time`) — ``max_duration``
   seconds since :meth:`SafetyPolicy.start`.

``dry_run`` is exposed for the executor, which then builds and audits requests
without sending them.
"""

from __future__ import annotations

import fnmatch
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import unquote

from chaos_kitten.config.schema import ChaosKittenConfig, SafetyConfig
from chaos_kitten.models.http import ErrorKind, FormBody, RequestSpec

#: Methods that destroy data and are blocked unless destructive mode is on.
DESTRUCTIVE_METHODS = frozenset({"DELETE", "PURGE"})

#: Headers/parameters commonly honoured as HTTP method overrides.
METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-http-method", "x-method-override"}
)
METHOD_OVERRIDE_PARAMS = frozenset({"_method"})


@dataclass(frozen=True)
class SafetyDecision:
    """Outcome of a safety check; ``kind`` is set when the request is refused."""

    allowed: bool
    reason: str = ""
    kind: ErrorKind | None = None

    def __bool__(self) -> bool:
        return self.allowed


ALLOW = SafetyDecision(True)


def remove_dot_segments(path: str) -> str:
    """RFC 3986 §5.2.4 dot-segment removal (what most servers do before routing)."""
    out: list[str] = []
    segments = path.split("/")
    for i, seg in enumerate(segments):
        if seg == ".":
            if i == len(segments) - 1:
                out.append("")
            continue
        if seg == "..":
            if len(out) > 1:
                out.pop()
            if i == len(segments) - 1:
                out.append("")
            continue
        out.append(seg)
    result = "/".join(out)
    if path.startswith("/") and not result.startswith("/"):
        result = "/" + result
    return result


def path_candidates(paths: Iterable[str]) -> set[str]:
    """Normalised spellings of ``paths`` used for exclude-glob matching."""
    out: set[str] = set()
    for p in paths:
        if not p:
            continue
        p = p.split("?", 1)[0].split("#", 1)[0]
        decoded = p
        for _ in range(3):  # tolerate double/triple encoding
            nxt = unquote(decoded)
            if nxt == decoded:
                break
            decoded = nxt
        for variant in (p, decoded, remove_dot_segments(decoded)):
            v = variant.lower()
            if not v.startswith("/"):
                v = "/" + v
            out.add(v)
            stripped = v.rstrip("/")
            out.add(stripped or "/")
    return out


def _normalize_pattern(pattern: str) -> str:
    p = pattern.strip().lower()
    if p and not p.startswith(("/", "*")):
        p = "/" + p
    return p


class SafetyPolicy:
    """Destructive guard + request budget + time limit (one per scan)."""

    def __init__(
        self,
        *,
        destructive_mode: bool = False,
        exclude_paths: Sequence[str] = (),
        max_requests: int | None = None,
        max_duration: float | None = None,
        dry_run: bool = False,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests is not None and max_requests < 0:
            raise ValueError("max_requests must be >= 0")
        self.destructive_mode = destructive_mode
        self.exclude_paths = tuple(
            p for p in (_normalize_pattern(x) for x in exclude_paths) if p
        )
        self.max_requests = max_requests
        self.max_duration = max_duration
        self.dry_run = dry_run
        self._clock = clock
        self._used = 0
        self._started: float | None = None

    @classmethod
    def from_config(
        cls,
        config: ChaosKittenConfig | SafetyConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> SafetyPolicy:
        safety = config.safety if isinstance(config, ChaosKittenConfig) else config
        return cls(
            destructive_mode=safety.destructive_mode,
            exclude_paths=safety.exclude_paths,
            max_requests=safety.max_requests,
            max_duration=safety.max_duration,
            dry_run=safety.dry_run,
            clock=clock,
        )

    # ------------------------------------------------------------------ rules

    def check(
        self,
        spec: RequestSpec,
        *,
        method: str | None = None,
        paths: Iterable[str] = (),
    ) -> SafetyDecision:
        """Apply the exclude/destructive rules to ``spec``.

        ``paths`` are additional spellings of the request path (rendered path,
        full URL path) checked against ``exclude_paths`` besides ``spec.path``.
        """
        decision = self.check_path([spec.path, *paths])
        if not decision.allowed:
            return decision
        if self.destructive_mode:
            return ALLOW
        verb = (method or spec.method).strip().upper()
        if verb in DESTRUCTIVE_METHODS:
            return SafetyDecision(
                False,
                f"{verb} is blocked in non-destructive mode (use --allow-destructive)",
                ErrorKind.SAFETY_BLOCKED,
            )
        if spec.destructive:
            return SafetyDecision(
                False,
                "request is marked destructive; blocked in non-destructive mode",
                ErrorKind.SAFETY_BLOCKED,
            )
        override = _method_override(spec)
        if override in DESTRUCTIVE_METHODS:
            return SafetyDecision(
                False,
                f"method override to {override} is blocked in non-destructive mode",
                ErrorKind.SAFETY_BLOCKED,
            )
        return ALLOW

    def check_path(self, paths: Iterable[str]) -> SafetyDecision:
        """Refuse paths matching ``exclude_paths`` (used for redirect hops too)."""
        if not self.exclude_paths:
            return ALLOW
        candidates = path_candidates(paths)
        for pattern in self.exclude_paths:
            for cand in candidates:
                if fnmatch.fnmatchcase(cand, pattern):
                    return SafetyDecision(
                        False,
                        f"path matches exclude pattern {pattern!r}",
                        ErrorKind.SAFETY_BLOCKED,
                    )
        return ALLOW

    # ----------------------------------------------------------------- budget

    def start(self) -> None:
        """Start the ``max_duration`` clock (idempotent)."""
        if self._started is None:
            self._started = self._clock()

    @property
    def elapsed(self) -> float:
        return 0.0 if self._started is None else self._clock() - self._started

    def check_time(self) -> SafetyDecision:
        if (
            self.max_duration is not None
            and self._started is not None
            and self.elapsed >= self.max_duration
        ):
            return SafetyDecision(
                False,
                f"scan time limit of {self.max_duration:g}s reached",
                ErrorKind.BUDGET_EXHAUSTED,
            )
        return ALLOW

    @property
    def used(self) -> int:
        """Requests charged to the budget so far."""
        return self._used

    @property
    def remaining(self) -> int | None:
        return (
            None
            if self.max_requests is None
            else max(0, self.max_requests - self._used)
        )

    @property
    def exhausted(self) -> bool:
        return self.max_requests is not None and self._used >= self.max_requests

    def try_reserve(self, n: int = 1) -> bool:
        """Atomically charge ``n`` requests to the budget (all or nothing).

        Safe under asyncio because it never awaits between check and update.
        """
        if n < 0:
            raise ValueError("n must be >= 0")
        if self.max_requests is not None and self._used + n > self.max_requests:
            return False
        self._used += n
        return True

    def budget_decision(self) -> SafetyDecision:
        return SafetyDecision(
            False,
            f"request budget of {self.max_requests} exhausted",
            ErrorKind.BUDGET_EXHAUSTED,
        )


def _method_override(spec: RequestSpec) -> str | None:
    for name, value in spec.headers.items():
        if name.strip().lower() in METHOD_OVERRIDE_HEADERS:
            return value.strip().upper()
    for name, value in spec.query:
        if name.strip().lower() in METHOD_OVERRIDE_PARAMS:
            return value.strip().upper()
    if isinstance(spec.body, FormBody):
        for name, value in spec.body.fields:
            if name.strip().lower() in METHOD_OVERRIDE_PARAMS:
                return value.strip().upper()
    return None


__all__ = [
    "DESTRUCTIVE_METHODS",
    "SafetyDecision",
    "SafetyPolicy",
    "path_candidates",
    "remove_dot_segments",
]
