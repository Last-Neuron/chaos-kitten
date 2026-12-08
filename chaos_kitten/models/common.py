"""Shared enums and small value types used across every subsystem."""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How bad a finding is if it is real. Ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: Any, default: Severity | None = None) -> Severity:
        """Tolerant parser: accepts enum members, any case, and common aliases."""
        if isinstance(value, Severity):
            return value
        if isinstance(value, str):
            key = value.strip().lower()
            key = _SEVERITY_ALIASES.get(key, key)
            try:
                return cls(key)
            except ValueError:
                pass
        if default is not None:
            return default
        raise ValueError(f"Unknown severity: {value!r}")

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_SEVERITY_ALIASES = {
    "informational": "info",
    "information": "info",
    "note": "info",
    "moderate": "medium",
    "med": "medium",
    "warning": "medium",
    "severe": "high",
    "error": "high",
    "crit": "critical",
}


class Confidence(str, Enum):
    """How sure the detector is that a finding is real.

    * ``tentative`` – a heuristic signal that needs human confirmation.
    * ``firm`` – strong evidence (e.g. a database error triggered by a payload
      that is absent from the baseline response).
    * ``certain`` – the vulnerability was demonstrated (e.g. canary executed,
      file contents read, privileged field persisted).
    """

    TENTATIVE = "tentative"
    FIRM = "firm"
    CERTAIN = "certain"

    @property
    def rank(self) -> int:
        return {"tentative": 0, "firm": 1, "certain": 2}[self.value]


class ParamLocation(str, Enum):
    """Where a parameter (or injection point) lives in an HTTP request."""

    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
HTTP_METHODS = frozenset(
    {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"}
)


def stable_id(*parts: Any, length: int = 16) -> str:
    """Deterministic short hex id derived from ``parts``.

    Used for finding fingerprints and attack-case ids so the same issue found
    by two scans gets the same id (enables dedup, baselines and diffing).
    """
    h = hashlib.sha256()
    for part in parts:
        h.update(repr(part).encode("utf-8", "replace"))
        h.update(b"\x1f")
    return h.hexdigest()[:length]
