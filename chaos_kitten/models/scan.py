"""Scan lifecycle, results and progress events."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"  # ran to the end
    INCOMPLETE = "incomplete"  # ended early: budget/time limit or phase errors
    FAILED = "failed"  # could not run (bad spec, auth failure, ...)
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self not in (ScanStatus.PENDING, ScanStatus.RUNNING)


#: Why a ``FAILED`` scan could not run (``ScanResult.failure``):
#:
#: * ``auth`` — an identity could not authenticate (scans fail closed);
#: * ``spec`` — the API description could not be found, loaded or understood;
#: * ``config`` — invalid settings, profiles, data directory or a missing extra;
#: * ``target_unreachable`` — the target never answered;
#: * ``no_endpoints`` — nothing to test (empty spec, or everything filtered out);
#: * ``internal`` — a bug in Chaos Kitten.
FailureKind = Literal[
    "auth", "spec", "config", "target_unreachable", "no_endpoints", "internal"
]
FAILURE_KINDS: frozenset[str] = frozenset(
    {"auth", "spec", "config", "target_unreachable", "no_endpoints", "internal"}
)


class EndpointCoverage(BaseModel):
    """Per-endpoint coverage shown in reports and the dashboard."""

    model_config = ConfigDict(extra="ignore")

    key: str  # "GET /users/{id}"
    method: str
    path: str
    requires_auth: bool = False
    requests: int = 0
    attack_cases: int = 0
    findings: int = 0
    skipped_reason: str | None = None
    # Short notes added by optional phases (fuzz / stateful / race), e.g. why a
    # race test was not run on this endpoint. Informational only.
    notes: list[str] = Field(default_factory=list)


class ScanStats(BaseModel):
    model_config = ConfigDict(extra="ignore")

    endpoints: int = 0
    attack_cases: int = 0
    requests_sent: int = 0
    requests_blocked: int = 0  # scope / safety (incl. dry run) / budget
    requests_failed: int = 0  # network errors, timeouts
    findings: int = 0
    by_severity: dict[str, int] = Field(
        default_factory=lambda: {s.value: 0 for s in Severity}
    )
    duration_s: float = 0.0


class ScanResult(BaseModel):
    """The complete, serializable outcome of a scan."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str | None = None
    status: ScanStatus = ScanStatus.PENDING
    target: str
    spec_source: str | None = None
    api_title: str | None = None
    started_at: datetime = Field(default_factory=_utcnow)
    finished_at: datetime | None = None
    tool_version: str = ""
    config_digest: str = ""
    profiles: list[str] = Field(default_factory=list)
    coverage: list[EndpointCoverage] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: ScanStats = Field(default_factory=ScanStats)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    #: Structured reason of a ``FAILED`` scan (``None`` otherwise, and in
    #: results stored by versions that did not record it).
    failure: FailureKind | None = None

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def exceeds(self, threshold: Severity | None) -> bool:
        """True when any finding is at or above ``threshold`` (CI gating)."""
        if threshold is None:
            return False
        return any(f.severity.rank >= threshold.rank for f in self.findings)


EventType = Literal[
    "scan.started",
    "phase.started",
    "phase.progress",
    "phase.finished",
    "finding",
    "log",
    "scan.finished",
]


class ScanEvent(BaseModel):
    """A progress event, rendered by the CLI and streamed to the dashboard.

    ``data`` shapes by ``type``:

    * ``scan.started``   – ``{"target", "endpoints", "profiles"}``
    * ``phase.started``  – ``{"phase", "total"}``
    * ``phase.progress`` – ``{"phase", "done", "total", "requests"}``
    * ``phase.finished`` – ``{"phase", "duration_s", "error"?}``
    * ``finding``        – the :class:`Finding` as JSON (without exchanges)
    * ``log``            – ``{"level", "message"}``
    * ``scan.finished``  – ``{"status", "stats"}``
    """

    model_config = ConfigDict(extra="ignore")

    seq: int
    scan_id: str
    type: EventType
    ts: datetime = Field(default_factory=_utcnow)
    data: dict[str, Any] = Field(default_factory=dict)
