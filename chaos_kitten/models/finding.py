"""Findings: the one contract shared by detectors, reports, the CLI and the API."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, computed_field

from chaos_kitten.models.common import Confidence, ParamLocation, Severity, stable_id
from chaos_kitten.models.http import Exchange


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Evidence(BaseModel):
    """Why the detector believes the finding is real."""

    model_config = ConfigDict(extra="forbid")

    summary: str
    # Strings that matched (error signatures, reflected canary, leaked secret
    # *type* — never the secret itself).
    matched: list[str] = Field(default_factory=list)
    # The attack exchange(s) and, when used, the benign baseline exchange.
    exchanges: list[Exchange] = Field(default_factory=list)
    baseline: Exchange | None = None


class Finding(BaseModel):
    """A security issue found during a scan.

    ``id`` is a fingerprint over (rule, method, path, parameter) so the same
    issue keeps the same id across scans – used for dedup, suppression and
    diffing between runs.
    """

    # "ignore" so that dumps (which include the computed ``endpoint``) load back.
    model_config = ConfigDict(extra="ignore")

    id: str = ""
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence = Confidence.FIRM
    description: str = ""
    method: str | None = None
    path: str | None = None
    parameter: str | None = None
    location: ParamLocation | None = None
    payload: str | None = None
    evidence: Evidence
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)  # e.g. ["CWE-89"]
    owasp: list[str] = Field(default_factory=list)  # e.g. ["API8:2023"]
    profile_id: str | None = None
    poc: str | None = None  # reproducible curl command (shell-safe)
    tags: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=_utcnow)

    def model_post_init(self, __context: object) -> None:
        if not self.id:
            self.id = self.fingerprint()

    def fingerprint(self) -> str:
        return stable_id(
            self.rule_id,
            (self.method or "").upper(),
            self.path or "",
            self.location.value if self.location else "",
            self.parameter or "",
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def endpoint(self) -> str | None:
        if self.method and self.path:
            return f"{self.method.upper()} {self.path}"
        return self.path
