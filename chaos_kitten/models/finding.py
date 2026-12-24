"""Findings: the one contract shared by detectors, reports, the CLI and the API."""

from __future__ import annotations

from datetime import date, datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, computed_field

from chaos_kitten.models.common import Confidence, ParamLocation, Severity, stable_id
from chaos_kitten.models.http import Exchange


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


#: Separates an MCP endpoint from the tool a finding is about, in
#: ``Finding.path`` and endpoint keys: ``/mcp#tool.lookup_order``.
MCP_TOOL_MARKER = "#tool."
#: Injection points inside an MCP ``tools/call`` request start with this.
MCP_ARGUMENT_LABEL_PREFIX = "params.arguments."


def mcp_location(
    path: str | None, parameter: str | None = None
) -> tuple[str | None, str | None, str | None]:
    """Split a finding location into ``(path, tool, parameter)`` for display.

    ``("/mcp#tool.lookup_order", "params.arguments.order_id")`` becomes
    ``("/mcp", "lookup_order", "order_id")``. Any other location comes back
    unchanged with no tool. Only presentation uses this: ids, ``endpoint`` and
    every machine-readable output keep the full ``#tool.`` path.
    """
    if not path or MCP_TOOL_MARKER not in path:
        return path, None, parameter
    endpoint, _, tool = path.rpartition(MCP_TOOL_MARKER)
    if not endpoint or not tool:
        return path, None, parameter
    if parameter and parameter.startswith(MCP_ARGUMENT_LABEL_PREFIX):
        parameter = parameter[len(MCP_ARGUMENT_LABEL_PREFIX) :] or parameter
    return endpoint, tool, parameter


def location_label(
    method: str | None, path: str | None, parameter: str | None = None
) -> str:
    """A one-line, human-readable location: ``POST /mcp · tool x [arg]``.

    Plain text (no markup); callers sanitize and escape it for their format.
    """
    shown, tool, param = mcp_location(path, parameter)
    parts = [part for part in ((method or "").upper(), shown or "") if part]
    label = " ".join(parts)
    if tool:
        label = f"{label} · tool {tool}" if label else f"tool {tool}"
    if param:
        label = f"{label} [{param}]" if label else f"[{param}]"
    return label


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


class SourceLocation(BaseModel):
    """The line of a file a finding is about (static checks only)."""

    model_config = ConfigDict(extra="ignore")

    #: Relative to the working directory when inside it, with "/"; or a web address.
    file: str
    line: int = Field(default=1, ge=1)


class Acceptance(BaseModel):
    """Why a finding does not count towards ``--fail-on`` for now."""

    model_config = ConfigDict(extra="ignore")

    reason: str
    until: date | None = None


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
    source: SourceLocation | None = None
    evidence: Evidence
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)  # e.g. ["CWE-89"]
    owasp: list[str] = Field(default_factory=list)  # e.g. ["API8:2023"]
    profile_id: str | None = None
    poc: str | None = None  # reproducible curl command (shell-safe)
    tags: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=_utcnow)
    accepted: Acceptance | None = None  # set from the accepted-findings file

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
