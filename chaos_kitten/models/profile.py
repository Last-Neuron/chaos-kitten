"""Attack profile ("toy") schema, version 2.

A profile tells the planner *where* to attack (targets) and *with what*
(payloads), and tells the detection engine *how to judge* the response:
either a built-in check (``check: sqli``) that implements a robust oracle, or
the ``generic`` check driven by declarative ``matchers``.

Example::

    id: sql-injection
    name: SQL Injection
    category: injection
    check: sqli
    severity: critical
    cwe: [CWE-89]
    owasp: ["API8:2023 Security Misconfiguration", "A03:2021 Injection"]
    targets:
      locations: [query, body, path]
      json_types: [string, integer]
    payloads:
      - "'"
      - value: "' OR '1'='1"
      - value: "'; DROP TABLE users;--"
        destructive: true
    remediation: Use parameterized queries ...
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from chaos_kitten.models.common import Confidence, ParamLocation, Severity

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")

ProfileCategory = Literal[
    "injection",
    "xss",
    "access-control",
    "authentication",
    "data-exposure",
    "misconfiguration",
    "business-logic",
    "ssrf",
    "file-handling",
    "cryptography",
    "resource-consumption",
    "other",
]


class ProfileTargets(BaseModel):
    """Which endpoints and injection points a profile applies to.

    Empty lists mean "no restriction". ``fields`` are case-insensitive glob
    patterns matched against normalized parameter names (``user_id`` matches
    ``*id``; ``userId`` is normalized to ``user_id``).
    """

    model_config = ConfigDict(extra="forbid")

    locations: list[ParamLocation] = Field(
        default_factory=lambda: [
            ParamLocation.QUERY,
            ParamLocation.BODY,
            ParamLocation.PATH,
        ]
    )
    fields: list[str] = Field(default_factory=list)
    json_types: list[str] = Field(default_factory=list)  # "string", "integer", ...
    methods: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)  # path globs, e.g. "*/login*"
    content_types: list[str] = Field(default_factory=list)  # e.g. application/xml
    requires_auth: bool | None = None  # only endpoints that (do not) declare auth

    @field_validator("methods")
    @classmethod
    def _upper(cls, v: list[str]) -> list[str]:
        return [m.upper() for m in v]


class ProfilePayload(BaseModel):
    """One payload. YAML may give a bare string instead of a mapping."""

    model_config = ConfigDict(extra="forbid")

    value: Any
    destructive: bool = False
    description: str | None = None
    # Optional per-payload expectation used by the generic check
    # (e.g. the marker a command-injection payload echoes back).
    expect: str | None = None


MatcherType = Literal[
    "status",  # response status in ``values``
    "word",  # literal substrings
    "regex",  # regular expressions
    "header",  # header ``name`` exists / matches ``values`` (regex)
    "reflection",  # the payload appears verbatim (unencoded) in the response
    "time",  # response slower than baseline by ``threshold_ms``
    "length_diff",  # body length differs from baseline by more than ``ratio``
]


class Matcher(BaseModel):
    """Declarative response matcher for the ``generic`` check.

    ``baseline_absent`` (default true) means a word/regex match only counts if
    it does NOT also match the benign baseline response — the main defence
    against false positives from content that is always there.
    """

    model_config = ConfigDict(extra="forbid")

    type: MatcherType
    values: list[Any] = Field(default_factory=list)
    part: Literal["body", "headers", "all"] = "body"
    condition: Literal["or", "and"] = "or"
    negative: bool = False
    case_insensitive: bool = True
    baseline_absent: bool = True
    name: str | None = None  # header name for type=header
    threshold_ms: int | None = Field(default=None, ge=100)
    ratio: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _check(self) -> Matcher:
        if self.type in ("status", "word", "regex") and not self.values:
            raise ValueError(f"matcher type {self.type!r} needs 'values'")
        if self.type == "header" and not self.name:
            raise ValueError("matcher type 'header' needs 'name'")
        if self.type == "time" and self.threshold_ms is None:
            raise ValueError("matcher type 'time' needs 'threshold_ms'")
        if self.type == "regex":
            for v in self.values:
                # Raise ValueError (not the bare re.error) so pydantic wraps it
                # in a ValidationError with the field location, instead of
                # letting re.error escape validation unwrapped.
                try:
                    re.compile(str(v))
                except re.error as exc:
                    raise ValueError(f"invalid regex {v!r}: {exc}") from exc
        return self


class AttackProfile(BaseModel):
    """A validated attack profile."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[2] = 2
    id: str
    name: str
    category: ProfileCategory
    check: str = "generic"
    severity: Severity
    confidence: Confidence = Confidence.FIRM
    description: str
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    targets: ProfileTargets = Field(default_factory=ProfileTargets)
    payloads: list[ProfilePayload] = Field(default_factory=list)
    matchers: list[Matcher] = Field(default_factory=list)
    matchers_condition: Literal["or", "and"] = "or"
    remediation: str
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    default_enabled: bool = True
    experimental: bool = False
    # Check-specific options (e.g. {"privileged_fields": [...]} for mass assignment).
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _valid_id(cls, v: str) -> str:
        if not _ID_RE.match(v):
            raise ValueError(
                "id must be lowercase letters, digits and dashes (2-64 chars)"
            )
        return v

    @field_validator("payloads", mode="before")
    @classmethod
    def _coerce_payloads(cls, v: Any) -> Any:
        if isinstance(v, list):
            return [p if isinstance(p, dict) else {"value": p} for p in v]
        return v

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe_format(cls, v: Any) -> list[str]:
        if isinstance(v, (str, int)):
            v = [v]
        out = []
        for item in v or []:
            s = str(item).strip().upper()
            if s.isdigit():
                s = f"CWE-{s}"
            if not re.match(r"^CWE-\d+$", s):
                raise ValueError(f"invalid CWE id {item!r}")
            out.append(s)
        return out

    @model_validator(mode="after")
    def _generic_needs_matchers(self) -> AttackProfile:
        if self.check == "generic" and not self.matchers:
            raise ValueError("profiles using the generic check must define matchers")
        return self

    @property
    def is_destructive_only(self) -> bool:
        return bool(self.payloads) and all(p.destructive for p in self.payloads)

    def matches_selector(self, selector: str) -> bool:
        """True if ``selector`` names this profile by id, category or tag."""
        s = selector.strip().lower()
        return s in (self.id, self.category, self.check) or s in (
            t.lower() for t in self.tags
        )
