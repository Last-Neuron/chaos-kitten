"""Request and response bodies of the REST API (PLAN.md "Server REST API contract").

Request models are strict (``extra="forbid"``): a typo in a field name is a
``422`` instead of being silently ignored. The scan request only exposes the
configuration options that are safe to set over HTTP; options that read local
files (``executor.ca_bundle``, ``scan.profile_dirs``), redirect credentials
(``llm.base_url``, ``executor.proxy``) or need a terminal
(``scan.interactive``) can only be set by the operator through
:attr:`ServerSettings.scan_defaults <chaos_kitten.server.settings.ServerSettings.scan_defaults>`.
"""

from __future__ import annotations

import re
from typing import Any, Final, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from chaos_kitten.engine.store import ScanSummary
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.scan import EndpointCoverage, ScanResult

#: Largest accepted inline spec (characters).
MAX_SPEC_CHARS: Final = 10 * 1024 * 1024
_IDENTITY_NAME_RE: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")

SpecFormatName = Literal["auto", "openapi", "postman", "graphql"]
IntensityName = Literal["low", "medium", "high"]
#: Most MCP endpoints a scan or a preview accepts (``target.mcp_endpoints``).
MAX_MCP_ENDPOINTS: Final = 20


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def check_http_url(value: str, *, field: str) -> str:
    """Validate an absolute ``http(s)`` URL (no whitespace).

    Userinfo credentials (``https://user:password@host``) are accepted: the
    scan configuration moves them out of the URL (``TargetConfig``), so they
    are used for requests but never stored or shown.
    """
    url = value.strip()
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for a bad port
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid URL: {exc}") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{field} must be an absolute http(s) URL")
    if any(ch.isspace() for ch in url):
        raise ValueError(f"{field} must not contain whitespace")
    return url


# ------------------------------------------------------------------- scan request


class SafetyOptions(_Strict):
    destructive_mode: bool | None = None
    dry_run: bool | None = None
    max_requests: int | None = Field(default=None, ge=1)
    max_duration: float | None = Field(default=None, gt=0)
    allowed_domains: list[str] | None = None
    exclude_paths: list[str] | None = None


class TimeoutOptions(_Strict):
    connect: float | None = Field(default=None, gt=0)
    read: float | None = Field(default=None, gt=0)
    total: float | None = Field(default=None, gt=0)


class RetryOptions(_Strict):
    max_retries: int | None = Field(default=None, ge=0, le=10)
    base_backoff: float | None = Field(default=None, ge=0)
    max_backoff: float | None = Field(default=None, ge=0)
    max_retry_after: float | None = Field(default=None, ge=0)
    jitter: bool | None = None


class ExecutorOptions(_Strict):
    rate_limit: float | None = Field(default=None, gt=0)
    max_concurrency: int | None = Field(default=None, ge=1, le=256)
    per_host_concurrency: int | None = Field(default=None, ge=1, le=256)
    burst: int | None = Field(default=None, ge=1)
    timeout: TimeoutOptions | None = None
    retry: RetryOptions | None = None
    max_response_bytes: int | None = Field(default=None, ge=1024)
    follow_redirects: bool | None = None
    max_redirects: int | None = Field(default=None, ge=0, le=20)
    verify_tls: bool | None = None
    http2: bool | None = None
    user_agent: str | None = Field(default=None, max_length=512)


class AuthOptions(_Strict):
    """Named identities, each an ``IdentityConfig`` mapping (validated by the config schema)."""

    identities: dict[str, dict[str, Any]] = Field(default_factory=dict)

    @field_validator("identities")
    @classmethod
    def _names(cls, value: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if len(value) > 16:
            raise ValueError("at most 16 identities")
        for name in value:
            if not _IDENTITY_NAME_RE.match(name):
                raise ValueError(f"invalid identity name {name!r}")
        return value


class ScanOptions(_Strict):
    profiles: list[str] | None = None
    exclude_profiles: list[str] | None = None
    intensity: IntensityName | None = None
    include_endpoints: list[str] | None = None
    exclude_endpoints: list[str] | None = None
    passive_checks: bool | None = None
    auth_checks: bool | None = None
    bola_checks: bool | None = None
    mass_assignment_checks: bool | None = None
    cors_checks: bool | None = None
    fuzz: bool | None = None
    fuzz_level: int | None = Field(default=None, ge=1, le=5)
    stateful: bool | None = None
    race: bool | None = None
    goal: str | None = Field(default=None, max_length=2000)


class LLMOptions(_Strict):
    provider: Literal["none", "auto", "anthropic", "openai", "ollama"] | None = None
    model: str | None = Field(default=None, max_length=200)
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_calls: int | None = Field(default=None, ge=0, le=1000)
    augment_planning: bool | None = None
    triage_findings: bool | None = None


class ScanRequest(_Strict):
    """``POST /api/v1/scans`` body.

    ``spec_url`` and ``spec_content`` are mutually exclusive; with neither, the
    engine probes well-known spec locations on the target (``/openapi.json`` …).
    ``headers``, ``spec_format``, ``graphql_endpoint`` and ``mcp_endpoints``
    are optional extensions of the contract mapping to ``target.*``;
    ``mcp_endpoints`` alone (no spec) makes an MCP-only scan.
    """

    name: str | None = Field(default=None, max_length=200)
    target: str = Field(max_length=2048)
    spec_url: str | None = Field(default=None, max_length=4096)
    spec_content: str | None = Field(default=None, max_length=MAX_SPEC_CHARS)
    spec_format: SpecFormatName | None = None
    graphql_endpoint: str | None = Field(default=None, max_length=512)
    mcp_endpoints: list[str] | None = Field(
        default=None,
        max_length=MAX_MCP_ENDPOINTS,
        description="Streamable HTTP MCP endpoints (paths like /mcp or in-scope URLs).",
    )
    headers: dict[str, str] | None = None
    profiles: list[str] | None = None
    exclude_profiles: list[str] | None = None
    intensity: IntensityName | None = None
    safety: SafetyOptions | None = None
    executor: ExecutorOptions | None = None
    auth: AuthOptions | None = None
    scan: ScanOptions | None = None
    llm: LLMOptions | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = " ".join(value.split())
        return cleaned or None

    @field_validator("target")
    @classmethod
    def _target(cls, value: str) -> str:
        return check_http_url(value, field="target")

    @field_validator("spec_url")
    @classmethod
    def _spec_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return check_http_url(value, field="spec_url")

    @field_validator("spec_content")
    @classmethod
    def _spec_content(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        if "\x00" in value:
            raise ValueError("spec_content must be text")
        return value

    @field_validator("headers")
    @classmethod
    def _headers(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        for key, item in value.items():
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", key):
                raise ValueError(f"invalid header name {key!r}")
            if any(c in item for c in "\r\n\x00"):
                raise ValueError(f"header {key!r} must not contain line breaks")
        return value

    @model_validator(mode="after")
    def _one_spec(self) -> ScanRequest:
        if self.spec_url and self.spec_content:
            raise ValueError("give either spec_url or spec_content, not both")
        return self


# --------------------------------------------------------------- spec preview


class SpecPreviewRequest(_Strict):
    """``POST /api/v1/specs/preview`` body (``spec_content`` wins over ``spec_url``).

    With only ``base_url``, the spec is discovered at the target's well-known
    locations, like a scan submitted without a spec (an extension of the
    contract).

    ``mcp_endpoints`` (with ``base_url``) lists the tools of those MCP
    servers live, exactly as a scan's discovery phase does: through the
    scan's scoped HTTP client (scope, safety, rate limit, request budget),
    sending only ``initialize`` and ``tools/list``. Without a spec it is an
    MCP-only preview (no well-known spec probing, like the scan). ``auth``
    supplies the ``default`` identity for servers that need credentials and
    ``allowed_domains`` puts absolute MCP URLs on other hosts in scope; both
    mean the same as in :class:`ScanRequest`.
    """

    spec_content: str | None = Field(default=None, max_length=MAX_SPEC_CHARS)
    spec_url: str | None = Field(default=None, max_length=4096)
    base_url: str | None = Field(default=None, max_length=2048)
    spec_format: SpecFormatName | None = None
    mcp_endpoints: list[str] | None = Field(
        default=None,
        max_length=MAX_MCP_ENDPOINTS,
        description="Streamable HTTP MCP endpoints to list (paths like /mcp or in-scope URLs).",
    )
    auth: AuthOptions | None = None
    allowed_domains: list[str] | None = Field(default=None, max_length=100)


class PreviewParameter(BaseModel):
    name: str
    location: ParamLocation
    required: bool


class McpRef(BaseModel):
    """Which MCP server (and tool) an endpoint is.

    ``kind="server"`` is the endpoint itself (``POST /mcp``, anchoring
    endpoint-wide checks such as missing authentication); ``kind="tool"`` is
    one tool of its ``tools/list`` (``POST /mcp#tool.<name>``).
    """

    #: The MCP endpoint as configured (``/mcp`` or an absolute in-scope URL).
    endpoint: str
    kind: Literal["server", "tool"]
    #: The tool name (``None`` for the server itself).
    tool: str | None = None


class PreviewMcp(McpRef):
    """An MCP endpoint in a spec preview, with what a safe scan will do with it."""

    title: str | None = None
    #: ``readOnlyHint: true`` and not destructive, as the server annotates it.
    read_only: bool = False
    #: A safe scan skips the tool (it may change state; ``--allow-destructive``).
    may_change_state: bool = False
    #: Server name and version from ``initialize`` (``kind="server"`` only).
    server: str | None = None
    protocol_version: str | None = None


class PreviewEndpoint(BaseModel):
    key: str
    method: str
    path: str
    summary: str | None = None
    requires_auth: bool = False
    parameters: list[PreviewParameter] = Field(default_factory=list)
    #: Set for MCP endpoints (``None`` for REST and GraphQL operations).
    mcp: PreviewMcp | None = None


class SpecPreview(BaseModel):
    title: str | None = None
    version: str | None = None
    spec_format: str
    servers: list[str] = Field(default_factory=list)
    endpoints: list[PreviewEndpoint] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    #: Where the spec came from: the given ``spec_url`` or the discovered URL
    #: (``None`` for inline content). An extension of the contract.
    source: str | None = None


# ------------------------------------------------------------------ responses


class CoverageEntry(EndpointCoverage):
    """:class:`EndpointCoverage` plus, for MCP endpoints, the server and tool."""

    mcp: McpRef | None = None


class ScanDetail(ScanResult):
    """``GET /api/v1/scans/{id}``: the :class:`ScanResult`, MCP endpoints labelled.

    Coverage entries of MCP endpoints carry ``mcp`` (server and tool name),
    so clients do not have to parse endpoint keys (an extension of the
    contract; every :class:`ScanResult` field is unchanged).
    """

    coverage: list[CoverageEntry] = Field(default_factory=list)  # type: ignore[assignment]


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    version: str


class LLMInfo(BaseModel):
    available: bool
    provider: str | None = None
    model: str | None = None
    reason: str | None = None


class ExtrasInfo(BaseModel):
    pdf: bool
    mfa: bool
    browser: bool


class ServerInfo(BaseModel):
    version: str
    data_dir: str
    auth_required: bool
    llm: LLMInfo
    extras: ExtrasInfo
    profiles: int


class ScanPage(BaseModel):
    items: list[ScanSummary]
    total: int


class ProfileSummary(BaseModel):
    id: str
    name: str
    category: str
    check: str
    severity: str
    description: str
    tags: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    default_enabled: bool = True
    experimental: bool = False
    payload_count: int = 0


__all__ = [
    "MAX_MCP_ENDPOINTS",
    "MAX_SPEC_CHARS",
    "AuthOptions",
    "CoverageEntry",
    "ExecutorOptions",
    "ExtrasInfo",
    "HealthResponse",
    "LLMInfo",
    "LLMOptions",
    "McpRef",
    "PreviewEndpoint",
    "PreviewMcp",
    "PreviewParameter",
    "ProfileSummary",
    "RetryOptions",
    "SafetyOptions",
    "ScanDetail",
    "ScanOptions",
    "ScanPage",
    "ScanRequest",
    "ServerInfo",
    "SpecPreview",
    "SpecPreviewRequest",
    "TimeoutOptions",
    "check_http_url",
]
