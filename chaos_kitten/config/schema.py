"""The validated configuration schema (``chaos-kitten.yaml``, version 1).

Every option the tool reads lives here. Unknown keys are rejected so typos
fail loudly instead of being silently ignored. Legacy (pre-1.0) layouts are
migrated by :mod:`chaos_kitten.config.loader` before validation.
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    SecretStr,
    field_validator,
    model_validator,
)

from chaos_kitten.models.common import ParamLocation, Severity
from chaos_kitten.url_credentials import (
    mask_url_credentials,
    strip_url_credentials,
    url_credentials,
)


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# --------------------------------------------------------------------------- target

MAX_MCP_ENDPOINTS = 20
_MAX_MCP_ENDPOINT_CHARS = 2048
_MCP_FORBIDDEN_CHARS = frozenset("{}#\\")


def _check_mcp_endpoint(raw: str) -> str:
    """Validate one ``target.mcp_endpoints`` entry and return it stripped.

    Accepts a path that starts with a single ``/`` or an absolute http(s) URL
    with a host. Whitespace, control characters, fragments, backslashes and
    template braces are rejected. Whether an absolute URL is in scope is
    checked on the whole config (it depends on ``safety.allowed_domains``).
    """
    value = raw.strip() if isinstance(raw, str) else ""
    if not value:
        raise ValueError("MCP endpoints must not be empty")
    if len(value) > _MAX_MCP_ENDPOINT_CHARS:
        raise ValueError(
            f"MCP endpoint is longer than {_MAX_MCP_ENDPOINT_CHARS} characters"
        )
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value) or any(
        ch in _MCP_FORBIDDEN_CHARS for ch in value
    ):
        raise ValueError(
            f"MCP endpoint {mask_url_credentials(value)!r} contains whitespace, "
            "control characters, braces, backslashes or a fragment"
        )
    if value.startswith("/"):
        if value.startswith("//"):
            raise ValueError(
                f"MCP endpoint {value!r} is ambiguous; use a path like /mcp or a full URL"
            )
        return value
    parts = urlsplit(value)
    if parts.scheme in ("http", "https") and parts.hostname:
        return value
    raise ValueError(
        f"MCP endpoint {mask_url_credentials(value)!r} must be a path like /mcp "
        "or an absolute http(s) URL"
    )


class TargetConfig(_Section):
    base_url: str = Field(description="Root URL of the API under test.")
    spec: str | None = Field(
        default=None,
        description="Path or URL of an OpenAPI (2/3.x) / Postman / GraphQL SDL spec.",
    )
    spec_format: Literal["auto", "openapi", "postman", "graphql"] = "auto"
    graphql_endpoint: str | None = Field(
        default=None,
        description="GraphQL endpoint path for introspection, e.g. /graphql.",
    )
    postman_environment: str | None = None
    allow_remote_refs: bool = Field(
        default=False,
        description="Resolve $refs that point at other hosts (off by default: SSRF risk).",
    )
    headers: dict[str, str] = Field(
        default_factory=dict, description="Extra headers sent with every request."
    )
    mcp_endpoints: list[str] = Field(
        default_factory=list,
        description=(
            "Streamable HTTP MCP server endpoints to scan: paths on the target "
            "(e.g. /mcp) or absolute in-scope URLs. A scan may use only these."
        ),
    )

    mcp_lock: str | None = Field(
        default=None,
        description=(
            "MCP lock file written by `chaos-kitten mcp-lock`. The scan reports tools "
            "that changed or appeared since it was approved."
        ),
    )

    @field_validator("base_url")
    @classmethod
    def _valid_url(cls, v: str) -> str:
        v = v.strip()
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(
                "base_url must be an absolute http(s) URL, "
                f"got {mask_url_credentials(v)!r}"
            )
        return v.rstrip("/")

    @field_validator("mcp_endpoints")
    @classmethod
    def _valid_mcp_endpoints(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            value = _check_mcp_endpoint(raw)
            if value not in out:
                out.append(value)
        if len(out) > MAX_MCP_ENDPOINTS:
            raise ValueError(f"at most {MAX_MCP_ENDPOINTS} MCP endpoints are allowed")
        return out

    #: Credentials that were in the userinfo of ``base_url``, ``spec`` or an
    #: absolute MCP endpoint, as ``(URL without them, username, password)``.
    _url_credentials: list[tuple[str, str, str]] = PrivateAttr(default_factory=list)

    @model_validator(mode="after")
    def _move_url_credentials(self) -> TargetConfig:
        """Take credentials out of the URLs (``https://user:password@host``).

        The URLs keep no credentials, so none reach results, events, logs,
        reports or ``config.json``. The credentials are kept privately
        (:attr:`url_credentials`, never dumped) and sent by the executor as
        HTTP Basic credentials to that URL's origin.
        """
        found: list[tuple[str, str, str]] = []

        def take(url: str) -> str:
            creds = url_credentials(url)
            if creds is None:
                return url
            bare = strip_url_credentials(url)
            found.append((bare, creds[0], creds[1] or ""))
            return bare

        self.base_url = take(self.base_url)
        if self.spec and "://" in self.spec:
            self.spec = take(self.spec.strip())
        if any("@" in e for e in self.mcp_endpoints):
            stripped = [e if e.startswith("/") else take(e) for e in self.mcp_endpoints]
            self.mcp_endpoints = list(dict.fromkeys(stripped))
        self._url_credentials = found
        return self

    @property
    def url_credentials(self) -> list[tuple[str, str, str]]:
        """``(URL, username, password)`` taken from URL userinfo (see above)."""
        return list(self._url_credentials)

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).hostname or ""


# ----------------------------------------------------------------------------- auth

IdentityType = Literal[
    "none", "bearer", "basic", "api_key", "cookie", "oauth2_client_credentials", "login"
]


class LoginFlowConfig(_Section):
    """Log in with a request and extract a token from the response."""

    method: str = "POST"
    path: str
    body: dict[str, object] = Field(default_factory=dict)
    token_path: str = Field(
        default="token",
        description="Dot path of the token in the JSON response, e.g. data.access_token.",
    )
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "
    totp_field: str | None = Field(
        default=None, description="Body field that receives the current TOTP code."
    )


class IdentityConfig(_Section):
    """Credentials for one user/role. Secrets accept ``${ENV_VAR}`` references."""

    type: IdentityType = "none"
    role: Literal["user", "admin"] = "user"
    token: SecretStr | None = None  # bearer
    username: str | None = None  # basic
    password: SecretStr | None = None  # basic
    name: str | None = None  # api_key header/query/cookie name
    value: SecretStr | None = None  # api_key value
    location: ParamLocation = ParamLocation.HEADER  # api_key location
    cookies: dict[str, SecretStr] = Field(default_factory=dict)  # cookie auth
    token_url: str | None = None  # oauth2 client credentials
    client_id: str | None = None
    client_secret: SecretStr | None = None
    scope: str | None = None
    login: LoginFlowConfig | None = None  # login flow
    totp_secret: SecretStr | None = None  # base32 secret for MFA (needs extra "mfa")

    @model_validator(mode="after")
    def _required_fields(self) -> IdentityConfig:
        need: dict[str, tuple[str, ...]] = {
            "bearer": ("token",),
            "basic": ("username", "password"),
            "api_key": ("name", "value"),
            "cookie": ("cookies",),
            "oauth2_client_credentials": ("token_url", "client_id", "client_secret"),
            "login": ("login",),
        }
        missing = [f for f in need.get(self.type, ()) if not getattr(self, f)]
        if missing:
            raise ValueError(f"auth type {self.type!r} requires: {', '.join(missing)}")
        if self.type == "api_key" and self.location in (
            ParamLocation.PATH,
            ParamLocation.BODY,
        ):
            raise ValueError("api_key location must be header, query or cookie")
        return self

    def credential_names(self) -> list[str]:
        """Header, query parameter and cookie names this identity sends.

        ``Authorization`` for ``bearer``, ``basic`` and OAuth2 is not listed.
        """
        if self.type == "api_key" and self.name:
            return [self.name]
        if self.type == "cookie":
            return list(self.cookies)
        if self.type == "login" and self.login is not None:
            return [self.login.header_name]
        return []


class AuthConfig(_Section):
    """Named identities. ``default`` is used for normal requests; a second
    identity (conventionally ``user_b``) enables cross-user BOLA checks. One
    with ``role: admin`` confirms what only administrators may call."""

    identities: dict[str, IdentityConfig] = Field(default_factory=dict)
    admin_only: list[str] = Field(
        default_factory=list,
        description=(
            "Operations that only administrators may call, as endpoint globs such as "
            "`* /internal/*`. Operations with `admin` in their path, scope or tag are "
            "found without it."
        ),
    )
    shared: list[str] = Field(
        default_factory=list,
        description=(
            "Operations whose objects every signed-in user may read, as endpoint globs "
            "such as `GET /products/*`. They are not tested for broken object level "
            "authorization (BOLA)."
        ),
    )

    @property
    def default(self) -> IdentityConfig:
        return self.identities.get("default", IdentityConfig())

    @property
    def has_credentials(self) -> bool:
        return self.default.type != "none"


# ------------------------------------------------------------------------- executor


class TimeoutConfig(_Section):
    connect: float = Field(default=5.0, gt=0)
    read: float = Field(default=30.0, gt=0)
    total: float = Field(default=60.0, gt=0)


class RetryConfig(_Section):
    max_retries: int = Field(default=3, ge=0, le=10)
    base_backoff: float = Field(default=0.5, ge=0)
    max_backoff: float = Field(default=30.0, ge=0)
    max_retry_after: float = Field(
        default=120.0, ge=0, description="Cap on honoured Retry-After values (seconds)."
    )
    jitter: bool = True


class ExecutorConfig(_Section):
    max_concurrency: int = Field(default=5, ge=1, le=256)
    per_host_concurrency: int = Field(default=5, ge=1, le=256)
    rate_limit: float = Field(
        default=10.0, gt=0, description="Requests per second per host."
    )
    burst: int = Field(default=10, ge=1)
    timeout: TimeoutConfig = Field(default_factory=TimeoutConfig)
    retry: RetryConfig = Field(default_factory=RetryConfig)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1024)
    follow_redirects: bool = False
    max_redirects: int = Field(default=5, ge=0, le=20)
    verify_tls: bool = True
    ca_bundle: str | None = None
    proxy: str | None = Field(
        default=None, description="e.g. http://127.0.0.1:8080 for Burp/ZAP."
    )
    http2: bool = False
    user_agent: str | None = None


# --------------------------------------------------------------------------- safety


class SafetyConfig(_Section):
    allowed_domains: list[str] = Field(
        default_factory=list,
        description=(
            "Hosts the scanner may contact. The target host is always allowed. "
            "'*.example.com' matches subdomains."
        ),
    )
    destructive_mode: bool = Field(
        default=False,
        description="Allow DELETE requests and payloads that may modify or destroy data.",
    )
    max_requests: int | None = Field(default=10_000, ge=1)
    max_duration: float | None = Field(default=None, gt=0, description="Seconds.")
    exclude_paths: list[str] = Field(
        default_factory=list,
        description="Glob patterns of paths never to touch, e.g. /logout.",
    )
    dry_run: bool = False


# ----------------------------------------------------------------------------- scan

Intensity = Literal["low", "medium", "high"]


class ScanConfig(_Section):
    profiles: list[str] = Field(
        default_factory=list,
        description="Profile ids, categories or tags to run (empty = all enabled by default).",
    )
    exclude_profiles: list[str] = Field(default_factory=list)
    profile_dirs: list[str] = Field(
        default_factory=list,
        description="Extra directories with custom attack profiles.",
    )
    intensity: Intensity = "medium"
    include_endpoints: list[str] = Field(
        default_factory=list,
        description="Glob patterns like 'GET /api/*' or '/users/*'.",
    )
    exclude_endpoints: list[str] = Field(default_factory=list)
    passive_checks: bool = True
    auth_checks: bool = True
    bola_checks: bool = True
    mass_assignment_checks: bool = True
    cors_checks: bool = True
    fuzz: bool = Field(
        default=False, description="Schema-aware negative fuzzing (chaos mode)."
    )
    fuzz_level: int = Field(default=3, ge=1, le=5)
    stateful: bool = Field(default=False, description="Multi-step state-machine tests.")
    race: bool = Field(default=False, description="Concurrency/race-condition bursts.")
    goal: str | None = Field(
        default=None, description="Natural-language focus for LLM-assisted planning."
    )
    interactive: bool = False


# ------------------------------------------------------------------------------ llm


class LLMConfig(_Section):
    provider: Literal["none", "auto", "anthropic", "openai", "ollama"] = Field(
        default="auto",
        description="'auto' uses whichever API key is present; 'none' disables the LLM.",
    )
    model: str | None = None
    base_url: str | None = None
    temperature: float = Field(default=0.2, ge=0, le=2)
    timeout: float = Field(default=60.0, gt=0)
    max_calls: int = Field(
        default=50, ge=0, description="Hard budget of LLM calls per scan."
    )
    augment_planning: bool = True
    triage_findings: bool = True


# ------------------------------------------------------------------------ reporting

ReportFormat = Literal["html", "json", "markdown", "sarif", "junit", "pdf"]


def _default_formats() -> list[ReportFormat]:
    return ["html", "json"]


class ReportingConfig(_Section):
    formats: list[ReportFormat] = Field(default_factory=_default_formats)
    output_dir: str = "./chaos-kitten-reports"
    fail_on: Severity | None = Field(
        default=None,
        description="Exit non-zero when a finding is at or above this severity.",
    )
    fail_on_untested: bool = Field(
        default=True,
        description=(
            "With `fail_on` set and two identities, exit 3 when an endpoint could not be "
            "tested for broken object level authorization (BOLA), because no finding "
            "there is not a pass."
        ),
    )
    min_confidence: Literal["tentative", "firm", "certain"] = "tentative"
    accepted: str | None = Field(
        default=None,
        description=(
            "File with accepted findings, written by `chaos-kitten accept`. They stay "
            "in the reports but do not count towards `fail_on`."
        ),
    )
    include_poc: bool = True
    include_exchanges: bool = True


# ----------------------------------------------------------------------------- root


class ChaosKittenConfig(_Section):
    """Root of ``chaos-kitten.yaml``."""

    version: Literal[1] = 1
    target: TargetConfig
    auth: AuthConfig = Field(default_factory=AuthConfig)
    executor: ExecutorConfig = Field(default_factory=ExecutorConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)

    @model_validator(mode="after")
    def _mcp_endpoints_in_scope(self) -> ChaosKittenConfig:
        """Reject absolute MCP endpoint URLs that the scope policy would block."""
        absolute = [e for e in self.target.mcp_endpoints if not e.startswith("/")]
        if not absolute:
            return self
        from chaos_kitten.exceptions import ChaosKittenError
        from chaos_kitten.http.scope import ScopePolicy

        try:
            scope = ScopePolicy.from_config(self)
        except ChaosKittenError as exc:
            raise ValueError(
                f"cannot check MCP endpoints against the scope: {exc}"
            ) from exc
        for url in absolute:
            decision = scope.check(url)
            if not decision.allowed:
                raise ValueError(
                    f"MCP endpoint {url!r} is out of scope ({decision.reason}); "
                    "add its host to safety.allowed_domains or use a path on the target"
                )
        return self

    @model_validator(mode="after")
    def _no_method_override_credentials(self) -> ChaosKittenConfig:
        """In non-destructive mode, refuse credentials that are method overrides.

        A credential named ``X-HTTP-Method-Override`` or ``_method`` (or a
        ``target.headers`` override to ``DELETE``) would turn every request
        into a delete on frameworks that honour overrides. The executor also
        refuses such requests as they are sent; this reports the mistake
        when the config is loaded.
        """
        if self.safety.destructive_mode:
            return self
        from chaos_kitten.http.safety import (
            METHOD_OVERRIDE_HEADERS,
            destructive_override,
            is_method_override_name,
        )

        for identity, cfg in self.auth.identities.items():
            for name in cfg.credential_names():
                if is_method_override_name(name):
                    raise ValueError(
                        f"identity {identity!r} sends {name[:64]!r}, which is an "
                        "HTTP method override, not a credential; it is refused in "
                        "non-destructive mode"
                    )
        for name, value in self.target.headers.items():
            if name.strip().lower() not in METHOD_OVERRIDE_HEADERS:
                continue
            method = destructive_override(value)
            if method is not None:
                raise ValueError(
                    f"target.headers: {name.strip()!r} overrides the method to "
                    f"{method}, which is refused in non-destructive mode"
                )
        return self

    def redacted_dict(self) -> dict[str, object]:
        """JSON-safe dump with secrets masked (for reports and config digests)."""
        return self.model_dump(mode="json")  # SecretStr dumps as '**********'
