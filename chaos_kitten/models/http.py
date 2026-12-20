"""HTTP request/response contracts shared by the executor, detectors and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------
# Request bodies (discriminated by ``kind``)
# --------------------------------------------------------------------------


class JsonBody(_Model):
    kind: Literal["json"] = "json"
    value: Any = None


class FormBody(_Model):
    kind: Literal["form"] = "form"
    fields: list[tuple[str, str]] = Field(default_factory=list)


class FilePart(_Model):
    field: str
    filename: str
    content: str  # text content; binary uploads use latin-1 round-tripping
    content_type: str = "application/octet-stream"


class MultipartBody(_Model):
    kind: Literal["multipart"] = "multipart"
    fields: list[tuple[str, str]] = Field(default_factory=list)
    files: list[FilePart] = Field(default_factory=list)


class RawBody(_Model):
    """Pre-serialized body (XML, malformed JSON, plain text, ...)."""

    kind: Literal["raw"] = "raw"
    content: str
    content_type: str = "text/plain"


class GraphQLBody(_Model):
    kind: Literal["graphql"] = "graphql"
    query: str
    variables: dict[str, Any] | None = None
    operation_name: str | None = None


Body = Annotated[
    JsonBody | FormBody | MultipartBody | RawBody | GraphQLBody,
    Field(discriminator="kind"),
]


class RequestSpec(_Model):
    """A fully-described request, before scope/safety checks and sending.

    ``path`` may be a template (``/users/{id}``); ``path_params`` are
    substituted (percent-encoded) by the executor. ``path`` must be relative to
    the target base URL — absolute URLs are only sent if the scope allows them.
    """

    method: str
    path: str
    path_params: dict[str, str] = Field(default_factory=dict)
    query: list[tuple[str, str]] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    body: Body | None = None
    # Named identity whose credentials are attached; ``None`` sends the request
    # without any credentials (used by missing-auth / BOLA checks).
    identity: str | None = "default"
    follow_redirects: bool | None = None
    retry: bool = True
    timeout: float | None = None
    # True when the request may change or destroy server state beyond normal
    # use (DELETE, destructive payloads). Blocked unless destructive mode is on.
    destructive: bool = False
    tags: dict[str, str] = Field(default_factory=dict)


class ErrorKind(str, Enum):
    """Why an exchange has no (usable) response. ``none`` means success."""

    NONE = "none"
    TIMEOUT = "timeout"
    CONNECT = "connect"
    TLS = "tls"
    PROTOCOL = "protocol"
    PROXY = "proxy"
    TOO_MANY_REDIRECTS = "too_many_redirects"
    RATE_LIMITED = "rate_limited"
    SCOPE_BLOCKED = "scope_blocked"
    SAFETY_BLOCKED = "safety_blocked"
    BUDGET_EXHAUSTED = "budget_exhausted"
    INVALID_REQUEST = "invalid_request"
    DRY_RUN = "dry_run"
    CANCELLED = "cancelled"

    @property
    def was_sent(self) -> bool:
        """Whether the request (probably) reached the target."""
        return self in (ErrorKind.NONE, ErrorKind.TIMEOUT, ErrorKind.PROTOCOL)


class RequestRecord(_Model):
    """What was actually put on the wire (credentials redacted)."""

    method: str
    url: str
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body: str = ""
    body_truncated: bool = False


class ResponseRecord(_Model):
    """What came back. ``body`` is decoded text, capped at the configured size."""

    status: int
    reason: str = ""
    http_version: str = "HTTP/1.1"
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body: str = ""
    body_truncated: bool = False
    body_size: int = 0
    final_url: str = ""
    redirect_chain: list[str] = Field(default_factory=list)
    elapsed_ms: float = 0.0

    def header(self, name: str) -> str | None:
        """Case-insensitive lookup of the first header value."""
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    @property
    def content_type(self) -> str:
        """Media type without parameters, lower-cased ('' if absent)."""
        ct = self.header("content-type") or ""
        return ct.split(";", 1)[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml")

    @property
    def is_json(self) -> bool:
        ct = self.content_type
        return ct == "application/json" or ct.endswith("+json")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Exchange(_Model):
    """One request/response pair, or the reason there is no response."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    spec: RequestSpec
    request: RequestRecord | None = None
    response: ResponseRecord | None = None
    error_kind: ErrorKind = ErrorKind.NONE
    error: str | None = None
    attempts: int = 0
    started_at: datetime = Field(default_factory=_utcnow)
    # Wall-clock including queueing and retries (``response.elapsed_ms`` is
    # the server time of the final attempt).
    wall_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return self.response is not None and self.error_kind == ErrorKind.NONE

    @property
    def status(self) -> int | None:
        return self.response.status if self.response is not None else None
