"""Configuration of the local dashboard server (``chaos-kitten serve``).

:class:`ServerSettings` is everything :func:`chaos_kitten.server.create_app`
needs. The security-relevant rules live here so the CLI, the Docker image and
library users all get the same behaviour:

* binding a non-loopback address without an API token is refused
  (:meth:`ServerSettings.check_bind`);
* without a token, only loopback ``Host`` headers are accepted (a DNS-rebinding
  defence: a web page on ``evil.example`` that resolves to ``127.0.0.1`` cannot
  drive the API);
* CORS is off by default; ``CHAOS_KITTEN_DEV=1`` allows the Vite dev server
  (``http://localhost:5173``).
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from chaos_kitten.engine.paths import data_dir as resolve_data_dir
from chaos_kitten.exceptions import ConfigError

#: Environment variables read by the server.
TOKEN_ENV: Final = "CHAOS_KITTEN_SERVER_TOKEN"
PORT_ENV: Final = "CHAOS_KITTEN_PORT"
DEV_ENV: Final = "CHAOS_KITTEN_DEV"

DEFAULT_HOST: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8484

#: Origins of the dashboard's Vite dev server (allowed when ``CHAOS_KITTEN_DEV=1``).
DEV_ORIGINS: Final = ("http://localhost:5173", "http://127.0.0.1:5173")

#: ``Host`` header names accepted when the API is not protected by a token.
LOOPBACK_NAMES: Final = frozenset({"localhost", "127.0.0.1", "::1"})

_TRUTHY: Final = frozenset({"1", "true", "yes", "on"})


def _env_flag(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in _TRUTHY


def default_cors_origins(env: Mapping[str, str] | None = None) -> list[str]:
    """CORS origins used when none are configured: the Vite dev server in dev mode, else none."""
    environ = os.environ if env is None else env
    return list(DEV_ORIGINS) if _env_flag(environ, DEV_ENV) else []


def is_loopback_host(host: str) -> bool:
    """Whether ``host`` (a name or IP literal, IPv6 optionally bracketed) is loopback-only."""
    name = host.strip().strip("[]").lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def url_host(host: str) -> str:
    """``host`` as it appears in a URL (IPv6 literals bracketed)."""
    name = host.strip()
    if ":" in name and not name.startswith("["):
        return f"[{name}]"
    return name


def _normalize_origin(origin: str) -> str:
    value = origin.strip().rstrip("/")
    if value == "*":
        raise ValueError(
            "'*' is not allowed as a CORS origin: any web page could drive the API"
        )
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(
            f"CORS origin must look like http(s)://host[:port], got {origin!r}"
        )
    if parts.path or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError(
            f"CORS origin must not have a path, query or credentials: {origin!r}"
        )
    return f"{parts.scheme}://{parts.netloc.lower()}"


class ServerSettings(BaseModel):
    """Settings for :func:`chaos_kitten.server.create_app` / :func:`chaos_kitten.server.run`.

    Attributes:
        host: interface to bind (``127.0.0.1`` by default).
        port: TCP port (``0`` picks a free port; useful in tests).
        token: API token. When set, every ``/api`` route except
            ``/api/v1/health`` requires ``Authorization: Bearer <token>``
            (the event stream also accepts the deprecated ``?token=``).
            ``chaos-kitten serve`` generates a random token unless told
            otherwise; library users pass their own.
        data_dir: scan history location (``--data-dir`` >
            ``$CHAOS_KITTEN_HOME`` > the per-user data directory).
        max_concurrent_scans: scans running at the same time; more are queued.
        max_queued_scans: scans waiting for a slot before new ones are refused.
        cors_origins: browser origins allowed to call the API cross-origin
            (default: none; the Vite dev server with ``CHAOS_KITTEN_DEV=1``).
        allowed_hosts: accepted ``Host`` header names. ``None`` means: any host
            when a token is set, loopback names only otherwise.
        static_dir: directory with the built dashboard (default: the package's
            ``server/static``).
        scan_defaults: operator-provided configuration sections (as in
            ``chaos-kitten.yaml``) that every scan request is merged over.
            Unlike request data, ``${ENV_VAR}`` references here are expanded.
        heartbeat_interval: seconds between SSE keep-alive comments.
        max_body_bytes: largest accepted request body.
        spec_fetch_timeout: seconds allowed to download a spec for a preview.
        shutdown_timeout: seconds running scans get to stop on shutdown.
    """

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=False)

    host: str = DEFAULT_HOST
    port: int = Field(default=DEFAULT_PORT, ge=0, le=65535)
    token: SecretStr | None = None
    data_dir: Path | None = None
    max_concurrent_scans: int = Field(default=2, ge=1, le=64)
    max_queued_scans: int = Field(default=100, ge=0, le=10_000)
    cors_origins: list[str] = Field(default_factory=default_cors_origins)
    allowed_hosts: list[str] | None = None
    static_dir: Path | None = None
    scan_defaults: dict[str, Any] = Field(default_factory=dict)
    heartbeat_interval: float = Field(default=15.0, gt=0, le=300)
    max_body_bytes: int = Field(default=12 * 1024 * 1024, ge=1024)
    spec_fetch_timeout: float = Field(default=10.0, gt=0, le=120)
    shutdown_timeout: float = Field(default=30.0, ge=0)

    @field_validator("host")
    @classmethod
    def _valid_host(cls, value: str) -> str:
        host = value.strip()
        if not host:
            raise ValueError("host must not be empty")
        return host

    @field_validator("token", mode="before")
    @classmethod
    def _blank_token_is_none(cls, value: Any) -> Any:
        if value is None:
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        raw = raw.strip()
        if not raw:
            return None
        if any(ch.isspace() or not ch.isprintable() for ch in raw):
            raise ValueError("token must not contain whitespace or control characters")
        return raw

    @field_validator("cors_origins")
    @classmethod
    def _valid_origins(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(_normalize_origin(o) for o in value if o.strip()))

    @field_validator("allowed_hosts")
    @classmethod
    def _valid_hosts(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return [h.strip().strip("[]").lower() for h in value if h.strip()]

    # ------------------------------------------------------------- derived

    @property
    def auth_required(self) -> bool:
        """Whether the API requires a bearer token."""
        return self.token is not None

    @property
    def token_value(self) -> str | None:
        return self.token.get_secret_value() if self.token is not None else None

    def resolved_data_dir(self) -> Path:
        """The absolute data directory (not created here)."""
        return resolve_data_dir(self.data_dir)

    def resolved_static_dir(self) -> Path:
        """Directory the dashboard SPA is served from."""
        if self.static_dir is not None:
            return Path(self.static_dir).expanduser().resolve()
        return (Path(__file__).parent / "static").resolve()

    def trusted_host_names(self) -> frozenset[str] | None:
        """Accepted ``Host`` header names, or ``None`` for "any"."""
        if self.allowed_hosts is not None:
            return frozenset(self.allowed_hosts)
        if self.auth_required:
            return None
        names = set(LOOPBACK_NAMES)
        bound = self.host.strip("[]").lower()
        if is_loopback_host(bound):
            names.add(bound)
        return frozenset(names)

    def public_url(self, port: int | None = None) -> str:
        """The URL a browser on this machine should open."""
        host = self.host
        if host in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        return f"http://{url_host(host)}:{self.port if port is None else port}/"

    def check_bind(self) -> None:
        """Refuse to expose an unauthenticated API beyond this machine.

        Raises:
            ConfigError: ``host`` is not a loopback address and no token is set.
        """
        if self.auth_required or is_loopback_host(self.host):
            return
        raise ConfigError(
            f"Refusing to listen on {self.host} without an API token: anyone who can reach "
            "this address could run scans from your machine and read their results.",
            hint=(
                f"Set a token with --token or the {TOKEN_ENV} environment variable "
                "(e.g. `openssl rand -hex 16`), or bind to 127.0.0.1."
            ),
        )


__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEV_ENV",
    "DEV_ORIGINS",
    "LOOPBACK_NAMES",
    "PORT_ENV",
    "TOKEN_ENV",
    "ServerSettings",
    "default_cors_origins",
    "is_loopback_host",
    "url_host",
]
