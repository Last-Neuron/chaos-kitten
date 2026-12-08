"""Secret redaction for request records, evidence and the audit log.

Principle: **credentials are redacted, attack payloads are not.** Payloads are
the evidence a finding rests on, so a SQL injection string in a ``password``
field must survive, while the configured password must not.

:class:`Redactor` therefore redacts:

* *values it knows are secret* — every secret from the configuration
  (tokens, passwords, API keys, cookies, client secrets, TOTP seeds, sensitive
  ``target.headers``) and every token obtained during the scan (OAuth2, login).
  Secrets of 8+ characters are replaced wherever they occur (also
  percent-encoded); shorter ones only when they are a whole value, to avoid
  mangling unrelated text;
* *high-confidence secret shapes*: the signature of a JWT (header and claims
  stay readable, the token can no longer be replayed), AWS access key ids and
  PEM private keys.

Credentials attached by the executor itself (identity headers, cookies,
query keys) are masked by *provenance* in the executor; the name helpers here
(:func:`is_sensitive_header`, :func:`is_sensitive_key`) decide which
configured headers and login fields count as secrets.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus

from chaos_kitten.models.http import (
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestRecord,
    RequestSpec,
)

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ChaosKittenConfig

REDACTED = "[REDACTED]"

#: Header names whose values are credentials.
SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "xapikey",
        "apikey",
        "xauthtoken",
        "xaccesstoken",
        "xcsrftoken",
        "xxsrftoken",
        "xamzsecuritytoken",
        "xgoogapikey",
    }
)
_SENSITIVE_HEADER_PARTS = (
    "token",
    "secret",
    "apikey",
    "password",
    "passwd",
    "session",
    "auth",
    "credential",
)

#: Parameter / JSON key names whose values are credentials.
SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "clientsecret",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "apikey",
        "authorization",
        "auth",
        "session",
        "sessionid",
        "sid",
        "signature",
        "sig",
        "privatekey",
        "otp",
        "totp",
        "mfacode",
        "credentials",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "sessionid",
    "privatekey",
)

_JWT = re.compile(r"\b(eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.)([A-Za-z0-9_-]{8,})")
_AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    re.S,
)

_MIN_SUBSTRING_SECRET = 8
_MIN_SECRET = 3


def normalize_key(name: str) -> str:
    """``X-Api-Key`` / ``api_key`` / ``API Key`` → ``xapikey`` / ``apikey`` / ``apikey``."""
    return re.sub(r"[\s_\-.]", "", name).lower()


def is_sensitive_header(name: str) -> bool:
    """Whether a header carries credentials (``Authorization``, ``X-Auth-Token``, …)."""
    key = normalize_key(name)
    if key in SENSITIVE_HEADERS:
        return True
    return any(part in key for part in _SENSITIVE_HEADER_PARTS) and key not in {
        "author",
        "authority",
    }


def is_sensitive_key(name: str) -> bool:
    """Whether a query/body/JSON key names a credential.

    Exact names plus suffixes (``access_token``, ``client_secret``,
    ``user_password``) — but not ``tokenizer`` or ``secretary``.
    """
    key = normalize_key(name)
    return key in SENSITIVE_KEYS or key.endswith(_SENSITIVE_KEY_SUFFIXES)


class Redactor:
    """Masks known secrets and secret-shaped values in text and records."""

    def __init__(self, secrets: Iterable[str | None] = ()) -> None:
        self._exact: set[str] = set()
        self._substrings: set[str] = set()
        self._pattern: re.Pattern[str] | None = None
        for s in secrets:
            self.add_secret(s)

    @classmethod
    def from_config(cls, config: ChaosKittenConfig) -> Redactor:
        """A redactor primed with every secret found in ``config``."""
        return cls(config_secrets(config))

    # ---------------------------------------------------------------- secrets

    def add_secret(self, value: str | None) -> None:
        """Register a secret value (no-op for ``None``/very short values)."""
        if not value:
            return
        value = str(value)
        if len(value.strip()) < _MIN_SECRET:
            return
        variants = {value, quote(value, safe=""), quote_plus(value)}
        changed = False
        for v in variants:
            if len(v) >= _MIN_SUBSTRING_SECRET:
                if v not in self._substrings:
                    self._substrings.add(v)
                    changed = True
            elif v not in self._exact:
                self._exact.add(v)
        if changed:
            ordered = sorted(self._substrings, key=len, reverse=True)
            self._pattern = re.compile("|".join(re.escape(s) for s in ordered))

    @property
    def secret_count(self) -> int:
        return len(self._exact) + len(self._substrings)

    # ------------------------------------------------------------------- text

    def redact_text(self, text: str) -> str:
        """Replace known secrets (8+ chars) and secret-shaped values in ``text``."""
        if not text:
            return text
        out = text
        if self._pattern is not None:
            out = self._pattern.sub(REDACTED, out)
        if "eyJ" in out:
            out = _JWT.sub(lambda m: m.group(1) + REDACTED, out)
        if "KIA" in out or "SIA" in out:
            out = _AWS_KEY_ID.sub(REDACTED, out)
        if "PRIVATE KEY-----" in out:
            out = _PRIVATE_KEY.sub(REDACTED, out)
        return out

    def redact_value(self, value: str) -> str:
        """Like :meth:`redact_text`, but also masks short secrets matching exactly."""
        if value in self._exact or value.strip() in self._exact:
            return REDACTED
        return self.redact_text(value)

    def redact_header(self, name: str, value: str, *, credential: bool = False) -> str:
        """Redact a header value; ``credential=True`` masks it entirely.

        For ``Authorization``-style values the scheme stays visible
        (``Bearer [REDACTED]``).
        """
        if credential:
            scheme, sep, _rest = value.partition(" ")
            if sep and scheme.isalpha() and len(scheme) <= 16:
                return f"{scheme} {REDACTED}"
            return REDACTED
        return self.redact_value(value)

    def redact_json(self, value: Any) -> Any:
        """Walk JSON-like data, redacting secret string values (keys untouched)."""
        if isinstance(value, str):
            return self.redact_value(value)
        if isinstance(value, Mapping):
            return {k: self.redact_json(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.redact_json(v) for v in value]
        return value

    # ---------------------------------------------------------------- records

    def redact_record(self, record: RequestRecord) -> RequestRecord:
        """Apply value-based redaction to every part of a request record."""
        return record.model_copy(
            update={
                "url": self.redact_text(record.url),
                "headers": [(k, self.redact_value(v)) for k, v in record.headers],
                "body": self.redact_text(record.body),
            }
        )

    def redact_spec(self, spec: RequestSpec) -> RequestSpec:
        """Copy of ``spec`` with known secrets masked (same object if none found).

        Payloads are untouched unless they literally contain a configured
        secret.
        """
        if not (self._exact or self._substrings):
            return spec
        headers = {k: self.redact_value(v) for k, v in spec.headers.items()}
        cookies = {k: self.redact_value(v) for k, v in spec.cookies.items()}
        query = [(k, self.redact_value(v)) for k, v in spec.query]
        params = {k: self.redact_value(v) for k, v in spec.path_params.items()}
        body = spec.body
        if isinstance(body, JsonBody):
            body = JsonBody(value=self.redact_json(body.value))
        elif isinstance(body, FormBody):
            body = FormBody(fields=[(k, self.redact_value(v)) for k, v in body.fields])
        elif isinstance(body, MultipartBody):
            body = body.model_copy(
                update={"fields": [(k, self.redact_value(v)) for k, v in body.fields]}
            )
        elif isinstance(body, RawBody):
            body = body.model_copy(update={"content": self.redact_text(body.content)})
        elif isinstance(body, GraphQLBody) and body.variables is not None:
            body = body.model_copy(
                update={"variables": self.redact_json(body.variables)}
            )
        changed = (
            headers != spec.headers
            or cookies != spec.cookies
            or query != spec.query
            or params != spec.path_params
            or body != spec.body
        )
        if not changed:
            return spec
        return spec.model_copy(
            update={
                "headers": headers,
                "cookies": cookies,
                "query": query,
                "path_params": params,
                "body": body,
            }
        )


def config_secrets(config: ChaosKittenConfig) -> list[str]:
    """Every secret value present in the configuration."""
    out: list[str] = []
    for name, value in config.target.headers.items():
        if is_sensitive_header(name):
            out.append(value)
            _scheme, sep, rest = value.partition(" ")
            if sep and rest.strip():
                out.append(rest.strip())
    for ident in config.auth.identities.values():
        for secret in (
            ident.token,
            ident.password,
            ident.value,
            ident.client_secret,
            ident.totp_secret,
        ):
            if secret is not None:
                out.append(secret.get_secret_value())
        out.extend(v.get_secret_value() for v in ident.cookies.values())
        if ident.login is not None:
            out.extend(_sensitive_values(ident.login.body))
    return [s for s in out if s]


def _sensitive_values(data: Any, key: str | None = None) -> list[str]:
    """String values stored under sensitive keys anywhere in ``data``."""
    found: list[str] = []
    if isinstance(data, Mapping):
        for k, v in data.items():
            found.extend(_sensitive_values(v, str(k)))
    elif isinstance(data, (list, tuple)):
        for v in data:
            found.extend(_sensitive_values(v, key))
    elif (
        isinstance(data, (str, int))
        and not isinstance(data, bool)
        and key is not None
        and is_sensitive_key(key)
    ):
        found.append(str(data))
    return found


__all__ = [
    "REDACTED",
    "SENSITIVE_HEADERS",
    "SENSITIVE_KEYS",
    "Redactor",
    "config_secrets",
    "is_sensitive_header",
    "is_sensitive_key",
    "normalize_key",
]
