"""Credential detection shared by the PoC builder and the report renderers.

The HTTP executor already redacts credentials in recorded requests. Reports
apply a second, independent pass (defence in depth) so that a scan file from an
older version, a custom integration or a missed pattern cannot leak live
session tokens into a report that gets attached to a ticket.

``keep`` strings (normally the finding's payload) are never masked: for some
findings — a forged ``alg=none`` JWT, cookie injection — the "credential" *is*
the evidence.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection
from typing import Any
from urllib.parse import unquote_plus

from chaos_kitten.reporting._text import json_text

__all__ = [
    "MASK",
    "auth_scheme",
    "credential_kind",
    "header_kind",
    "is_redacted",
    "keeps",
    "looks_like_secret",
    "mask_body",
    "mask_header_value",
    "redact_json",
    "sensitive_cookie",
]

MASK = "[redacted]"

_MAX_JSON_NODES = 10_000
_MAX_JSON_DEPTH = 32
_REDACTED_MARKERS = ("redacted", "***", "•••", "<hidden>", "[masked]", "[filtered]")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*$")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9+/=_.\-:%~]{32,}$")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.\-]{0,19})\s+\S")

# Header names whose whole value is a credential.
_CREDENTIAL_HEADERS = {
    "authorization": "token",
    "proxy-authorization": "token",
    "x-api-key": "api_key",
    "api-key": "api_key",
    "apikey": "api_key",
    "x-apikey": "api_key",
    "x-goog-api-key": "api_key",
    "x-functions-key": "api_key",
    "ocp-apim-subscription-key": "api_key",
    "x-auth-token": "token",
    "x-access-token": "token",
    "x-session-token": "token",
    "x-amz-security-token": "token",
    "x-csrf-token": "token",
    "x-xsrf-token": "token",
    "x-vault-token": "token",
    "private-token": "token",
}
# Headers whose names contain a hint word but never carry a credential (and
# are often evidence, e.g. CORS and authentication-challenge headers).
_NON_SECRET_HEADERS = ("access-control-", "www-authenticate", "proxy-authenticate")
_HEADER_HINT_RE = re.compile(
    r"(api[-_]?key|token|secret|passw|session|signature|credential|auth)", re.I
)
_COOKIE_HINT_RE = re.compile(
    r"(sess|sid|token|auth|jwt|remember|login|csrf|xsrf|identity|sso|saml|oidc|"
    r"secret|key|user)",
    re.I,
)


def keeps(value: str, keep: Collection[str]) -> bool:
    """True when ``value`` contains one of the (non-trivial) ``keep`` strings."""
    return any(k and len(k) >= 3 and k in value for k in keep)


def is_redacted(value: str) -> bool:
    """True when ``value`` already carries a redaction marker."""
    low = value.lower()
    return any(marker in low for marker in _REDACTED_MARKERS)


def looks_like_secret(value: str) -> bool:
    """Heuristic: JWTs and long opaque tokens look like credentials."""
    v = value.strip().strip('"')
    return bool(_JWT_RE.match(v) or _OPAQUE_RE.match(v)) or is_redacted(v)


def _normalise(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def credential_kind(field: str) -> str | None:
    """Classify a query/body field name that usually carries a credential.

    Returns ``"password"``, ``"token"``, ``"api_key"``, ``"secret"``, ``"otp"``
    or ``None``.
    """
    n = _normalise(field)
    if not n:
        return None
    if n.endswith(("password", "passwd", "passphrase")) or n in ("pwd", "pass"):
        return "password"
    if n.endswith("apikey") or n in ("key", "apitoken", "subscriptionkey"):
        return "api_key"
    if n.endswith("token") or n in (
        "jwt",
        "sessionid",
        "sid",
        "session",
        "bearer",
        "auth",
        "authorization",
    ):
        return "token"
    if n.endswith("secret") or n in ("privatekey", "signature", "sig"):
        return "secret"
    if n in ("otp", "totp", "mfacode", "otpcode", "twofactorcode"):
        return "otp"
    return None


def header_kind(name: str) -> str | None:
    """Classify a header: ``"token"``/``"api_key"``, ``"cookie"`` or ``None``."""
    low = name.strip().lower()
    if low in ("cookie", "set-cookie"):
        return "cookie"
    if low in _CREDENTIAL_HEADERS:
        return _CREDENTIAL_HEADERS[low]
    if low.startswith(_NON_SECRET_HEADERS):
        return None
    if _HEADER_HINT_RE.search(low):
        return "api_key"
    return None


def auth_scheme(value: str) -> str | None:
    """The scheme word of an ``Authorization`` value (``Bearer``), if any."""
    match = _SCHEME_RE.match(value.strip())
    return match.group(1) if match else None


def sensitive_cookie(name: str, value: str) -> bool:
    """Whether a cookie should be masked (session-ish name or secret-ish value)."""
    return bool(_COOKIE_HINT_RE.search(name)) or looks_like_secret(value)


def _mask_cookie_pairs(value: str, keep: Collection[str]) -> str:
    out = []
    for raw in value.split(";"):
        pair = raw.strip()
        if not pair:
            continue
        name, sep, val = pair.partition("=")
        if sep and sensitive_cookie(name, val) and not keeps(val, keep):
            out.append(f"{name}={MASK}")
        else:
            out.append(pair)
    return "; ".join(out)


def _mask_set_cookie(value: str, keep: Collection[str]) -> str:
    first, sep, attrs = value.partition(";")
    name, eq, val = first.strip().partition("=")
    if eq and not is_redacted(val) and not keeps(val, keep) and val.strip():
        first = f"{name}={MASK}"
    return first + (sep + attrs if sep else "")


def mask_header_value(name: str, value: str, keep: Collection[str] = ()) -> str:
    """Return ``value`` with credentials replaced by :data:`MASK` for display."""
    kind = header_kind(name)
    if kind is None or not value or keeps(value, keep):
        return value
    low = name.strip().lower()
    if low == "cookie":
        return _mask_cookie_pairs(value, keep)
    if low == "set-cookie":
        return _mask_set_cookie(value, keep)
    if is_redacted(value):
        return value
    if low in ("authorization", "proxy-authorization"):
        scheme = auth_scheme(value)
        return f"{scheme} {MASK}" if scheme else MASK
    return MASK


def redact_json(
    doc: Any, keep: Collection[str], replace: Callable[[str], Any]
) -> tuple[Any, int]:
    """Copy of a parsed JSON ``doc`` with credential-like string values replaced.

    ``replace(kind)`` supplies the replacement for a value whose key
    :func:`credential_kind` classifies as ``kind``. Values containing a
    ``keep`` string are left alone. Walking is bounded (nodes and depth) so a
    hostile document cannot exhaust resources. Returns ``(copy, replaced)``.
    """
    budget = [_MAX_JSON_NODES]
    replaced = [0]

    def walk(node: Any, depth: int) -> Any:
        budget[0] -= 1
        if budget[0] < 0 or depth > _MAX_JSON_DEPTH:
            return node
        if isinstance(node, dict):
            out: dict[Any, Any] = {}
            for key, value in node.items():
                kind = credential_kind(str(key))
                if kind and isinstance(value, str) and value and not keeps(value, keep):
                    out[key] = replace(kind)
                    replaced[0] += 1
                else:
                    out[key] = walk(value, depth + 1)
            return out
        if isinstance(node, list):
            return [walk(item, depth + 1) for item in node]
        return node

    return walk(doc, 0), replaced[0]


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def is_json_type(content_type: str) -> bool:
    ct = _media_type(content_type)
    return ct == "application/json" or ct.endswith("+json")


def is_form_type(content_type: str) -> bool:
    return _media_type(content_type) == "application/x-www-form-urlencoded"


def mask_pairs(raw: str, keep: Collection[str]) -> str:
    """Mask credential values in an ``a=b&c=d`` string for display."""
    out = []
    for piece in raw.split("&"):
        key, eq, value = piece.partition("=")
        if (
            eq
            and value
            and credential_kind(unquote_plus(key))
            and not keeps(unquote_plus(value), keep)
        ):
            out.append(f"{key}={MASK}")
        else:
            out.append(piece)
    return "&".join(out)


def mask_body(body: str, content_type: str, keep: Collection[str] = ()) -> str:
    """Mask credential fields of a JSON or form body for display.

    Bodies of other types, unparsable JSON and bodies without credential
    fields are returned unchanged (byte for byte).
    """
    if not body:
        return body
    if is_form_type(content_type):
        return mask_pairs(body, keep)
    if not is_json_type(content_type) and not body.lstrip().startswith(("{", "[")):
        return body
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return body
    if not isinstance(doc, (dict, list)):
        return body
    masked, count = redact_json(doc, keep, lambda _kind: MASK)
    return json_text(masked) if count else body
