"""Passive secrets check: credentials exposed in a response body.

Uses the credential patterns in :mod:`chaos_kitten.detection.signatures`. The
secret value is **never** placed in the finding: ``matched`` carries only the
credential *type* and a redacted excerpt (``AKIA…MPLE``), and the attached
exchange is a copy in which every detected secret is replaced by that redacted
form — reports, SARIF uploads and job summaries never republish it. Documented
example keys (e.g. AWS's ``AKIAIOSFODNN7EXAMPLE``) are still flagged, because a
real deployment should never serve them, but they too are redacted.

JSON Web Tokens are bearer credentials *by design* on authentication flows, so
a JWT is not reported when it is the token being issued to the caller:

* the request went to an authentication endpoint (login / token / OAuth /
  refresh / session paths, or the configured login path or token URL) and
  the response holds no more JWTs than a grant does (access/refresh/id);
* the JWT sits under a token-ish key of the response object (``access_token``,
  ``id_token``, ``refresh_token``, ``token``, ``jwt``…) outside any list —
  a token *grant*, not other users' data;
* the JWT is one of the scanner's own configured credentials echoed back.

Other JWTs (in a config dump, a page, a listing of objects) are reported at
medium severity; any other credential type keeps the finding high.
"""

from __future__ import annotations

import json
import re
from typing import Any, Final
from urllib.parse import urlsplit

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.detection.passive.redact import redact_exchange
from chaos_kitten.detection.signatures import JWT_KIND, SecretHit, find_secrets
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

#: Path segments of endpoints whose job is to issue tokens.
_AUTH_SEGMENTS: Final = frozenset(
    {
        "login",
        "logon",
        "signin",
        "sign_in",
        "signup",
        "sign_up",
        "register",
        "registration",
        "token",
        "tokens",
        "oauth",
        "oauth2",
        "authorize",
        "auth",
        "authenticate",
        "authentication",
        "refresh",
        "session",
        "sessions",
        "sso",
        "saml",
        "openid",
        "oidc",
        "jwt",
        "callback",
        "verify",
        "mfa",
        "otp",
        "2fa",
    }
)

#: Last name token of keys that hold an issued token (``access_token``, ``idToken``…).
_TOKEN_KEY_TAILS: Final = frozenset({"token", "jwt", "assertion", "bearer"})

#: Form-encoded / fragment token grant just before a JWT (``access_token=eyJ…``).
_TOKEN_PARAM_BEFORE: Final = re.compile(r"(?i)(?:^|[?&#\s])(?:[a-z]{1,20}_)?token=$")

#: Most distinct JWTs an authentication response hands out (access/refresh/id).
_MAX_GRANT_JWTS: Final = 3

#: Most JSON nodes walked when locating JWTs inside a response.
_MAX_JSON_NODES: Final = 5000
_MAX_JSON_DEPTH: Final = 4


def _segments(path: str) -> set[str]:
    out: set[str] = set()
    for raw in path.lower().split("/"):
        seg = raw.split("{", 1)[0].strip()
        if not seg:
            continue
        out.add(seg.replace("-", "_").replace(".", "_"))
        tokens = name_tokens(raw)
        out.update(tokens)
    return out


def _is_auth_endpoint(exchange: Exchange, ctx: CheckContext) -> bool:
    """Whether the request went to an endpoint that issues credentials."""
    path = exchange.spec.path.split("?", 1)[0]
    if _segments(path) & _AUTH_SEGMENTS:
        return True
    configured: set[str] = set()
    for identity in ctx.config.auth.identities.values():
        if identity.login is not None:
            configured.add(identity.login.path.split("?", 1)[0].rstrip("/"))
        if identity.token_url:
            configured.add(urlsplit(identity.token_url).path.rstrip("/"))
    configured.discard("")
    candidates = {path.rstrip("/")}
    if exchange.request is not None:
        candidates.add(urlsplit(exchange.request.url).path.rstrip("/"))
    return any(c == p or c.endswith(p) for c in candidates for p in configured)


def _own_tokens(ctx: CheckContext) -> set[str]:
    """The scanner's own static token credentials (echoed back = not a leak)."""
    out: set[str] = set()
    for identity in ctx.config.auth.identities.values():
        for secret in (identity.token, identity.value):
            if secret is not None:
                value = secret.get_secret_value().strip()
                if value:
                    out.add(value)
    return out


def _issued_jwts(body: str) -> set[str]:
    """JWT strings that a JSON body hands to the caller as a token grant.

    A string counts when its key's last name token is token-ish and the path
    from the root contains only object keys (no list) — a grant such as
    ``{"access_token": …}`` or ``{"data": {"session": {"token": …}}}``, not a
    listing of other users' records.
    """
    try:
        data = json.loads(body)
    except (ValueError, TypeError, RecursionError):
        return set()
    issued: set[str] = set()
    budget = [_MAX_JSON_NODES]

    def walk(node: Any, depth: int) -> None:
        if not isinstance(node, dict) or depth > _MAX_JSON_DEPTH:
            return
        for key, value in node.items():
            budget[0] -= 1
            if budget[0] <= 0:
                return
            if isinstance(value, str):
                tokens = name_tokens(str(key))
                if (
                    tokens
                    and tokens[-1] in _TOKEN_KEY_TAILS
                    and value.startswith("eyJ")
                ):
                    issued.add(value.strip())
                elif (
                    value.lower().startswith("bearer eyj")
                    and tokens
                    and "authorization" in tokens
                ):
                    issued.add(value[7:].strip())
            elif isinstance(value, dict):
                walk(value, depth + 1)

    walk(data, 0)
    return issued


def _expected_jwt(hit: SecretHit, body: str, issued: set[str], own: set[str]) -> bool:
    if hit.matched in own or hit.matched in issued:
        return True
    if hit.start > 0:
        before = body[max(0, hit.start - 40) : hit.start]
        if _TOKEN_PARAM_BEFORE.search(before):
            return True
    return False


class SecretsCheck(PassiveCheck):
    id = "secrets"
    name = "Exposed Secrets"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.body:
            return []
        body = response.body
        hits = find_secrets(body)
        if not hits:
            return []
        if any(h.kind == JWT_KIND for h in hits):
            hits = self._drop_issued_tokens(hits, exchange, ctx)
            if not hits:
                return []
        kinds = sorted({h.kind for h in hits})
        only_jwt = kinds == [JWT_KIND]
        matched = [f"{h.kind}: {h.redacted}" for h in hits[:6]]
        evidence_exchange = redact_exchange(
            exchange, {h.matched: h.redacted for h in hits}
        )
        return [
            make_finding(
                rule_id="secrets.exposed",
                title="Secret credentials exposed in a response",
                category="data-exposure",
                severity=Severity.MEDIUM if only_jwt else Severity.HIGH,
                confidence=Confidence.TENTATIVE,
                description=(
                    f"The response body contains credential material ({', '.join(kinds)}). Secrets "
                    "must never be returned to clients; rotate anything real and remove it from the "
                    "response."
                    + (
                        " The token is not issued by an authentication endpoint to the caller, so "
                        "check whose token it is and whether it is still valid."
                        if only_jwt
                        else ""
                    )
                ),
                evidence=Evidence(
                    summary=f"Exposed credential type(s): {', '.join(kinds)} (values redacted).",
                    matched=matched,
                    exchanges=[evidence_exchange],
                ),
                method=exchange.spec.method,
                path=exchange.spec.path,
                cwe=["CWE-200", "CWE-798"],
                owasp=[
                    "API8:2023 Security Misconfiguration",
                    "A05:2021 Security Misconfiguration",
                ],
                remediation=(
                    "Never return secrets to clients. Remove debug/config endpoints that echo "
                    "credentials, load secrets from a secret manager, and rotate any exposed value."
                ),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url",
                ],
                tags=["secrets", "disclosure"],
            )
        ]

    @staticmethod
    def _drop_issued_tokens(
        hits: list[SecretHit], exchange: Exchange, ctx: CheckContext
    ) -> list[SecretHit]:
        """Remove JWT hits that are tokens issued to (or owned by) the caller."""
        if _is_auth_endpoint(exchange, ctx):
            # A grant carries a few tokens (access / refresh / id); many distinct
            # JWTs on an auth path (``/admin/sessions``) look like a listing.
            jwts = {h.matched for h in hits if h.kind == JWT_KIND}
            if len(jwts) <= _MAX_GRANT_JWTS:
                return [h for h in hits if h.kind != JWT_KIND]
        body = exchange.response.body if exchange.response is not None else ""
        issued = _issued_jwts(body)
        own = _own_tokens(ctx)
        return [
            h
            for h in hits
            if h.kind != JWT_KIND or not _expected_jwt(h, body, issued, own)
        ]


__all__ = ["SecretsCheck"]
