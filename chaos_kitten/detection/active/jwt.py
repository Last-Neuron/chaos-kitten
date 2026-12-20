"""JWT validation check.

When the default identity authenticates with a JWT, the check mutates that
token and replays it against a protected endpoint:

* ``alg=none`` / unsigned variant, and a signature-stripped variant — accepted
  only if the server does not verify the signature (critical, certain);
* an offline HMAC test (HS256/384/512) of the token against a small list of
  weak secrets (no network) — a match means the signing key is guessable
  (high). This is a property of the token, not of an endpoint, so it is
  reported once per scan (host-wide finding, ``method``/``path`` unset) and
  the cracked secret is redacted in the finding.

The token comes from :meth:`CheckContext.identity_token`: the live token of
``login`` / ``oauth2_client_credentials`` identities when the engine wires
``CheckContext.credential_lookup``, else a static ``bearer`` token or header
``api_key`` value from the configuration. Forged tokens are sent in the
identity's own header and prefix (``login.header_name`` /
``login.header_prefix`` for login identities).

A control with an obviously-forged token is sent first: if *that* is accepted
the endpoint is not validating tokens at all (a missing-auth problem, reported
elsewhere), so no JWT-specific finding is raised.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Callable
from typing import Any, Final

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    is_success,
    make_finding,
    response_text,
    similarity,
)
from chaos_kitten.detection.signatures import redact_secret
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint

_DEFAULT_WEAK_SECRETS = ("secret", "password", "123456", "changeme", "jwt", "")

_HMAC_ALGS: Final[dict[str, Callable[[], Any]]] = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header:
        return None
    return header, payload if isinstance(payload, dict) else {}


def jwt_claims(token: str | None) -> dict[str, Any]:
    """The (unverified) payload claims of ``token``, or ``{}`` if it is not a JWT."""
    if not token:
        return {}
    decoded = _decode_jwt(token.strip())
    return decoded[1] if decoded is not None else {}


def _token_header(ctx: CheckContext, identity: str) -> tuple[str, str]:
    """``(header name, value prefix)`` the identity sends its token in."""
    cfg = ctx.config.auth.identities.get(identity)
    if cfg is not None:
        if cfg.type == "login" and cfg.login is not None:
            return cfg.login.header_name, cfg.login.header_prefix
        if cfg.type == "api_key" and cfg.name and cfg.location == ParamLocation.HEADER:
            return cfg.name, ""
    return "Authorization", "Bearer "


class JwtCheck(ActiveCheck):
    id = "jwt"
    name = "JWT Validation Weaknesses"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return point is None and endpoint.requires_auth

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        identity = case.base_request.identity or "default"
        token = await ctx.identity_token(identity)
        if token is None:
            ctx.log.debug(
                "jwt: no observable token for identity %r (login/OAuth2 tokens need the "
                "engine's credential lookup); skipped %s",
                identity,
                endpoint.key,
            )
            return []
        decoded = _decode_jwt(token)
        if decoded is None:
            return []
        header, payload = decoded
        header_name, prefix = _token_header(ctx, identity)
        findings: list[Finding] = []

        # Offline: weak HMAC secret (no request). Host-wide: one finding per scan.
        weak = self._crack(token, header, profile)
        if weak is not None:
            findings.append(
                make_finding(
                    rule_id="jwt.weak_secret",
                    title="JWT signed with a weak secret",
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    description=(
                        f"The JWT used by identity {identity!r} has an HMAC signature that validates "
                        "against a well-known weak secret from the scanner's wordlist (redacted "
                        f"here: {redact_secret(weak)}, {len(weak)} characters), so anyone can forge "
                        "valid tokens for any user. Rotate the signing key to a long random secret "
                        "(or an asymmetric key) and invalidate existing tokens."
                    ),
                    evidence=Evidence(
                        summary="Token signature verified offline with a common weak secret.",
                        matched=[
                            f"alg={header.get('alg')}",
                            "weak HMAC secret (redacted)",
                        ],
                        exchanges=[],
                    ),
                    method=None,
                    path=None,
                    profile=profile,
                )
            )

        baseline = ctx.baseline(case.endpoint_key)
        if not is_success(baseline) or baseline is None:
            return findings
        base_body = response_text(baseline)

        def forged_request(value: str) -> RequestSpec:
            return _with_token(case.base_request, value, header_name, prefix)

        # Control: a clearly-forged token must be rejected, else it's missing auth.
        garbage = (
            f"{_b64url_encode(b'{}')}.{_b64url_encode(b'{}')}.{_b64url_encode(b'x')}"
        )
        control = await ctx.send(forged_request(garbage))
        if is_success(control) and similarity(response_text(control), base_body) >= 0.9:
            return findings

        mutations = profile.options.get("mutations", ["alg_none", "signature_strip"])
        for mutation in mutations:
            forged = self._mutate(header, payload, token, mutation)
            if forged is None:
                continue
            attack = await ctx.send(forged_request(forged))
            if (
                is_success(attack)
                and similarity(response_text(attack), base_body) >= 0.9
            ):
                findings.append(
                    make_finding(
                        rule_id=f"jwt.{mutation}",
                        title="JWT signature not verified",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CERTAIN,
                        description=(
                            f"A forged token ({mutation.replace('_', ' ')}) was accepted on a protected "
                            "endpoint that rejects an obviously-invalid token, proving the server does "
                            "not verify the JWT signature. Any user or role can be impersonated."
                        ),
                        evidence=Evidence(
                            summary=f"Forged token ({mutation}) accepted; garbage token rejected.",
                            matched=[
                                f"forged -> HTTP {attack.response.status if attack.response else '?'}"
                            ],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                    )
                )
                break
        return findings

    @staticmethod
    def _bearer_token(ctx: CheckContext) -> str | None:
        """Static ``bearer`` token of the default identity (kept for compatibility)."""
        identity = ctx.config.auth.default
        if identity.type != "bearer" or identity.token is None:
            return None
        return identity.token.get_secret_value()

    @staticmethod
    def _mutate(
        header: dict[str, Any], payload: dict[str, Any], token: str, mutation: str
    ) -> str | None:
        if mutation == "alg_none":
            new_header = {**header, "alg": "none"}
            h = _b64url_encode(json.dumps(new_header, separators=(",", ":")).encode())
            p = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
            return f"{h}.{p}."
        if mutation == "signature_strip":
            parts = token.split(".")
            return f"{parts[0]}.{parts[1]}."
        if mutation == "signature_corrupt":
            parts = token.split(".")
            sig = parts[2]
            flipped = ("A" if sig[:1] != "A" else "B") + sig[1:] if sig else "AAAA"
            return f"{parts[0]}.{parts[1]}.{flipped}"
        return None

    @staticmethod
    def _crack(
        token: str, header: dict[str, Any], profile: AttackProfile
    ) -> str | None:
        digest = _HMAC_ALGS.get(str(header.get("alg", "")).upper())
        if digest is None:
            return None
        parts = token.split(".")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii", errors="replace")
        try:
            signature = _b64url_decode(parts[2])
        except (ValueError, binascii.Error):  # malformed signature => not crackable
            return None
        for secret in profile.options.get("weak_secrets", _DEFAULT_WEAK_SECRETS):
            expected = hmac.new(
                str(secret).encode("utf-8"), signing_input, digest
            ).digest()
            if hmac.compare_digest(expected, signature):
                return str(secret)
        return None


def _with_token(
    request: RequestSpec,
    token: str,
    header: str = "Authorization",
    prefix: str = "Bearer ",
) -> RequestSpec:
    """``request`` without the identity's credentials, carrying ``token`` instead."""
    spec = request.model_copy(deep=True)
    spec.identity = None
    drop = {header.lower(), "authorization"}
    spec.headers = {k: v for k, v in spec.headers.items() if k.lower() not in drop}
    spec.headers[header] = f"{prefix}{token}"
    return spec


__all__ = ["JwtCheck", "jwt_claims"]
