"""Passive security-header check (host-wide, aggregated).

Runs on every exchange but emits a single host-wide finding (``method=None``,
``path=None``) per missing header category, so the engine's dedup collapses it
instead of flooding the report with one finding per request. Checks the headers
that matter for an API: ``X-Content-Type-Options`` everywhere, HSTS on HTTPS,
and CSP / ``X-Frame-Options`` on HTML responses.
"""

from __future__ import annotations

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

_REMEDIATION = (
    "Set security response headers at the edge or framework: X-Content-Type-Options: "
    "nosniff on every response, Strict-Transport-Security on HTTPS, and a restrictive "
    "Content-Security-Policy plus X-Frame-Options (or frame-ancestors) on HTML responses."
)
_REFERENCES = [
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    "https://owasp.org/www-project-secure-headers/",
]


class SecurityHeadersCheck(PassiveCheck):
    id = "security_headers"
    name = "Security Headers"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None:
            return []
        missing: list[str] = []
        if response.header("x-content-type-options") is None:
            missing.append("X-Content-Type-Options")
        if (
            ctx.config.target.base_url.lower().startswith("https")
            and response.header("strict-transport-security") is None
        ):
            missing.append("Strict-Transport-Security")
        if response.is_html:
            if response.header("content-security-policy") is None:
                missing.append("Content-Security-Policy")
            if response.header("x-frame-options") is None and "frame-ancestors" not in (
                response.header("content-security-policy") or ""
            ):
                missing.append("X-Frame-Options")
        if not missing:
            return []
        return [
            make_finding(
                rule_id="headers.missing",
                title="Missing security headers",
                category="misconfiguration",
                severity=Severity.LOW,
                confidence=Confidence.FIRM,
                description=(
                    "The API does not set recommended security response headers "
                    f"({', '.join(missing)}), weakening defence-in-depth against MIME sniffing, "
                    "clickjacking and protocol downgrade."
                ),
                evidence=Evidence(
                    summary=f"Missing: {', '.join(missing)}.",
                    matched=missing,
                    exchanges=[exchange],
                ),
                method=None,
                path=None,
                cwe=["CWE-693"],
                owasp=[
                    "API8:2023 Security Misconfiguration",
                    "A05:2021 Security Misconfiguration",
                ],
                remediation=_REMEDIATION,
                references=_REFERENCES,
                tags=["headers", "misconfiguration"],
            )
        ]


__all__ = ["SecurityHeadersCheck"]
