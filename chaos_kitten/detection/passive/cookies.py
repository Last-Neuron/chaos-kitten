"""Passive insecure-cookie check.

Flags ``Set-Cookie`` responses whose cookies lack ``Secure`` (on HTTPS),
``HttpOnly`` or ``SameSite``. Attributed host-wide per missing-attribute set so
it does not flood the report.
"""

from __future__ import annotations

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange


class InsecureCookiesCheck(PassiveCheck):
    id = "insecure_cookies"
    name = "Insecure Cookies"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None:
            return []
        is_https = ctx.config.target.base_url.lower().startswith("https")
        problems: list[str] = []
        for raw in response.header_all("set-cookie"):
            attrs = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")}
            name = raw.split("=", 1)[0].strip()
            missing = []
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if "samesite" not in attrs:
                missing.append("SameSite")
            if is_https and "secure" not in attrs:
                missing.append("Secure")
            if missing:
                problems.append(f"{name}: missing {', '.join(missing)}")
        if not problems:
            return []
        return [
            make_finding(
                rule_id="cookies.insecure",
                title="Insecure cookie attributes",
                category="misconfiguration",
                severity=Severity.LOW,
                confidence=Confidence.FIRM,
                description=(
                    "A Set-Cookie response is missing hardening attributes "
                    f"({'; '.join(problems)}), exposing cookies to theft via scripts or insecure "
                    "transport and to CSRF."
                ),
                evidence=Evidence(
                    summary="Cookies missing Secure/HttpOnly/SameSite.",
                    matched=problems,
                    exchanges=[exchange],
                ),
                method=None,
                path=None,
                cwe=["CWE-614", "CWE-1004"],
                owasp=["API8:2023 Security Misconfiguration", "A05:2021 Security Misconfiguration"],
                remediation="Set HttpOnly, SameSite and (on HTTPS) Secure on every session/auth cookie.",
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/614.html",
                ],
                tags=["cookies", "misconfiguration"],
            )
        ]


__all__ = ["InsecureCookiesCheck"]
