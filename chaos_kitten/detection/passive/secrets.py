"""Passive secrets check: credentials exposed in a response body.

Uses the credential patterns in :mod:`chaos_kitten.detection.signatures`. The
secret value is **never** placed in the finding — evidence carries only the
credential *type* and a redacted excerpt (``AKIA…MPLE``). Documented example
keys (e.g. AWS's ``AKIAIOSFODNN7EXAMPLE``) are still flagged, because a real
deployment should never serve them, but they too are redacted in evidence.
"""

from __future__ import annotations

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.detection.signatures import find_secrets
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange


class SecretsCheck(PassiveCheck):
    id = "secrets"
    name = "Exposed Secrets"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.body:
            return []
        hits = find_secrets(response.body)
        if not hits:
            return []
        kinds = sorted({h.kind for h in hits})
        matched = [f"{h.kind}: {h.redacted}" for h in hits[:6]]
        return [
            make_finding(
                rule_id="secrets.exposed",
                title="Secret credentials exposed in a response",
                category="data-exposure",
                severity=Severity.HIGH,
                confidence=Confidence.TENTATIVE,
                description=(
                    f"The response body contains credential material ({', '.join(kinds)}). Secrets "
                    "must never be returned to clients; rotate anything real and remove it from the "
                    "response."
                ),
                evidence=Evidence(
                    summary=f"Exposed credential type(s): {', '.join(kinds)} (values redacted).",
                    matched=matched,
                    exchanges=[exchange],
                ),
                method=exchange.spec.method,
                path=exchange.spec.path,
                cwe=["CWE-200", "CWE-798"],
                owasp=["API8:2023 Security Misconfiguration", "A05:2021 Security Misconfiguration"],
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


__all__ = ["SecretsCheck"]
