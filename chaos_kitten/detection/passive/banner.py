"""Passive server/version-banner check (host-wide, info).

Flags a ``Server`` / ``X-Powered-By`` header that discloses software and a
version number (helps an attacker match known CVEs). Host-wide so it dedupes to
one finding.
"""

from __future__ import annotations

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.detection.signatures import MAX_BANNER_CHARS, SERVER_BANNER_RE
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange


class BannerCheck(PassiveCheck):
    id = "banner"
    name = "Server Version Banner"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None:
            return []
        banners: list[str] = []
        for header in ("server", "x-powered-by", "x-aspnet-version"):
            value = response.header(header)
            if not value:
                continue
            # A real banner is short; hostile multi-KiB header values are cut
            # before matching (the pattern is linear anyway — defence in depth).
            value = value[:MAX_BANNER_CHARS]
            if SERVER_BANNER_RE.search(value):
                banners.append(f"{header.title()}: {value[:200]}")
        if not banners:
            return []
        return [
            make_finding(
                rule_id="banner.server",
                title="Server version banner disclosed",
                category="data-exposure",
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                description=(
                    "A response header discloses server software and version "
                    f"({'; '.join(banners)}), helping attackers find version-specific exploits."
                ),
                evidence=Evidence(
                    summary="Version banner in response headers.",
                    matched=banners,
                    exchanges=[exchange],
                ),
                method=None,
                path=None,
                cwe=["CWE-200"],
                owasp=[
                    "API8:2023 Security Misconfiguration",
                    "A05:2021 Security Misconfiguration",
                ],
                remediation="Suppress or genericise Server/X-Powered-By headers at the proxy or framework.",
                references=["https://cwe.mitre.org/data/definitions/200.html"],
                tags=["banner", "disclosure"],
            )
        ]


__all__ = ["BannerCheck"]
