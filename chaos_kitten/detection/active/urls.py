"""URL-targeting checks: open redirect and SSRF.

* :class:`OpenRedirectCheck` injects a canary destination into URL-like fields,
  sends with redirects disabled, and fires only when the ``Location`` header
  points at the attacker-controlled canary host (absent from the baseline
  ``Location``). The canary is a reserved example host, so nothing is ever
  redirected at a real third party.
* :class:`SsrfCheck` injects internal/cloud-metadata URLs and raises a
  *tentative* finding when a metadata/internal signature appears in the response
  and is absent from the baseline. Chaos Kitten runs no out-of-band collaborator,
  so blind SSRF is never asserted.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    make_finding,
    payload_text,
)
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

#: Cloud-metadata / internal signatures (tentative). Chosen to be specific to
#: metadata responses, not ordinary JSON.
_SSRF_SIGNATURES: tuple[str, ...] = (
    "iam/security-credentials",
    "ami-id",
    "instance-id",
    "instance-action",
    "computeMetadata/v1",
    "Metadata-Flavor",
    "\"AccessKeyId\"",
    "\"SecretAccessKey\"",
    "security-credentials/",
    "latest/meta-data",
    "/computeMetadata/",
)


def _canary_hosts(profile: AttackProfile) -> set[str]:
    hosts: set[str] = set()
    for payload in profile.payloads:
        host = urlsplit(str(payload.value)).hostname
        if host:
            hosts.add(host.lower())
    hosts.add("ck-redirect.example.com")
    return hosts


class OpenRedirectCheck(ActiveCheck):
    id = "open_redirect"
    name = "Open Redirect"
    scope = "injection"

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = case.injection
        if point is None:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        base_location = (baseline.response.header("location") or "") if baseline and baseline.response else ""
        canaries = _canary_hosts(profile)
        payloads = [payload_text(p.value) for p in profile.payloads] or ["https://ck-redirect.example.com/"]
        for value in payloads[: ctx.max_payloads()]:
            spec = inject(case.base_request, point, value).model_copy(
                update={"follow_redirects": False}
            )
            attack = await ctx.send(spec)
            response = attack.response
            if response is None or response.status not in _REDIRECT_STATUSES:
                continue
            location = response.header("location") or ""
            canary = _matched_canary(location, canaries)
            if canary and canary not in base_location:
                return [
                    make_finding(
                        rule_id="open_redirect.location",
                        title="Open redirect",
                        severity=profile.severity,
                        confidence=Confidence.FIRM,
                        description=(
                            f"A canary URL injected into {point.display_name!r} was echoed into the "
                            f"Location header of a {response.status} redirect ({location!r}), so the "
                            "server will redirect users to an attacker-controlled destination."
                        ),
                        evidence=Evidence(
                            summary=f"Location header redirects to canary host {canary!r}.",
                            matched=[f"Location: {location[:120]}"],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=point,
                        payload=value,
                    )
                ]
        return []


class SsrfCheck(ActiveCheck):
    id = "ssrf"
    name = "Server-Side Request Forgery"
    scope = "injection"

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = case.injection
        if point is None:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        base_body = baseline.response.body if baseline and baseline.response else ""
        base_hits = {s for s in _SSRF_SIGNATURES if s in base_body}
        payloads = [payload_text(p.value) for p in profile.payloads] or [
            "http://169.254.169.254/latest/meta-data/"
        ]
        for value in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, value))
            if attack.response is None:
                continue
            hits = [s for s in _SSRF_SIGNATURES if s in attack.response.body and s not in base_hits]
            if hits:
                return [
                    make_finding(
                        rule_id="ssrf.metadata",
                        title="Server-side request forgery (metadata signature)",
                        severity=profile.severity,
                        confidence=Confidence.TENTATIVE,
                        description=(
                            f"A request to an internal/cloud-metadata URL via {point.display_name!r} "
                            "returned a metadata-service signature absent from the baseline, suggesting "
                            "the server fetches attacker-supplied URLs. Confirm manually."
                        ),
                        evidence=Evidence(
                            summary="Internal/metadata signature in the response.",
                            matched=hits[:3],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=point,
                        payload=value,
                    )
                ]
        return []


def _matched_canary(location: str, canaries: set[str]) -> str | None:
    host = (urlsplit(location).hostname or "").lower()
    if host in canaries:
        return host
    low = location.lower()
    for canary in canaries:
        if canary in low:
            return canary
    return None


__all__ = ["OpenRedirectCheck", "SsrfCheck"]
