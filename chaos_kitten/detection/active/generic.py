"""The ``generic`` check: profile-defined matchers with baseline-absent semantics.

Profiles that do not map to a hardened built-in oracle drive detection through
declarative matchers (see :mod:`chaos_kitten.detection.matchers`). Each payload
is injected, the response is matched against the profile's matchers (combined by
``matchers_condition``), and a finding is raised on the first match. A match that
rests on a status code alone is capped at ``info`` severity / ``tentative``
confidence — a status code is never, by itself, a strong signal.
"""

from __future__ import annotations

from chaos_kitten.detection import matchers
from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject


class GenericCheck(ActiveCheck):
    id = "generic"
    name = "Generic matcher"
    scope = "injection"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        if not profile.matchers:
            return False
        return super().applies_to(endpoint, point, profile)

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = case.injection
        if point is None or not profile.matchers:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        if not profile.payloads:
            return []
        payloads = list(profile.payloads)
        for payload in payloads[: ctx.max_payloads()]:
            spec = inject(case.base_request, point, payload.value)
            spec = spec.model_copy(
                update={"tags": {**spec.tags, "payload": str(payload.value)}}
            )
            attack = await ctx.send(spec)
            if attack.response is None:
                continue
            result = matchers.evaluate(
                profile.matchers, profile.matchers_condition, attack, baseline
            )
            if not result.matched:
                continue
            if result.status_only:
                severity, confidence = Severity.INFO, Confidence.TENTATIVE
            else:
                severity, confidence = profile.severity, profile.confidence
            return [
                make_finding(
                    rule_id=f"{profile.id}.match",
                    title=profile.name,
                    severity=severity,
                    confidence=confidence,
                    description=(
                        f"{profile.description.strip().splitlines()[0]} "
                        f"(matched on {point.display_name!r})."
                    ),
                    evidence=Evidence(
                        summary="; ".join(result.reasons) or "profile matchers fired",
                        matched=result.reasons,
                        exchanges=[attack],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=point,
                    payload=str(payload.value)[:200],
                )
            ]
        return []


__all__ = ["GenericCheck"]
