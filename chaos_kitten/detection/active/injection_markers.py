"""Marker-oracle injection checks: OS command injection and SSTI.

Both prove *evaluation* (not mere reflection) with a unique arithmetic marker:
the check asks the target to compute ``a*b`` for per-case random operands and
confirms a finding only when the **product** appears in the response while the
raw expression does not — a reflecting endpoint echoes ``$((a*b))`` / ``{{a*b}}``
verbatim and never produces the product. The product must also be absent from
the benign baseline. No payload writes, deletes or otherwise alters the target.
"""

from __future__ import annotations

from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence, stable_id
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject


def _operands(case: AttackCase, index: int) -> tuple[int, int, int]:
    """Deterministic 4-digit operands and their product for a case/payload index."""
    h = int(stable_id(case.id, index), 16)
    a = 1000 + (h % 9000)
    b = 1000 + ((h // 9000) % 9000)
    return a, b, a * b


def _confirmed(attack: Exchange, baseline: Exchange | None, marker: str) -> bool:
    if attack.response is None:
        return False
    body = attack.response.body or ""
    if marker not in body:
        return False
    if baseline is not None and baseline.response and marker in baseline.response.body:
        return False
    return True


class CommandInjectionCheck(ActiveCheck):
    id = "command_injection"
    name = "OS Command Injection"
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
        separators = [";", "|", "&&", "\n"]
        for i, sep in enumerate(separators[: ctx.max_payloads()]):
            a, b, product = _operands(case, i)
            marker = f"ck{product}qz"
            payload = f"{sep}echo ck$(({a}*{b}))qz"
            attack = await ctx.send(inject(case.base_request, point, payload))
            if _confirmed(attack, baseline, marker):
                return [
                    make_finding(
                        rule_id="command_injection.marker",
                        title="OS command injection",
                        severity=profile.severity,
                        confidence=Confidence.CERTAIN,
                        description=(
                            f"A shell command injected into {point.display_name!r} was executed: the "
                            f"arithmetic marker evaluated to {marker!r} in the response (the raw "
                            "expression was not reflected), proving the input reaches a shell."
                        ),
                        evidence=Evidence(
                            summary=f"Arithmetic marker {marker!r} computed by the target shell.",
                            matched=[marker],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=point,
                        payload=payload,
                    )
                ]
        return []


class SstiCheck(ActiveCheck):
    id = "ssti"
    name = "Server-Side Template Injection"
    scope = "injection"

    _TEMPLATES: tuple[str, ...] = (
        "{{{a}*{b}}}",
        "${{{a}*{b}}}",
        "#{{{a}*{b}}}",
        "<%= {a}*{b} %>",
        "@({a}*{b})",
    )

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
        for i, template in enumerate(self._TEMPLATES[: ctx.max_payloads()]):
            a, b, product = _operands(case, i)
            marker = str(product)
            payload = template.format(a=a, b=b)
            attack = await ctx.send(inject(case.base_request, point, payload))
            # ``marker`` is a plain number: require it be present, absent from the
            # baseline, and not an artefact of the payload being echoed verbatim.
            if payload in (attack.response.body if attack.response else "") :
                continue
            if _confirmed(attack, baseline, marker):
                return [
                    make_finding(
                        rule_id="ssti.evaluated",
                        title="Server-side template injection",
                        severity=profile.severity,
                        confidence=Confidence.FIRM,
                        description=(
                            f"A template expression injected into {point.display_name!r} was "
                            f"evaluated: {payload!r} produced {marker!r} in the response while the raw "
                            "expression was not reflected, indicating the input is rendered as a template."
                        ),
                        evidence=Evidence(
                            summary=f"Template expression evaluated to {marker!r}.",
                            matched=[marker],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=point,
                        payload=payload,
                    )
                ]
        return []


__all__ = ["CommandInjectionCheck", "SstiCheck"]
