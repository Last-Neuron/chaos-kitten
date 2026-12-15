"""Marker-oracle injection checks: OS command injection and SSTI.

Both prove *evaluation* (not mere reflection) with a unique arithmetic marker:
the check asks the target to compute ``a*b`` for per-case random 4-digit
operands and confirms a finding only when the **product** appears in the
response — a reflecting endpoint echoes ``$((a*b))`` / ``{{a*b}}`` verbatim and
can never produce the product, so a response may echo the source *and* show
the result (template-preview APIs) and still count. The product must be a whole
number in the text (not part of a longer digit run; thousands separators as
FreeMarker prints them are accepted), absent from the benign baseline, and —
for SSTI — reproduced with a second, fresh operand pair. No payload writes,
deletes or otherwise alters the target.
"""

from __future__ import annotations

import re
from typing import Final

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    effective_text,
    make_finding,
)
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


def _product_pattern(product: int) -> re.Pattern[str]:
    """``product`` as a whole number: plain, or grouped by ``,`` ``.`` or spaces."""
    plain = str(product)
    grouped = f"{product:,}"
    forms = {
        plain,
        grouped,
        grouped.replace(",", "."),
        grouped.replace(",", " "),
        grouped.replace(",", "\u00a0"),
        grouped.replace(",", "\u202f"),
    }
    alternatives = "|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True))
    return re.compile(rf"(?<!\d)(?<!\d[.,])(?:{alternatives})(?!\d)(?![.,]\d)")


def _evaluated(attack: Exchange, baseline: Exchange | None, product: int) -> str | None:
    """The product as it appears in ``attack`` (absent from ``baseline``), else ``None``."""
    if attack.response is None:
        return None
    pattern = _product_pattern(product)
    match = pattern.search(effective_text(attack))
    if match is None:
        return None
    if baseline is not None and baseline.response is not None:
        if pattern.search(effective_text(baseline)):
            return None
    return match.group(0)


def _confirmed(attack: Exchange, baseline: Exchange | None, marker: str) -> bool:
    if attack.response is None:
        return False
    body = effective_text(attack)
    if marker not in body:
        return False
    if baseline is not None and marker in effective_text(baseline):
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


#: Expression syntaxes, most common first: Jinja2/Twig/Nunjucks, FreeMarker /
#: JSP EL / Thymeleaf / Mako, Ruby / Thymeleaf messages, ERB / EJS, Razor, Smarty.
_SSTI_SYNTAXES: Final[tuple[tuple[str, str], ...]] = (
    ("{{", "}}"),
    ("${", "}"),
    ("#{", "}"),
    ("<%= ", " %>"),
    ("@(", ")"),
    ("{", "}"),
)
#: Offset of the operand index used for the confirmation request.
_CONFIRM_OFFSET: Final = 100


def ssti_payload(syntax: tuple[str, str], a: int, b: int) -> str:
    """``{{a*b}}``-style expression for one template syntax."""
    return f"{syntax[0]}{a}*{b}{syntax[1]}"


class SstiCheck(ActiveCheck):
    id = "ssti"
    name = "Server-Side Template Injection"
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
        for i, syntax in enumerate(_SSTI_SYNTAXES[: ctx.max_payloads()]):
            a, b, product = _operands(case, i)
            payload = ssti_payload(syntax, a, b)
            attack = await ctx.send(inject(case.base_request, point, payload))
            # The product of two 4-digit operands cannot come from echoing the
            # expression, so an echoed source next to the rendered result (a
            # template-preview API) is still evaluation.
            shown = _evaluated(attack, baseline, product)
            if shown is None:
                continue
            # Confirm with a fresh operand pair: rules out a coincidental number.
            a2, b2, product2 = _operands(case, _CONFIRM_OFFSET + i)
            confirm_payload = ssti_payload(syntax, a2, b2)
            confirm = await ctx.send(inject(case.base_request, point, confirm_payload))
            shown2 = _evaluated(confirm, baseline, product2)
            if shown2 is None:
                continue
            return [
                make_finding(
                    rule_id="ssti.evaluated",
                    title="Server-side template injection",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"A template expression injected into {point.display_name!r} was "
                        f"evaluated: {payload!r} produced {shown!r} and {confirm_payload!r} "
                        f"produced {shown2!r} in the response (products that echoing the input "
                        "cannot produce), so the input is rendered as a template."
                    ),
                    evidence=Evidence(
                        summary=f"Template expression evaluated to {shown!r} (confirmed twice).",
                        matched=[shown, shown2],
                        exchanges=[attack, confirm],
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
