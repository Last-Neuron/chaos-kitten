"""NoSQL (MongoDB-style) operator-injection check.

A JSON string value is replaced by a **query-operator object** (sent as real
JSON, e.g. ``{"$ne": null}``) and the response is judged two ways:

* a NoSQL driver error signature present in the attack response and absent from
  the baseline → firm (``nosqli.error``);
* an authentication/authorisation differential — an "always true" operator
  succeeds where an "always false" operator does not, against a stable baseline
  → firm (``nosqli.operator``).

Server-side-JavaScript ``$where`` payloads that can loop forever are never sent
(denial of service).
"""

from __future__ import annotations

from typing import Any

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    make_finding,
    response_status,
    response_text,
    similarity,
)
from chaos_kitten.detection.signatures import find_nosql_errors
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence, ParamLocation
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

_TRUE_OPERATOR: dict[str, Any] = {"$ne": None}
_FALSE_OPERATOR: dict[str, Any] = {"$in": []}


class NosqliCheck(ActiveCheck):
    id = "nosqli"
    name = "NoSQL Injection"
    scope = "injection"

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = case.injection
        if point is None or point.location != ParamLocation.BODY:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        base_labels = {h.label for h in find_nosql_errors(response_text(baseline))}

        # 1) Error-based: operator objects that provoke a driver error.
        operators = [p.value for p in profile.payloads if isinstance(p.value, dict)]
        if not operators:
            operators = [_TRUE_OPERATOR, {"$gt": ""}, {"$regex": ".*"}]
        for operator in operators[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, operator))
            if attack.response is None:
                continue
            hits = [h for h in find_nosql_errors(attack.response.body) if h.label not in base_labels]
            if hits:
                return [
                    _finding(
                        "nosqli.error",
                        "NoSQL injection (driver error)",
                        Confidence.FIRM,
                        f"A NoSQL operator object injected into {point.display_name!r} provoked a "
                        f"{hits[0].label} error absent from the baseline.",
                        f"{hits[0].label} error for an operator object.",
                        [h.matched for h in hits],
                        [attack],
                        baseline,
                        endpoint,
                        profile,
                        case,
                        operator,
                    )
                ]

        # 2) Differential: always-true vs always-false operator.
        recheck = await ctx.send(case.base_request)
        if not _stable(baseline, recheck):
            return []
        true_ex = await ctx.send(inject(case.base_request, point, _TRUE_OPERATOR))
        false_ex = await ctx.send(inject(case.base_request, point, _FALSE_OPERATOR))
        if _operator_confirmed(true_ex, false_ex):
            return [
                _finding(
                    "nosqli.operator",
                    "NoSQL injection (operator differential)",
                    Confidence.FIRM,
                    f"An always-true operator ({_TRUE_OPERATOR}) injected into "
                    f"{point.display_name!r} behaves differently from an always-false operator "
                    f"({_FALSE_OPERATOR}), indicating the value is used in a NoSQL query.",
                    "Always-true vs always-false operator differential.",
                    [
                        f"$ne -> HTTP {response_status(true_ex)}",
                        f"$in[] -> HTTP {response_status(false_ex)}",
                    ],
                    [true_ex, false_ex],
                    baseline,
                    endpoint,
                    profile,
                    case,
                    _TRUE_OPERATOR,
                )
            ]
        return []


def _finding(
    rule_id: str,
    title: str,
    confidence: Confidence,
    description: str,
    summary: str,
    matched: list[str],
    exchanges: list[Exchange],
    baseline: Exchange | None,
    endpoint: Endpoint,
    profile: AttackProfile,
    case: AttackCase,
    payload: Any,
) -> Finding:
    return make_finding(
        rule_id=rule_id,
        title=title,
        severity=profile.severity,
        confidence=confidence,
        description=description,
        evidence=Evidence(summary=summary, matched=matched, exchanges=exchanges, baseline=baseline),
        method=endpoint.method,
        path=endpoint.path,
        profile=profile,
        point=case.injection,
        payload=str(payload),
    )


def _stable(a: Exchange | None, b: Exchange) -> bool:
    if a is None or a.response is None or b.response is None:
        return False
    if a.response.status != b.response.status:
        return False
    return similarity(a.response.body, b.response.body) >= 0.95


def _operator_confirmed(true_ex: Exchange, false_ex: Exchange) -> bool:
    ts, fs = response_status(true_ex), response_status(false_ex)
    if ts is None or fs is None:
        return False
    tf = similarity(response_text(true_ex), response_text(false_ex))
    true_ok = 200 <= ts < 300
    false_ok = 200 <= fs < 300
    if true_ok and not false_ok:
        return True
    if true_ok and false_ok:
        return tf < 0.9
    return False


__all__ = ["NosqliCheck"]
