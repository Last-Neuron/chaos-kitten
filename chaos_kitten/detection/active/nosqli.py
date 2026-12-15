"""NoSQL (MongoDB-style) operator-injection check.

A JSON string value is replaced by a **query-operator object** (sent as real
JSON, e.g. ``{"$ne": null}``) and the response is judged two ways:

* a NoSQL *query-parser* error (an operator object reached the query engine,
  :func:`~chaos_kitten.detection.signatures.find_nosql_query_errors`) present
  in the attack response, absent from the baseline and from a benign control
  value, and reproduced → firm (``nosqli.error``). Duplicate-key and cast /
  validation errors, which safe code raises for any odd value, never count;
* an operator differential — an "always true" operator *succeeds* where an
  "always false" operator answers like a benign non-matching value — that
  reproduces over interleaved rounds against a stable control, never read
  from a quota / gateway / auth-failure answer (:mod:`.differential`) → firm
  (``nosqli.operator``). Not attempted when the error phase's always-true
  operator was already answered like the benign control (the differential
  could only come out negative).

Server-side-JavaScript ``$where`` payloads that can loop forever are never sent
(denial of service).
"""

from __future__ import annotations

import json
from typing import Any, Final

from chaos_kitten.detection.active.differential import (
    Outcome,
    Sample,
    confirm_differential,
    same_answer,
    usable,
)
from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    effective_text,
    make_finding,
    response_status,
)
from chaos_kitten.detection.signatures import find_nosql_query_errors
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence, ParamLocation, stable_id
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

_TRUE_OPERATOR: Final[dict[str, Any]] = {"$ne": None}
_FALSE_OPERATOR: Final[dict[str, Any]] = {"$in": []}


def _labels(exchange: Exchange | None) -> set[str]:
    return {h.label for h in find_nosql_query_errors(effective_text(exchange))}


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
        base_labels = _labels(baseline)
        control_value = "ck" + stable_id(case.id, "nosqli-control", length=10)
        control_spec = inject(case.base_request, point, control_value)
        control: Exchange | None = None

        # 1) Error-based: operator objects that provoke a query-parser error.
        operators = [p.value for p in profile.payloads if isinstance(p.value, dict)]
        if not operators:
            operators = [_TRUE_OPERATOR, {"$gt": ""}, {"$regex": ".*"}]
        true_answer: Exchange | None = None
        for operator in operators[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, operator))
            if operator == _TRUE_OPERATOR:
                true_answer = attack
            if attack.response is None:
                continue
            hits = [
                h
                for h in find_nosql_query_errors(effective_text(attack))
                if h.label not in base_labels
            ]
            if not hits:
                continue
            if control is None:
                control = await ctx.send(control_spec)
                if control.response is None:
                    return []
            control_labels = _labels(control)
            hits = [h for h in hits if h.label not in control_labels]
            if not hits:
                continue
            again = await ctx.send(inject(case.base_request, point, operator))
            again_labels = _labels(again)
            hits = [h for h in hits if h.label in again_labels]
            if not hits:
                continue
            return [
                _finding(
                    "nosqli.error",
                    "NoSQL injection (query error)",
                    Confidence.FIRM,
                    f"A NoSQL operator object injected into {point.display_name!r} reproducibly "
                    f"provoked a {hits[0].label} query-parser error that neither the baseline nor "
                    "a benign string value produces, so the value reaches the query as an operator.",
                    f"{hits[0].label} query error for an operator object (reproduced).",
                    [h.matched for h in hits],
                    [attack, control],
                    baseline,
                    endpoint,
                    profile,
                    case,
                    operator,
                )
            ]

        # 2) Differential: always-true vs always-false operator, judged against
        #    a benign non-matching string value.
        if control is None:
            control = await ctx.send(control_spec)
        if _answered_like(true_answer, control, control_value):
            # The always-true operator was already answered like the benign
            # non-matching value: the differential cannot confirm anything.
            return []
        result = await confirm_differential(
            ctx,
            mode="false_matches_reference",
            reference=control,
            reference_spec=control_spec,
            true_spec=inject(case.base_request, point, _TRUE_OPERATOR),
            false_spec=inject(case.base_request, point, _FALSE_OPERATOR),
            true_strip=(json.dumps(_TRUE_OPERATOR),),
            false_strip=(json.dumps(_FALSE_OPERATOR),),
            reference_strip=(control_value,),
        )
        if result.outcome is not Outcome.CONFIRMED:
            return []
        true_ex, false_ex, reference = result.exchanges[:3]
        return [
            _finding(
                "nosqli.operator",
                "NoSQL injection (operator differential)",
                Confidence.FIRM,
                f"An always-true operator ({json.dumps(_TRUE_OPERATOR)}) injected into "
                f"{point.display_name!r} succeeds where an always-false operator "
                f"({json.dumps(_FALSE_OPERATOR)}) answers like a benign non-matching value, "
                "reproducibly, indicating the value is used as a NoSQL query operator.",
                "Reproducible always-true vs always-false operator differential.",
                [
                    f"$ne -> HTTP {response_status(true_ex)}",
                    f"$in[] -> HTTP {response_status(false_ex)}",
                    f"benign control -> HTTP {response_status(reference)}",
                ],
                [true_ex, false_ex, reference],
                baseline,
                endpoint,
                profile,
                case,
                _TRUE_OPERATOR,
            )
        ]


def _answered_like(
    answer: Exchange | None, control: Exchange, control_value: str
) -> bool:
    """``answer`` (to the always-true operator) answered like the benign control."""
    if not usable(answer) or not usable(control):
        return False
    assert answer is not None
    return same_answer(
        Sample(answer, (json.dumps(_TRUE_OPERATOR),)),
        Sample(control, (control_value,)),
    )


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
        evidence=Evidence(
            summary=summary, matched=matched, exchanges=exchanges, baseline=baseline
        ),
        method=endpoint.method,
        path=endpoint.path,
        profile=profile,
        point=case.injection,
        payload=json.dumps(payload)
        if isinstance(payload, (dict, list))
        else str(payload),
    )


__all__ = ["NosqliCheck"]
