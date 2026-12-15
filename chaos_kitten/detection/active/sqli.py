"""SQL injection check: error-based, boolean-based and (high intensity) time-based.

Every technique is baseline-aware so a benign endpoint — including one that
always errors, leaks driver messages for constraint violations, or is
rate-limited — is never flagged:

* **error-based** — a *parser-level* SQL error (syntax error, unterminated
  quote, unknown column; :func:`~chaos_kitten.detection.signatures.find_sql_syntax_errors`)
  is present in the attack response, **absent from the benign baseline**,
  **absent from a benign control** (the same field changed to a harmless
  value) and **reproduced** by re-sending the payload → firm. Constraint and
  type errors that bound parameters raise (``UNIQUE constraint failed``,
  ``Incorrect integer value``) never count.
* **boolean-based** — context-preserving probes: ``AND`` true/false suffixes
  *appended* to the original value (numeric ``2 AND 1=1`` and quoted
  ``mouse' AND '1'='1``), where the true branch must answer like the baseline
  and the false branch differently; and ``OR`` tautologies *replacing* the
  value (auth bypass), where the false branch must answer like a benign
  non-matching control and the true branch must succeed differently. The pair
  must reproduce over interleaved rounds against a stable reference, and
  quota / gateway / auth-failure answers (429, 502-504, 401 …) are never
  read as the false branch (:mod:`.differential`) → firm. Skipped when the
  error phase showed the input to be inert: every error payload — they
  include replace-mode tautologies and contradictions — was answered like the
  baseline (same status, same body with reflections removed), so no appended
  condition can produce a differential.
* **time-based** — only at ``intensity=high``: an appended ``AND SLEEP(n)`` /
  ``pg_sleep`` / ``WAITFOR`` probe reproduces an ``n``-second delay twice while
  a zero-delay control does not → firm.

The check stops at the first confirmed technique (early exit). No payload
writes, deletes or stacks a data-modifying statement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final, Literal

from chaos_kitten.detection.active.differential import (
    Outcome,
    Sample,
    confirm_differential,
    same_answer,
    stable_reference,
    usable,
)
from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    effective_text,
    make_finding,
    payload_text,
    response_status,
)
from chaos_kitten.detection.signatures import SignatureHit, find_sql_syntax_errors
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, stable_id
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject, point_value

InjectMode = Literal["append", "replace"]


@dataclass(frozen=True)
class _BooleanProbe:
    """A true/false pair and how it is placed and judged."""

    true: str
    false: str
    mode: InjectMode
    #: ``and``: true ≈ baseline, false differs. ``or``: false ≈ benign
    #: control, true succeeds differently.
    kind: Literal["and", "or"]


_AND_NUMERIC = _BooleanProbe(" AND 1=1", " AND 1=2", "append", "and")
_AND_QUOTED = _BooleanProbe("' AND '1'='1", "' AND '1'='2", "append", "and")
_AND_DOUBLE_QUOTED = _BooleanProbe('" AND "1"="1', '" AND "1"="2', "append", "and")
_OR_QUOTED = _BooleanProbe("' OR '1'='1'-- -", "' OR '1'='2'-- -", "replace", "or")
_OR_NUMERIC = _BooleanProbe("' OR 1=1-- -", "' OR 1=2-- -", "replace", "or")

#: Probe order per injection-point type: the context-matching AND pair first.
_NUMERIC_PROBES: Final = (
    _AND_NUMERIC,
    _AND_QUOTED,
    _OR_QUOTED,
    _OR_NUMERIC,
    _AND_DOUBLE_QUOTED,
)
_STRING_PROBES: Final = (
    _AND_QUOTED,
    _OR_QUOTED,
    _AND_NUMERIC,
    _OR_NUMERIC,
    _AND_DOUBLE_QUOTED,
)

#: Time-based probes, appended to the original value. ``AND`` (not ``OR``) so
#: the delay applies to the matching row(s) only, never once per table row.
_TIME_NUMERIC: Final[tuple[str, ...]] = (
    " AND SLEEP({n})",
    " AND 1=(SELECT 1 FROM pg_sleep({n}))",
    "; WAITFOR DELAY '0:0:{n}'-- -",
)
_TIME_QUOTED: Final[tuple[str, ...]] = (
    "' AND SLEEP({n})-- -",
    "' AND 1=(SELECT 1 FROM pg_sleep({n}))-- -",
    "'; WAITFOR DELAY '0:0:{n}'-- -",
)
_TIME_SECONDS: Final = 5
_ROUNDS_TEXT: Final = "interleaved, twice"

_DEFAULT_ERROR_PAYLOADS: Final[tuple[str, ...]] = ("'", '"', "')", "';")


def _is_time_payload(value: str) -> bool:
    low = value.lower()
    return "sleep(" in low or "waitfor" in low or "pg_sleep" in low


def _is_numeric(point: InjectionPoint) -> bool:
    return point.json_type in ("integer", "number")


def _control_value(case: AttackCase, point: InjectionPoint) -> str:
    """A harmless, (almost certainly) non-matching value of the point's type.

    It is a valid SQL literal in the point's context (digits for numeric
    points, alphanumerics for strings), so it changes the field without
    changing the statement's syntax.
    """
    if _is_numeric(point):
        return "0"
    return "ck" + stable_id(case.id, "sqli-control", length=10)


#: Error-phase answers needed before the input may be judged inert.
_MIN_INERT_ANSWERS: Final = 3


@dataclass
class _ErrorProbe:
    """What the error-based phase learnt, reused by the boolean phase."""

    answers: list[Sample] = field(default_factory=list)
    control: tuple[RequestSpec, Exchange] | None = None

    def inert(self, baseline: Exchange | None, original: str | None) -> bool:
        """Every error payload was answered like the baseline (reflections ignored).

        Each answer has its payload's reflections removed and the baseline its
        ``original`` value's, so an endpoint that merely echoes the input is
        still inert. Needs a usable baseline and at least
        :data:`_MIN_INERT_ANSWERS` usable answers; any failed, throttled or
        different answer means no.
        """
        if not usable(baseline) or len(self.answers) < _MIN_INERT_ANSWERS:
            return False
        assert baseline is not None
        reference = Sample(baseline, (original,) if original else ())
        return all(
            usable(a.exchange) and same_answer(a, reference) for a in self.answers
        )


class SqliCheck(ActiveCheck):
    id = "sqli"
    name = "SQL Injection"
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
        probe = _ErrorProbe()

        error = await self._error_based(case, endpoint, profile, ctx, baseline, probe)
        if error is not None:
            return [error]

        # The error payloads include replace-mode tautologies and contradictions
        # (' OR '1'='1, ' AND '1'='2, 1 OR 1=1 ...). When every one of them was
        # answered exactly like the baseline, the value demonstrably does not
        # influence the answer, and the boolean probes (the same conditions,
        # appended) cannot produce a differential either.
        if not probe.inert(baseline, point_value(case.base_request, point)):
            boolean = await self._boolean_based(
                case, endpoint, profile, ctx, baseline, probe.control
            )
            if boolean is not None:
                return [boolean]

        if ctx.intensity == "high":
            timed = await self._time_based(case, endpoint, profile, ctx, baseline)
            if timed is not None:
                return [timed]
        return []

    # ------------------------------------------------------------ error-based

    async def _error_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange | None,
        probe: _ErrorProbe,
    ) -> Finding | None:
        point = case.injection
        assert point is not None
        base_labels = {
            h.label for h in find_sql_syntax_errors(effective_text(baseline))
        }
        payloads = [
            payload_text(p.value)
            for p in profile.payloads
            if not _is_time_payload(payload_text(p.value))
        ] or list(_DEFAULT_ERROR_PAYLOADS)
        control_labels: set[str] | None = None
        control_ex: Exchange | None = None
        for value in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, value))
            probe.answers.append(Sample(attack, (value,)))
            hits = _new_syntax_hits(attack, base_labels)
            if not hits:
                continue
            # A benign control that changes the same field must not raise the
            # same error: otherwise the request shape (a replayed unique field,
            # a broken query on every change) is the cause, not the payload.
            if control_labels is None:
                control_spec = inject(
                    case.base_request, point, _control_value(case, point)
                )
                control_ex = await ctx.send(control_spec)
                probe.control = (control_spec, control_ex)
                if control_ex.response is None:
                    return None  # cannot tell the payload from the request shape
                control_labels = {
                    h.label for h in find_sql_syntax_errors(effective_text(control_ex))
                }
            hits = [h for h in hits if h.label not in control_labels]
            if not hits:
                continue
            # Reproduce, so a one-off error does not become a finding.
            again = await ctx.send(inject(case.base_request, point, value))
            again_labels = {h.label for h in _new_syntax_hits(again, base_labels)}
            hits = [h for h in hits if h.label in again_labels]
            if not hits:
                continue
            engine = hits[0].label
            exchanges = [attack] + ([control_ex] if control_ex is not None else [])
            return make_finding(
                rule_id="sqli.error",
                title=f"Error-based SQL injection ({engine})",
                severity=profile.severity,
                confidence=Confidence.FIRM,
                description=(
                    f"Injecting {value!r} into {point.display_name!r} reproducibly triggers a "
                    f"{engine} SQL syntax error that neither the benign baseline nor a benign "
                    "control value produces, so user input becomes part of the SQL statement "
                    "text (it is not passed as a bound parameter)."
                ),
                evidence=Evidence(
                    summary=(
                        f"{engine} syntax error after injecting {value!r} "
                        "(reproduced; absent from baseline and control)."
                    ),
                    matched=[h.matched for h in hits],
                    exchanges=exchanges,
                    baseline=baseline,
                ),
                method=endpoint.method,
                path=endpoint.path,
                profile=profile,
                point=point,
                payload=value,
            )
        return None

    # ---------------------------------------------------------- boolean-based

    async def _boolean_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange | None,
        control: tuple[RequestSpec, Exchange] | None = None,
    ) -> Finding | None:
        point = case.injection
        assert point is not None
        if baseline is None or not usable(baseline):
            return None
        # The baseline must answer the same twice before any differential is trusted.
        recheck = await ctx.send(case.base_request)
        if not stable_reference(baseline, recheck):
            return None
        probes = _NUMERIC_PROBES if _is_numeric(point) else _STRING_PROBES
        budget = max(2, ctx.max_payloads() // 2)
        if control is not None and not usable(control[1]):
            control = None  # the error phase's control is reused only if usable
        for probe in probes[:budget]:
            true_spec = inject(case.base_request, point, probe.true, mode=probe.mode)
            false_spec = inject(case.base_request, point, probe.false, mode=probe.mode)
            if probe.kind == "and":
                result = await confirm_differential(
                    ctx,
                    mode="true_matches_reference",
                    reference=baseline,
                    reference_spec=case.base_request,
                    true_spec=true_spec,
                    false_spec=false_spec,
                    true_strip=(probe.true,),
                    false_strip=(probe.false,),
                )
            else:
                if control is None:
                    control_spec = inject(
                        case.base_request, point, _control_value(case, point)
                    )
                    control = (control_spec, await ctx.send(control_spec))
                control_spec, control_ex = control
                control_value = _control_value(case, point)
                result = await confirm_differential(
                    ctx,
                    mode="false_matches_reference",
                    reference=control_ex,
                    reference_spec=control_spec,
                    true_spec=true_spec,
                    false_spec=false_spec,
                    true_strip=(probe.true,),
                    false_strip=(probe.false,),
                    reference_strip=(control_value,),
                )
            if result.outcome is Outcome.INCONCLUSIVE:
                # Throttled, failing or blocking: further probes would only
                # add noise (and load) — stop here without a verdict.
                return None
            if result.outcome is not Outcome.CONFIRMED:
                continue
            true_ex, false_ex = result.exchanges[0], result.exchanges[1]
            reference_label = "baseline" if probe.kind == "and" else "benign control"
            return make_finding(
                rule_id="sqli.boolean",
                title="Boolean-based SQL injection",
                severity=profile.severity,
                confidence=Confidence.FIRM,
                description=(
                    f"A SQL-true condition ({probe.true!r}) and a SQL-false condition "
                    f"({probe.false!r}) {'appended to' if probe.mode == 'append' else 'injected into'} "
                    f"{point.display_name!r} produce a reproducible behavioural difference "
                    f"against a stable {reference_label}, so the value is evaluated as part of "
                    "a SQL statement."
                ),
                evidence=Evidence(
                    summary=(
                        f"Reproducible true/false differential ({_ROUNDS_TEXT}) against a stable "
                        f"{reference_label}."
                    ),
                    matched=[
                        f"true -> HTTP {response_status(true_ex)}",
                        f"false -> HTTP {response_status(false_ex)}",
                        f"{reference_label} -> HTTP {response_status(result.exchanges[2])}",
                    ],
                    exchanges=result.exchanges[:3],
                    baseline=baseline,
                ),
                method=endpoint.method,
                path=endpoint.path,
                profile=profile,
                point=point,
                payload=probe.true,
            )
        return None

    # ------------------------------------------------------------- time-based

    async def _time_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange | None,
    ) -> Finding | None:
        point = case.injection
        assert point is not None
        if _is_numeric(point):
            templates = _TIME_NUMERIC + _TIME_QUOTED
        else:
            templates = _TIME_QUOTED + _TIME_NUMERIC
        threshold_ms = _TIME_SECONDS * 1000 * 0.8

        def spec_for(template: str, seconds: int) -> RequestSpec:
            spec = inject(
                case.base_request, point, template.format(n=seconds), mode="append"
            )
            return spec.model_copy(update={"retry": False})

        for template in templates:
            first = await ctx.send(spec_for(template, _TIME_SECONDS))
            if (
                not usable(first)
                or first.response is None
                or first.response.elapsed_ms < threshold_ms
            ):
                continue  # not delayed: cheapest possible negative
            control_ex = await ctx.send(spec_for(template, 0))
            second = await ctx.send(spec_for(template, _TIME_SECONDS))
            if not usable(control_ex) or not usable(second):
                continue
            assert control_ex.response is not None and second.response is not None
            control_ms = control_ex.response.elapsed_ms
            delays = [first.response.elapsed_ms, second.response.elapsed_ms]
            if all(d - control_ms >= threshold_ms for d in delays):
                payload = template.format(n=_TIME_SECONDS)
                return make_finding(
                    rule_id="sqli.time",
                    title="Time-based blind SQL injection",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"Appending a {_TIME_SECONDS}s delay ({payload!r}) to "
                        f"{point.display_name!r} reproducibly slowed the response while a "
                        "zero-delay control did not, indicating blind SQL injection."
                    ),
                    evidence=Evidence(
                        summary=f"Reproduced {_TIME_SECONDS}s delay vs a zero-delay control.",
                        matched=[
                            f"delays={[round(d) for d in delays]}ms control={round(control_ms)}ms"
                        ],
                        exchanges=[first, control_ex],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=point,
                    payload=payload,
                )
        return None


def _new_syntax_hits(exchange: Exchange, base_labels: set[str]) -> list[SignatureHit]:
    """Parser-level SQL errors in ``exchange`` that the baseline does not show."""
    if exchange.response is None:
        return []
    return [
        h
        for h in find_sql_syntax_errors(effective_text(exchange))
        if h.label not in base_labels
    ]


__all__ = ["SqliCheck"]
