"""SQL injection check: error-based, boolean-based and (high intensity) time-based.

Every technique is baseline-aware so a benign endpoint — including one that
always errors or always mentions a database — is never flagged:

* **error-based** — a database error signature (from :mod:`.signatures`) present
  in the attack response and **absent from the benign baseline** → firm.
* **boolean-based** — a true/false payload pair produces a stable, reproducible
  behavioural differential against a stable baseline → firm. A status code
  alone is never enough; the baseline must be stable.
* **time-based** — only at ``intensity=high``: a ``SLEEP(n)``/``WAITFOR`` payload
  reproduces an ``n``-second delay twice while a zero-delay control does not.

The check stops at the first confirmed technique (early exit).
"""

from __future__ import annotations

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    make_finding,
    payload_text,
    response_status,
    response_text,
    similarity,
)
from chaos_kitten.detection.signatures import find_sql_errors
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

#: True/false payload pairs. Commented variants come first so an ``AND password``
#: style query can still be short-circuited for the boolean/auth-bypass oracle.
_BOOLEAN_PAIRS: tuple[tuple[str, str], ...] = (
    ("' OR '1'='1'-- -", "' OR '1'='2'-- -"),
    ("' OR 1=1-- -", "' OR 1=2-- -"),
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
)
_TIME_TEMPLATES: tuple[str, ...] = (
    "' OR SLEEP({n})-- -",
    "' OR pg_sleep({n})-- -",
    "';WAITFOR DELAY '0:0:{n}'-- -",
)
_TIME_SECONDS = 5


def _is_time_payload(value: str) -> bool:
    low = value.lower()
    return "sleep(" in low or "waitfor" in low or "pg_sleep" in low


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
        base_sql = find_sql_errors(response_text(baseline))
        base_labels = {h.label for h in base_sql}

        error = await self._error_based(case, endpoint, profile, ctx, base_labels, baseline)
        if error is not None:
            return [error]

        boolean = await self._boolean_based(case, endpoint, profile, ctx, baseline)
        if boolean is not None:
            return [boolean]

        if ctx.intensity == "high":
            timed = await self._time_based(case, endpoint, profile, ctx, baseline)
            if timed is not None:
                return [timed]
        return []

    async def _error_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        base_labels: set[str],
        baseline: Exchange | None,
    ) -> Finding | None:
        assert case.injection is not None
        payloads = [
            payload_text(p.value)
            for p in profile.payloads
            if not _is_time_payload(payload_text(p.value))
        ]
        if not payloads:
            payloads = ["'", '"', "')", "';"]
        for value in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, case.injection, value))
            if attack.response is None:
                continue
            hits = [h for h in find_sql_errors(attack.response.body) if h.label not in base_labels]
            if hits:
                engine = hits[0].label
                return make_finding(
                    rule_id="sqli.error",
                    title=f"Error-based SQL injection ({engine})",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"A {engine} database error was triggered by injecting {value!r} into "
                        f"{case.injection.display_name!r}; the same error is absent from the "
                        "benign baseline, so user input reaches the SQL query unparameterised."
                    ),
                    evidence=Evidence(
                        summary=f"{engine} error after injecting {value!r} (absent from baseline).",
                        matched=[h.matched for h in hits],
                        exchanges=[attack],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=case.injection,
                    payload=value,
                )
        return None

    async def _boolean_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange | None,
    ) -> Finding | None:
        assert case.injection is not None
        if baseline is None or baseline.response is None:
            return None
        # Confirm the baseline is stable before trusting a differential.
        recheck = await ctx.send(case.base_request)
        if not _stable(baseline, recheck):
            return None
        base_body = response_text(baseline)
        for true_val, false_val in _BOOLEAN_PAIRS[: max(1, ctx.max_payloads() // 2)]:
            true_ex = await ctx.send(inject(case.base_request, case.injection, true_val))
            false_ex = await ctx.send(inject(case.base_request, case.injection, false_val))
            if _boolean_confirmed(true_ex, false_ex, base_body):
                return make_finding(
                    rule_id="sqli.boolean",
                    title="Boolean-based SQL injection",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"Injecting a SQL-true condition ({true_val!r}) and a SQL-false condition "
                        f"({false_val!r}) into {case.injection.display_name!r} produces a stable, "
                        "reproducible behavioural difference, indicating the value is evaluated as "
                        "part of a SQL statement."
                    ),
                    evidence=Evidence(
                        summary="Stable true/false differential against a stable baseline.",
                        matched=[
                            f"true -> HTTP {response_status(true_ex)}",
                            f"false -> HTTP {response_status(false_ex)}",
                        ],
                        exchanges=[true_ex, false_ex],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=case.injection,
                    payload=true_val,
                )
        return None

    async def _time_based(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange | None,
    ) -> Finding | None:
        assert case.injection is not None
        for template in _TIME_TEMPLATES:
            delays: list[float] = []
            ok = True
            for _ in range(2):
                spec = inject(case.base_request, case.injection, template.format(n=_TIME_SECONDS))
                spec = spec.model_copy(update={"retry": False})
                ex = await ctx.send(spec)
                if ex.response is None:
                    ok = False
                    break
                delays.append(ex.response.elapsed_ms)
            if not ok or not delays:
                continue
            control = inject(case.base_request, case.injection, template.format(n=0))
            control_ex = await ctx.send(control.model_copy(update={"retry": False}))
            control_ms = control_ex.response.elapsed_ms if control_ex.response else 0.0
            if all(d - control_ms >= _TIME_SECONDS * 1000 * 0.8 for d in delays):
                return make_finding(
                    rule_id="sqli.time",
                    title="Time-based blind SQL injection",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"A {_TIME_SECONDS}s delay payload reproducibly slowed the response while a "
                        "zero-delay control did not, indicating blind SQL injection."
                    ),
                    evidence=Evidence(
                        summary=f"Reproduced {_TIME_SECONDS}s delay vs a zero-delay control.",
                        matched=[f"delays={[round(d) for d in delays]}ms control={round(control_ms)}ms"],
                        exchanges=[control_ex],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=case.injection,
                    payload=template.format(n=_TIME_SECONDS),
                )
        return None


def _stable(a: Exchange, b: Exchange) -> bool:
    if a.response is None or b.response is None:
        return False
    if a.response.status != b.response.status:
        return False
    return similarity(a.response.body, b.response.body) >= 0.95


def _boolean_confirmed(true_ex: Exchange, false_ex: Exchange, base_body: str) -> bool:
    ts, fs = response_status(true_ex), response_status(false_ex)
    if ts is None or fs is None:
        return False
    t_body, f_body = response_text(true_ex), response_text(false_ex)
    tf = similarity(t_body, f_body)
    true_ok = 200 <= ts < 300
    false_ok = 200 <= fs < 300
    # Clear status-class differential (e.g. auth bypass: 200 vs 401), with bodies
    # that actually differ.
    if (ts // 100) != (fs // 100) and (true_ok or not false_ok):
        return tf < 0.98
    # Both succeed but the true branch looks like the baseline and differs from
    # the false branch (classic record-present vs record-absent).
    if true_ok and false_ok:
        return tf < 0.9 and similarity(t_body, base_body) >= 0.95
    return False


__all__ = ["SqliCheck"]
