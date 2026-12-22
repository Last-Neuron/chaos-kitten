"""Active testing: run every planned attack case with bounded concurrency.

Each case runs its check (:mod:`chaos_kitten.detection`) with a per-case
:class:`~chaos_kitten.engine.context.CaseContext` (requests tagged with the
case, passive checks on every response) under ``ctx.case_timeout``. With an
LLM assistant and ``llm.augment_planning``, injection cases get extra,
validated, non-destructive payloads appended while the LLM budget lasts
(a reserve is kept for triage).

The phase stops scheduling new cases when the scan is cancelled or the
request budget / time limit is exhausted (the scan then ends ``INCOMPLETE``).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.detection.registry import get_active_check
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.profile import AttackProfile, ProfilePayload
from chaos_kitten.models.scan import UntestedCheck

logger = logging.getLogger(__name__)

#: LLM calls kept for triage when both augmentation and triage are enabled.
TRIAGE_RESERVE_FRACTION: Final = 0.25
#: Error messages kept per check (the rest are counted).
MAX_ERRORS_PER_CHECK: Final = 3


class ActivePhase:
    """Run the planned attack cases."""

    name = "active"
    critical = False
    sends_requests = True

    def __init__(self) -> None:
        self._errors: dict[str, int] = {}
        self._timeouts = 0

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        self._errors = {}
        self._timeouts = 0
        cases = list(ctx.cases)

        async def one(case: AttackCase) -> None:
            await self._run_case(ctx, case)

        done = await ctx.run_bounded(self.name, cases, one)
        if done < len(cases) and not ctx.cancelled:
            reason = ctx.budget_stop_reason() or "the scan stopped early"
            ctx.mark_incomplete(f"{reason}: {len(cases) - done} attack case(s) not run")
        if self._timeouts:
            ctx.warn(
                f"{self._timeouts} attack case(s) timed out after {ctx.case_timeout:g}s "
                "and were abandoned"
            )
        for check, count in sorted(self._errors.items()):
            if count > MAX_ERRORS_PER_CHECK:
                ctx.warn(f"check {check!r} failed on {count} attack case(s) in total")

    async def _run_case(self, ctx: EngineContext, case: AttackCase) -> None:
        endpoint = ctx.endpoint(case.endpoint_key)
        profile = ctx.profile(case.profile_id)
        if endpoint is None or profile is None:
            logger.debug(
                "case %s refers to an unknown endpoint/profile; skipped", case.id
            )
            return
        try:
            check = get_active_check(case.check)
        except Exception as exc:
            self._record_error(ctx, case, exc)
            return
        profile, cap = await self._augment(ctx, case, profile)
        # MCP tool calls are sent on their identity's session by ctx.send.
        check_ctx: CheckContext = ctx.case_context(case, payload_cap=cap)
        try:
            findings = await asyncio.wait_for(
                check.run(case, endpoint, profile, check_ctx), timeout=ctx.case_timeout
            )
        except asyncio.TimeoutError:
            self._timeouts += 1
            logger.info(
                "case %s (%s on %s) timed out", case.id, case.check, case.endpoint_key
            )
            self._no_answer(ctx, case, f"it timed out after {ctx.case_timeout:g}s")
            return
        except Exception as exc:  # a buggy check must not stop the scan
            self._record_error(ctx, case, exc)
            self._no_answer(ctx, case, f"it failed ({type(exc).__name__})")
            return
        for finding in findings:
            if finding.profile_id is None:
                finding = finding.model_copy(update={"profile_id": case.profile_id})
            await ctx.add_finding(finding)

    @staticmethod
    def _no_answer(ctx: EngineContext, case: AttackCase, reason: str) -> None:
        if case.check == "bola":
            item = UntestedCheck(check=case.check, reason=reason)
            ctx.set_untested(case.endpoint_key, item)

    def _record_error(
        self, ctx: EngineContext, case: AttackCase, exc: Exception
    ) -> None:
        count = self._errors.get(case.check, 0) + 1
        self._errors[case.check] = count
        logger.debug(
            "check %s failed on %s", case.check, case.endpoint_key, exc_info=exc
        )
        if count <= MAX_ERRORS_PER_CHECK:
            ctx.warn(
                f"check {case.check!r} failed on {case.endpoint_key}: "
                f"{type(exc).__name__}: {exc}"
            )

    async def _augment(
        self, ctx: EngineContext, case: AttackCase, profile: AttackProfile
    ) -> tuple[AttackProfile, int | None]:
        """Append LLM-suggested payloads to an injection case's profile."""
        llm = ctx.llm
        config = ctx.config.llm
        if llm is None or not config.augment_planning or case.injection is None:
            return profile, None
        budget = config.max_calls
        if config.triage_findings:
            budget -= max(1, int(config.max_calls * TRIAGE_RESERVE_FRACTION))
        if llm.calls_made >= budget:
            return profile, None
        endpoint = ctx.endpoint(case.endpoint_key)
        if endpoint is None:
            return profile, None
        try:
            suggested = await asyncio.wait_for(
                llm.suggest_payloads(endpoint, profile, case.injection),
                timeout=config.timeout + 5,
            )
        except asyncio.TimeoutError:
            return profile, None
        except Exception as exc:  # the assistant must not break the scan
            logger.debug("suggest_payloads failed: %s", exc)
            return profile, None
        known = {repr(p.value) for p in profile.payloads}
        extra: list[ProfilePayload] = []
        for payload in suggested:
            if payload.destructive or repr(payload.value) in known:
                continue
            known.add(repr(payload.value))
            extra.append(
                ProfilePayload(
                    value=payload.value,
                    description=payload.description or "suggested by the LLM assistant",
                )
            )
        if not extra:
            return profile, None
        base_cap = ctx.require_check_ctx().max_payloads()
        payloads = [*profile.payloads[:base_cap], *extra]
        return profile.model_copy(update={"payloads": payloads}), len(payloads)


__all__ = ["ActivePhase"]
