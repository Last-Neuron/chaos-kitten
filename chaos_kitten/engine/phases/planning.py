"""Planning: (optional) LLM goal focus, then the rule-based attack plan.

With ``scan.goal`` and an LLM assistant, the assistant ranks the endpoints
relevant to the goal; those are attacked first (focus never *removes*
endpoints, so coverage does not depend on the model). The plan itself is
deterministic (:func:`chaos_kitten.planning.planner.build_plan`).
"""

from __future__ import annotations

import asyncio
import logging

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.planning.planner import build_plan

logger = logging.getLogger(__name__)


class PlanningPhase:
    """Turn the surface and the profiles into ``ctx.cases``."""

    name = "planning"
    critical = True
    sends_requests = False

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        surface = ctx.require_surface()
        ctx.focus = await self._focus(ctx)
        plan = await asyncio.to_thread(
            build_plan,
            surface,
            ctx.profiles,
            ctx.config,
            focus=ctx.focus,
            base_requests=ctx.base_requests,
        )
        ctx.cases = plan.cases
        for message in plan.warnings:
            ctx.warn(f"planner: {message}")
        for key, reason in plan.skipped.items():
            ctx.skipped.setdefault(key, reason)
            record = ctx.coverage.get(key)
            if record is not None and record.skipped_reason is None:
                record.skipped_reason = reason
        for key, count in plan.cases_per_endpoint().items():
            record = ctx.coverage.get(key)
            if record is not None:
                record.attack_cases = count
        ctx.log(
            "info",
            f"planned {len(plan.cases)} attack case(s) over {len(plan.endpoints)} endpoint(s) "
            f"with {len(ctx.profiles)} profile(s)",
        )
        ctx.progress(self.name, 1, 1, force=True)

    async def _focus(self, ctx: EngineContext) -> list[str]:
        goal = (ctx.config.scan.goal or "").strip()
        if ctx.llm is None or not goal:
            return []
        surface = ctx.require_surface()
        try:
            keys = await asyncio.wait_for(
                ctx.llm.focus_endpoints(goal, surface),
                timeout=ctx.config.llm.timeout + 5,
            )
        except asyncio.TimeoutError:
            ctx.warn("the LLM did not answer in time; the goal is ignored")
            return []
        except Exception as exc:  # the assistant must not break the scan
            ctx.warn(f"the LLM could not focus the scan: {type(exc).__name__}: {exc}")
            return []
        known = {e.key for e in ctx.endpoints}
        focus: list[str] = []
        for key in keys:
            if key in known and key not in focus:
                focus.append(key)
        if focus and len(focus) < len(known):
            shown = ", ".join(focus[:5]) + (" …" if len(focus) > 5 else "")
            ctx.log(
                "info", f"goal focus: testing {len(focus)} endpoint(s) first: {shown}"
            )
        return focus


__all__ = ["PlanningPhase"]
