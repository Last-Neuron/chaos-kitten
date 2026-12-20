"""LLM triage: let the assistant review findings, within the LLM call budget.

The assistant may rewrite the description / remediation and *lower*
confidence or severity; the engine enforces that it never raises either,
never changes what the finding is about (rule, endpoint, parameter) and never
drops evidence. Findings are reviewed most severe first; the phase stops when
``llm.max_calls`` is used up.
"""

from __future__ import annotations

import asyncio
import logging

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.models.finding import Finding
from chaos_kitten.reporting.summary import sort_findings

logger = logging.getLogger(__name__)


def apply_triage(original: Finding, reviewed: Finding) -> Finding:
    """Merge the assistant's review into ``original`` within the allowed limits."""
    update: dict[str, object] = {}
    if isinstance(reviewed.title, str) and reviewed.title.strip():
        update["title"] = reviewed.title
    if isinstance(reviewed.description, str) and reviewed.description.strip():
        update["description"] = reviewed.description
    if isinstance(reviewed.remediation, str) and reviewed.remediation.strip():
        update["remediation"] = reviewed.remediation
    if reviewed.severity.rank < original.severity.rank:
        update["severity"] = reviewed.severity
    if reviewed.confidence.rank < original.confidence.rank:
        update["confidence"] = reviewed.confidence
    update["tags"] = list(dict.fromkeys([*original.tags, *reviewed.tags]))
    update["references"] = list(
        dict.fromkeys([*original.references, *reviewed.references])
    )
    return original.model_copy(update=update)


class TriagePhase:
    """Review findings with the LLM assistant (no requests are sent)."""

    name = "triage"
    critical = False
    sends_requests = False

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return config.llm.triage_findings

    async def run(self, ctx: EngineContext) -> None:
        llm = ctx.llm
        if llm is None:
            return
        threshold = ctx.min_confidence.rank
        candidates = [
            f
            for f in sort_findings(ctx.findings.values())
            if f.confidence.rank >= threshold
        ]
        total = len(candidates)
        reviewed = 0
        for index, finding in enumerate(candidates, start=1):
            if ctx.cancelled:
                return
            if llm.calls_made >= ctx.config.llm.max_calls:
                ctx.log(
                    "info",
                    f"LLM budget used up: {total - reviewed} finding(s) not triaged",
                )
                break
            try:
                result = await asyncio.wait_for(
                    llm.triage(finding), timeout=ctx.config.llm.timeout + 5
                )
            except asyncio.TimeoutError:
                logger.info("triage of %s timed out", finding.id)
                continue
            except Exception as exc:  # the assistant must not break the scan
                logger.debug("triage of %s failed: %s", finding.id, exc)
                continue
            if isinstance(result, Finding):
                await ctx.replace_finding(apply_triage(finding, result))
                reviewed += 1
            ctx.progress(self.name, index, total)
        ctx.progress(self.name, reviewed, total, force=True)


__all__ = ["TriagePhase", "apply_triage"]
