"""A stand-in optional phase module for the phase-registry tests."""

from __future__ import annotations

from typing import Any


class SamplePhase:
    name = "sample"
    sends_requests = False

    def enabled(self, config: Any) -> bool:
        return bool(config.scan.race)

    async def run(self, ctx: Any) -> None:
        ctx.log("info", "sample phase ran")
