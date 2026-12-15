"""The engine phase protocol.

A scan is a sequence of phases (:mod:`chaos_kitten.engine.phases`). Each phase
is a small object with a ``name``, an :meth:`Phase.enabled` predicate on the
configuration and an async :meth:`Phase.run` that reads and updates the
shared :class:`~chaos_kitten.engine.context.EngineContext`::

    class RacePhase:
        name = "race"
        sends_requests = True

        def enabled(self, config: ChaosKittenConfig) -> bool:
            return config.scan.race

        async def run(self, ctx: EngineContext) -> None:
            for profile in ctx.profiles_for("race"):
                ...
                await ctx.add_finding(finding)

Optional class attributes (read with ``getattr``):

* ``critical`` (default ``False``): an exception in a critical phase fails the
  scan (``FAILED``); in any other phase it is recorded and the scan ends
  ``INCOMPLETE``.
* ``sends_requests`` (default ``True``): phases that send requests are skipped
  once the request budget or the time limit is exhausted.

A phase signals a scan-level failure with any
:class:`~chaos_kitten.exceptions.ChaosKittenError` (its message and hint end up
in ``ScanResult.errors``), must return promptly when ``ctx.cancelled`` is set
(or simply let :class:`asyncio.CancelledError` propagate), and must send every
request through :meth:`EngineContext.send` so coverage, passive checks and the
budget stay accurate.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from chaos_kitten.config.schema import ChaosKittenConfig

if TYPE_CHECKING:
    from chaos_kitten.engine.context import EngineContext


@runtime_checkable
class Phase(Protocol):
    """One step of a scan (see the module docstring)."""

    name: str

    def enabled(self, config: ChaosKittenConfig) -> bool:
        """Whether this phase runs for ``config``."""
        ...

    async def run(self, ctx: EngineContext) -> None:
        """Do the work, updating ``ctx``."""
        ...


def is_critical(phase: Phase) -> bool:
    """Whether a failure of ``phase`` fails the whole scan."""
    return bool(getattr(phase, "critical", False))


def sends_requests(phase: Phase) -> bool:
    """Whether ``phase`` sends requests (skipped once the budget is exhausted)."""
    return bool(getattr(phase, "sends_requests", True))


__all__ = ["Phase", "is_critical", "sends_requests"]
