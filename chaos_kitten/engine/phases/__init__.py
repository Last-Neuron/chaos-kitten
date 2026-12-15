"""The phases of a scan and their registry.

Order: ``discovery`` → ``baseline`` → ``planning`` → ``active`` → optional
``fuzz`` / ``stateful`` / ``race`` → ``triage``.

The optional phases live in ``chaos_kitten.engine.phases.{fuzz,stateful,race}``
as ``FuzzPhase`` / ``StatefulPhase`` / ``RacePhase`` classes (constructed
without arguments; see :mod:`chaos_kitten.engine.phases.base` for the
protocol). They are imported lazily: a missing module simply means the phase
is not available, and each one decides with ``enabled(config)`` whether it
runs (``scan.fuzz`` / ``scan.stateful`` / ``scan.race``).

Extra phases can be registered with :func:`register_phase` (they run after
the built-in optional phases, before triage).
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Callable
from typing import Final

from chaos_kitten.engine.phases.active import ActivePhase
from chaos_kitten.engine.phases.base import Phase, is_critical, sends_requests
from chaos_kitten.engine.phases.baseline import BaselinePhase
from chaos_kitten.engine.phases.discovery import DiscoveryPhase
from chaos_kitten.engine.phases.planning import PlanningPhase
from chaos_kitten.engine.phases.triage import TriagePhase

logger = logging.getLogger(__name__)

PhaseFactory = Callable[[], Phase]

#: Optional phases: name → (module, class name), loaded lazily.
OPTIONAL_PHASES: Final[dict[str, tuple[str, str]]] = {
    "fuzz": ("chaos_kitten.engine.phases.fuzz", "FuzzPhase"),
    "stateful": ("chaos_kitten.engine.phases.stateful", "StatefulPhase"),
    "race": ("chaos_kitten.engine.phases.race", "RacePhase"),
}

_EXTRA: dict[str, PhaseFactory] = {}


def register_phase(name: str, factory: PhaseFactory) -> None:
    """Register an extra phase (runs after the optional ones, before triage).

    Registering the same name again replaces the factory.
    """
    if (
        not name
        or name in OPTIONAL_PHASES
        or name in {"discovery", "baseline", "planning", "active", "triage"}
    ):
        raise ValueError(f"cannot register a phase named {name!r}")
    _EXTRA[name] = factory


def unregister_phase(name: str) -> None:
    """Remove a phase added with :func:`register_phase` (no error if absent)."""
    _EXTRA.pop(name, None)


def load_optional_phase(name: str) -> Phase | None:
    """Instantiate optional phase ``name``, or ``None`` if it is not installed."""
    module_name, class_name = OPTIONAL_PHASES[name]
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name != module_name:
            raise  # the phase exists but one of its own imports is missing
        logger.debug("optional phase %s is not available", name)
        return None
    factory = getattr(module, class_name, None)
    if factory is None:
        logger.warning(
            "%s has no %s class; phase %s skipped", module_name, class_name, name
        )
        return None
    phase: Phase = factory()
    return phase


def optional_phases() -> list[Phase]:
    """The available optional phases (fuzz, stateful, race), then registered extras."""
    phases: list[Phase] = []
    for name in OPTIONAL_PHASES:
        phase = load_optional_phase(name)
        if phase is not None:
            phases.append(phase)
    phases.extend(factory() for factory in _EXTRA.values())
    return phases


def default_phases() -> list[Phase]:
    """A fresh list of every phase of a scan, in execution order."""
    return [
        DiscoveryPhase(),
        BaselinePhase(),
        PlanningPhase(),
        ActivePhase(),
        *optional_phases(),
        TriagePhase(),
    ]


__all__ = [
    "OPTIONAL_PHASES",
    "ActivePhase",
    "BaselinePhase",
    "DiscoveryPhase",
    "Phase",
    "PhaseFactory",
    "PlanningPhase",
    "TriagePhase",
    "default_phases",
    "is_critical",
    "load_optional_phase",
    "optional_phases",
    "register_phase",
    "sends_requests",
    "unregister_phase",
]
