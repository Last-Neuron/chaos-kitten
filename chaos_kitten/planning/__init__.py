"""Attack planning: baseline requests, injection points and payload placement.

:mod:`chaos_kitten.planning.requests` turns an :class:`~chaos_kitten.models.Endpoint`
into a valid benign :class:`~chaos_kitten.models.RequestSpec` and derives attack
requests from it without ever mutating the baseline.
:mod:`chaos_kitten.planning.planner` combines those with the attack profiles
into a deterministic, ordered list of :class:`~chaos_kitten.models.AttackCase`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from chaos_kitten.planning.requests import (
    InjectMode,
    body_example,
    build_baseline_request,
    inject,
    injection_points,
    is_destructive,
    to_text,
    with_identity,
    without_auth,
    writes_existing_object,
)

if TYPE_CHECKING:
    from chaos_kitten.planning.planner import (
        Plan,
        build_plan,
        endpoint_matches,
        endpoint_skip_reason,
        matches_endpoint_pattern,
        plan,
        point_matches,
        select_endpoints,
    )

# The planner depends on the detection registry, which itself imports
# ``planning.requests``: load it lazily to keep the import graph acyclic.
_PLANNER_EXPORTS = frozenset(
    {
        "Plan",
        "build_plan",
        "endpoint_matches",
        "endpoint_skip_reason",
        "matches_endpoint_pattern",
        "plan",
        "point_matches",
        "select_endpoints",
    }
)


def __getattr__(name: str) -> Any:
    if name in _PLANNER_EXPORTS:
        from chaos_kitten.planning import planner

        return getattr(planner, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "InjectMode",
    "Plan",
    "body_example",
    "build_baseline_request",
    "build_plan",
    "endpoint_matches",
    "endpoint_skip_reason",
    "inject",
    "injection_points",
    "is_destructive",
    "matches_endpoint_pattern",
    "plan",
    "point_matches",
    "select_endpoints",
    "to_text",
    "with_identity",
    "without_auth",
    "writes_existing_object",
]
