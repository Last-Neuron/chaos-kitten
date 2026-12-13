"""Attack planning: baseline requests, injection points and payload placement.

:mod:`chaos_kitten.planning.requests` turns an :class:`~chaos_kitten.models.Endpoint`
into a valid benign :class:`~chaos_kitten.models.RequestSpec` and derives attack
requests from it without ever mutating the baseline.
"""

from __future__ import annotations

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
)

__all__ = [
    "InjectMode",
    "body_example",
    "build_baseline_request",
    "inject",
    "injection_points",
    "is_destructive",
    "to_text",
    "with_identity",
    "without_auth",
]
