"""The detection registry: the single lookup from a profile's ``check`` id to a
check implementation.

Two kinds of ids exist:

* **per-case checks** — injection-scoped and endpoint-scoped active checks, plus
  the passive checks. These are what :func:`active_checks` / :func:`passive_checks`
  return and what the planner dispatches to.
* **phase checks** — :data:`PHASE_CHECK_IDS` (``race``, ``fuzz``) are executed by
  dedicated engine *phases*, not per attack case. The planner must skip them
  (use :func:`is_phase_check`); asking :func:`get_active_check` for one raises a
  clear :class:`ProfileError`.

Every ``check`` id referenced by a built-in profile is resolvable here (either as
an active check or as a known phase check), so :data:`chaos_kitten.profiles.VALID_CHECKS`
and this registry stay in lock-step.
"""

from __future__ import annotations

from typing import Literal

from chaos_kitten.detection import active, passive
from chaos_kitten.detection.base import ActiveCheck, PassiveCheck
from chaos_kitten.exceptions import ProfileError

#: Check ids executed by engine *phases*, not as per-attack-case checks.
PHASE_CHECK_IDS: frozenset[str] = frozenset({"race", "fuzz"})

#: Injection-scoped active checks (one injection point per case).
_INJECTION_CHECKS: tuple[type[ActiveCheck], ...] = (
    active.SqliCheck,
    active.NosqliCheck,
    active.XssCheck,
    active.SstiCheck,
    active.CommandInjectionCheck,
    active.PathTraversalCheck,
    active.XxeCheck,
    active.OpenRedirectCheck,
    active.SsrfCheck,
    active.PromptInjectionCheck,
    active.GenericCheck,
)

#: Endpoint-scoped active checks (one endpoint per case, ``injection is None``).
_ENDPOINT_CHECKS: tuple[type[ActiveCheck], ...] = (
    active.AuthMissingCheck,
    active.BolaCheck,
    active.BflaCheck,
    active.MassAssignmentCheck,
    active.CorsCheck,
    active.HttpMethodsCheck,
    active.RateLimitCheck,
    active.JwtCheck,
    active.McpAuthMissingCheck,
)

_PASSIVE_CHECKS: tuple[type[PassiveCheck], ...] = (
    passive.SecurityHeadersCheck,
    passive.VerboseErrorsCheck,
    passive.SecretsCheck,
    passive.SensitiveDataCheck,
    passive.BannerCheck,
    passive.InsecureCookiesCheck,
    passive.McpToolPoisoningCheck,
    passive.McpDangerousCapabilityCheck,
    passive.McpToolChangeCheck,
)


def _build_active() -> dict[str, ActiveCheck]:
    registry: dict[str, ActiveCheck] = {}
    for cls in (*_INJECTION_CHECKS, *_ENDPOINT_CHECKS):
        instance = cls()
        if instance.id in registry:  # pragma: no cover - guards a programming error
            raise ProfileError(f"duplicate active check id {instance.id!r}")
        registry[instance.id] = instance
    return registry


_ACTIVE: dict[str, ActiveCheck] = _build_active()
_PASSIVE: list[PassiveCheck] = [cls() for cls in _PASSIVE_CHECKS]
_SCOPES: dict[str, Literal["injection", "endpoint", "phase"]] = {
    **{c.id: "injection" for c in (cls() for cls in _INJECTION_CHECKS)},
    **{c.id: "endpoint" for c in (cls() for cls in _ENDPOINT_CHECKS)},
    **dict.fromkeys(PHASE_CHECK_IDS, "phase"),
}


def active_checks() -> dict[str, ActiveCheck]:
    """All injection- and endpoint-scoped active checks, keyed by id (a copy)."""
    return dict(_ACTIVE)


def passive_checks() -> list[PassiveCheck]:
    """All passive checks (a copy of the list)."""
    return list(_PASSIVE)


def get_active_check(check_id: str) -> ActiveCheck:
    """Return the active check named ``check_id``.

    Raises:
        ProfileError: if ``check_id`` is a phase check (``race``/``fuzz``) — those
            are run by engine phases, not per case — or is unknown.
    """
    if check_id in PHASE_CHECK_IDS:
        raise ProfileError(
            f"check {check_id!r} is executed by an engine phase, not as an attack case",
            hint="Do not dispatch phase checks per case; run the corresponding phase.",
        )
    try:
        return _ACTIVE[check_id]
    except KeyError as exc:
        raise ProfileError(
            f"unknown active check {check_id!r}",
            hint=f"known checks: {', '.join(sorted(_ACTIVE))}",
        ) from exc


def is_phase_check(check_id: str) -> bool:
    """Whether ``check_id`` is executed by an engine phase (``race``/``fuzz``)."""
    return check_id in PHASE_CHECK_IDS


def check_scope(check_id: str) -> Literal["injection", "endpoint", "phase"]:
    """The scope of a check id: ``"injection"``, ``"endpoint"`` or ``"phase"``.

    ``generic`` resolves to ``"injection"``. Raises :class:`ProfileError` for an
    unknown id.
    """
    try:
        return _SCOPES[check_id]
    except KeyError as exc:
        raise ProfileError(f"unknown check {check_id!r}") from exc


__all__ = [
    "PHASE_CHECK_IDS",
    "active_checks",
    "check_scope",
    "get_active_check",
    "is_phase_check",
    "passive_checks",
]
