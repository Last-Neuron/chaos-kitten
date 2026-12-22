"""The rule-based attack planner: (endpoints × injection points × profiles) → attack cases.

:func:`plan` is deterministic and fully offline. For every endpoint in scope it
builds the benign baseline request (:func:`~chaos_kitten.planning.requests.build_baseline_request`),
enumerates its injection points, and pairs them with every enabled profile
whose ``targets`` match:

* **endpoint selection** — ``scan.include_endpoints`` / ``scan.exclude_endpoints``
  globs (``"GET /api/*"`` matches method + path, ``"/users/*"`` the path only),
  ``safety.exclude_paths``, and destructive operations (``DELETE``,
  ``deleteX`` mutations, ``POST …/delete``) unless ``safety.destructive_mode``.
  Skipped endpoints are reported with a reason (shown in coverage).
* **target matching** — ``locations``, ``json_types`` (``number`` also accepts
  ``integer``), ``fields`` (case-insensitive globs against *normalized* names:
  ``userId`` → ``user_id``; a JSON pointer ``/user/email`` is matched as
  ``user_email`` and as its leaf ``email``; there is no substring matching, so
  ``id`` never matches ``width``), ``methods``, ``paths`` (globs),
  ``content_types`` (the endpoint must accept one of them) and
  ``requires_auth``. The check's own :meth:`ActiveCheck.applies_to` adds its
  preconditions (e.g. XXE only on XML bodies).
* **check scope** (:func:`chaos_kitten.detection.check_scope`) — injection
  checks get one case per matching injection point, endpoint checks one case
  per endpoint, and *phase* checks (``race``, ``fuzz``) never become cases:
  their engine phases read the profiles themselves. Host-wide checks
  (``cors``, ``http_methods``) are planned on a small sample of endpoints
  because their findings are host-wide anyway.
* **MCP tools** — skipped in safe mode unless provably read-only
  (:data:`SKIP_MCP_STATE`); they get injection cases on
  ``params.arguments`` leaves only, except the browser / redirect checks of
  :data:`MCP_TOOL_EXCLUDED_CHECKS`. Endpoint-scoped checks run only on the MCP
  server pseudo-operation, and only those in :data:`MCP_ENDPOINT_CHECKS`.

Case ids are stable hashes of (profile, check, endpoint, injection point), and
cases are ordered by severity (most severe first), then focus endpoints, then
spec order — so two scans of the same API plan the same work in the same order.
"""

from __future__ import annotations

import fnmatch
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import ActiveCheck
from chaos_kitten.detection.registry import check_scope, get_active_check
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.http.safety import MCP_STATE_REASON, SafetyPolicy
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.jsonpointer import split_pointer
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import HTTP_METHODS, ParamLocation, stable_id
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.profile import AttackProfile, ProfileTargets
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.requests import (
    build_baseline_request,
    injection_points,
    is_destructive,
)

logger = logging.getLogger(__name__)

#: Endpoint-scoped checks whose findings are host-wide: planned on a sample.
HOST_WIDE_CHECKS: Final = frozenset({"cors", "http_methods"})
#: Default sample size for host-wide checks (``profile.options["max_endpoints"]``).
HOST_WIDE_SAMPLE: Final = 3

#: Check ids that the ``scan.*_checks`` switches turn off.
CHECK_TOGGLES: Final[Mapping[str, str]] = {
    "auth_missing": "auth_checks",
    "jwt": "auth_checks",
    "bola": "bola_checks",
    "bfla": "bola_checks",
    "mass_assignment": "mass_assignment_checks",
    "cors": "cors_checks",
}

SKIP_DESTRUCTIVE: Final = "destructive operation skipped (enable safety.destructive_mode / --allow-destructive to test it)"
#: Why an MCP tool that is not provably read-only is not called in safe mode.
SKIP_MCP_STATE: Final = MCP_STATE_REASON
#: Endpoint-scoped checks planned on an MCP endpoint (its ``tools/list``
#: pseudo-operation). MCP tools get injection-scoped checks only.
MCP_ENDPOINT_CHECKS: Final = frozenset({"mcp_auth_missing", "cors", "http_methods"})
#: Injection checks never planned on MCP tool arguments: they need a browser
#: rendering the response as HTML (``xss``) or a ``3xx`` ``Location`` answer
#: (``open_redirect``), and a Streamable HTTP MCP endpoint answers JSON-RPC as
#: ``application/json`` or ``text/event-stream`` by protocol.
MCP_TOOL_EXCLUDED_CHECKS: Final = frozenset({"xss", "open_redirect"})


def skip_destructive_reason(endpoint: Endpoint) -> str:
    """The skip reason for a destructive ``endpoint`` (MCP tools get their own)."""
    return SKIP_MCP_STATE if endpoint.mcp is not None else SKIP_DESTRUCTIVE


def _mcp_endpoint_check_allowed(endpoint: Endpoint, check: str) -> bool:
    if endpoint.mcp is None:
        return True
    return endpoint.mcp.kind == "server" and check in MCP_ENDPOINT_CHECKS


@dataclass
class Plan:
    """The output of :func:`build_plan`.

    Attributes:
        cases: attack cases, in execution order.
        endpoints: endpoints in scope that will be tested (spec order).
        skipped: endpoint key → why it is not tested.
        base_requests: endpoint key → the baseline request every case reuses.
        warnings: problems worth showing (unknown checks, broken profiles).
    """

    cases: list[AttackCase] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    base_requests: dict[str, RequestSpec] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def cases_per_endpoint(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for case in self.cases:
            counts[case.endpoint_key] = counts.get(case.endpoint_key, 0) + 1
        return counts


# ------------------------------------------------------------------ name matching


def normalize_field_name(name: str) -> str:
    """``userId`` / ``User-ID`` / ``user.id`` → ``user_id`` (lower snake case)."""
    tokens = name_tokens(name)
    return "_".join(tokens) if tokens else name.strip().lower()


def _name_forms(name: str) -> set[str]:
    tokens = name_tokens(name)
    if not tokens:
        lowered = name.strip().lower()
        return {lowered} if lowered else set()
    return {"_".join(tokens), "".join(tokens)}


def field_name_candidates(point: InjectionPoint) -> set[str]:
    """Normalized spellings of a point's name that ``fields`` globs are matched against.

    The full name (``user_email`` and ``useremail`` for ``/user/email``) plus,
    for JSON pointers, the leaf member (``email``; array indices are skipped).
    """
    candidates = _name_forms(point.display_name)
    if point.location == ParamLocation.BODY and point.name.startswith("/"):
        try:
            tokens = [t for t in split_pointer(point.name) if not t.isdigit()]
        except ValueError:
            tokens = []
        if tokens:
            candidates |= _name_forms(tokens[-1])
    return {c for c in candidates if c}


def fields_match(point: InjectionPoint, patterns: Sequence[str]) -> bool:
    """Whether any glob in ``patterns`` matches a normalized name of ``point``."""
    if not patterns:
        return True
    candidates = field_name_candidates(point)
    for raw in patterns:
        pattern = raw.strip().lower()
        if not pattern:
            continue
        if any(fnmatch.fnmatchcase(c, pattern) for c in candidates):
            return True
    return False


def _type_matches(point_type: str, wanted: Sequence[str]) -> bool:
    if not wanted:
        return True
    have = point_type.lower()
    allowed = {w.lower() for w in wanted}
    return have in allowed or (have == "integer" and "number" in allowed)


def point_matches(targets: ProfileTargets, point: InjectionPoint) -> bool:
    """``locations``, ``json_types`` and ``fields`` filters for one injection point."""
    if targets.locations and point.location not in targets.locations:
        return False
    if not _type_matches(point.json_type, targets.json_types):
        return False
    return fields_match(point, targets.fields)


def _media(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


def endpoint_matches(targets: ProfileTargets, endpoint: Endpoint) -> bool:
    """``methods``, ``paths``, ``content_types`` and ``requires_auth`` filters."""
    if targets.methods and endpoint.method not in {m.upper() for m in targets.methods}:
        return False
    if targets.paths:
        paths = {endpoint.path.lower(), (endpoint.base_path + endpoint.path).lower()}
        if not any(
            fnmatch.fnmatchcase(p, g.lower()) for g in targets.paths for p in paths
        ):
            return False
    if (
        targets.requires_auth is not None
        and endpoint.requires_auth != targets.requires_auth
    ):
        return False
    if targets.content_types:
        body = endpoint.request_body
        if body is None:
            return False
        accepted = {
            _media(body.media_type),
            *(_media(m) for m in body.alternative_media_types),
        }
        wanted = [_media(c) for c in targets.content_types]
        if not any(fnmatch.fnmatchcase(a, w) for a in accepted for w in wanted):
            return False
    return True


# ------------------------------------------------------------- endpoint selection


def matches_endpoint_pattern(endpoint: Endpoint, pattern: str) -> bool:
    """Match ``"METHOD /path-glob"`` or ``"/path-glob"`` (or a full key) against ``endpoint``.

    The method part is case-insensitive and may itself be a glob (``"*"``);
    the path glob is matched against the path template, with and without the
    server base path. Patterns without a leading ``/`` get one.
    """
    text = pattern.strip()
    if not text:
        return False
    if fnmatch.fnmatchcase(endpoint.key, text):
        return True
    method_part, sep, rest = text.partition(" ")
    method_glob: str | None = None
    path_glob = text
    if sep and rest.strip():
        upper = method_part.upper()
        if upper in HTTP_METHODS or any(ch in upper for ch in "*?["):
            method_glob, path_glob = upper, rest.strip()
    if method_glob is not None and not fnmatch.fnmatchcase(
        endpoint.method, method_glob
    ):
        return False
    if not path_glob.startswith(("/", "*")):
        path_glob = "/" + path_glob
    paths = (endpoint.path, endpoint.base_path + endpoint.path)
    return any(fnmatch.fnmatchcase(p, path_glob) for p in paths)


def endpoint_skip_reason(
    endpoint: Endpoint,
    config: ChaosKittenConfig,
    *,
    safety: SafetyPolicy | None = None,
) -> str | None:
    """Why ``endpoint`` is not tested, or ``None`` when it is in scope."""
    scan = config.scan
    if scan.include_endpoints and not any(
        matches_endpoint_pattern(endpoint, p) for p in scan.include_endpoints
    ):
        return "not matched by scan.include_endpoints"
    for pattern in scan.exclude_endpoints:
        if matches_endpoint_pattern(endpoint, pattern):
            return f"excluded by scan.exclude_endpoints ({pattern!r})"
    policy = safety or SafetyPolicy(exclude_paths=config.safety.exclude_paths)
    decision = policy.check_path([endpoint.base_path + endpoint.path, endpoint.path])
    if not decision.allowed:
        return f"excluded by safety.exclude_paths: {decision.reason}"
    if not config.safety.destructive_mode and is_destructive(endpoint):
        return skip_destructive_reason(endpoint)
    return None


def select_endpoints(
    surface: ApiSurface, config: ChaosKittenConfig
) -> tuple[list[Endpoint], dict[str, str]]:
    """Split the surface into endpoints to test and ``{key: reason}`` for the rest."""
    policy = SafetyPolicy(exclude_paths=config.safety.exclude_paths)
    selected: list[Endpoint] = []
    skipped: dict[str, str] = {}
    seen: set[str] = set()
    for endpoint in surface.endpoints:
        key = endpoint.key
        if key in seen:
            continue  # duplicate operation in the spec: the first one wins
        seen.add(key)
        reason = endpoint_skip_reason(endpoint, config, safety=policy)
        if reason is None:
            selected.append(endpoint)
        else:
            skipped[key] = reason
    return selected, skipped


# ------------------------------------------------------------------------ planning


def case_id(
    profile: AttackProfile, endpoint: Endpoint, point: InjectionPoint | None
) -> str:
    """Deterministic attack-case id."""
    return stable_id(
        "case",
        profile.id,
        profile.check,
        endpoint.key,
        point.location.value if point is not None else "",
        point.name if point is not None else "",
    )


def _toggle_off(check: str, config: ChaosKittenConfig) -> bool:
    flag = CHECK_TOGGLES.get(check)
    return flag is not None and not bool(getattr(config.scan, flag, True))


def _host_wide_sample(
    endpoints: Sequence[Endpoint], profile: AttackProfile, config: ChaosKittenConfig
) -> set[str]:
    # MCP tools take no endpoint-scoped checks; their server endpoint does.
    endpoints = [e for e in endpoints if _mcp_endpoint_check_allowed(e, profile.check)]
    if config.scan.intensity == "high":
        return {e.key for e in endpoints}
    try:
        size = max(1, int(profile.options.get("max_endpoints", HOST_WIDE_SAMPLE)))
    except (TypeError, ValueError):
        size = HOST_WIDE_SAMPLE
    ranked = sorted(
        enumerate(endpoints),
        key=lambda item: (
            item[1].method != "GET",
            not item[1].requires_auth,
            item[1].path.count("{"),
            item[0],
        ),
    )
    return {e.key for _, e in ranked[:size]}


def _metadata(profile: AttackProfile, endpoint: Endpoint, scope: str) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "profile": profile.name,
        "category": profile.category,
        "scope": scope,
        "endpoint": endpoint.key,
        "requires_auth": endpoint.requires_auth,
    }
    if endpoint.summary:
        meta["endpoint_summary"] = endpoint.summary
    if endpoint.operation_id:
        meta["operation_id"] = endpoint.operation_id
    return meta


def build_plan(
    surface: ApiSurface,
    profiles: Sequence[AttackProfile],
    config: ChaosKittenConfig,
    *,
    focus: Sequence[str] | None = None,
    base_requests: Mapping[str, RequestSpec] | None = None,
) -> Plan:
    """Plan the attack cases for ``surface`` (see the module docstring).

    Args:
        surface: the discovered API.
        profiles: enabled attack profiles.
        config: the scan configuration (scope, safety, check switches).
        focus: endpoint keys to test first (e.g. from the LLM goal), best first.
        base_requests: baseline request per endpoint key (the engine passes
            the requests it already sent so cases reuse them); missing ones
            are built with :func:`build_baseline_request`.
    """
    result = Plan()
    endpoints, result.skipped = select_endpoints(surface, config)
    result.endpoints = endpoints
    focus_rank = {key: i for i, key in enumerate(focus or ())}
    order = {e.key: i for i, e in enumerate(endpoints)}

    usable: list[tuple[AttackProfile, str]] = []
    for profile in profiles:
        try:
            scope = check_scope(profile.check)
        except ChaosKittenError:
            result.warnings.append(
                f"profile {profile.id!r} uses unknown check {profile.check!r}; skipped"
            )
            continue
        if scope == "phase":
            continue  # race / fuzz: run by their engine phases
        if _toggle_off(profile.check, config):
            continue
        if profile.is_destructive_only and not config.safety.destructive_mode:
            logger.debug(
                "profile %s has only destructive payloads; skipped", profile.id
            )
            continue
        usable.append((profile, scope))

    samples = {
        profile.id: _host_wide_sample(endpoints, profile, config)
        for profile, scope in usable
        if scope == "endpoint" and profile.check in HOST_WIDE_CHECKS
    }
    planned: list[tuple[tuple[Any, ...], AttackCase]] = []
    for endpoint in endpoints:
        base = (base_requests or {}).get(endpoint.key)
        if base is None:
            try:
                base = build_baseline_request(endpoint, surface=surface)
            except Exception as exc:  # a pathological schema must not stop the plan
                result.warnings.append(
                    f"cannot build a request for {endpoint.key}: {exc}"
                )
                result.skipped[endpoint.key] = f"no valid request could be built: {exc}"
                continue
        result.base_requests[endpoint.key] = base
        if base.destructive and not config.safety.destructive_mode:
            result.skipped[endpoint.key] = skip_destructive_reason(endpoint)
            continue
        points = injection_points(endpoint, base, surface=surface)
        ep_rank = (focus_rank.get(endpoint.key, len(focus_rank)), order[endpoint.key])
        for profile, check_kind in usable:
            if not endpoint_matches(profile.targets, endpoint):
                continue
            try:
                check = get_active_check(profile.check)
            except ChaosKittenError:  # pragma: no cover - scope lookup succeeded
                continue
            if check_kind == "endpoint":
                if not _mcp_endpoint_check_allowed(endpoint, profile.check):
                    continue
                sample = samples.get(profile.id)
                if sample is not None and endpoint.key not in sample:
                    continue
                if not _applies(check, endpoint, None, profile, result):
                    continue
                case = AttackCase(
                    id=case_id(profile, endpoint, None),
                    profile_id=profile.id,
                    check=profile.check,
                    endpoint_key=endpoint.key,
                    injection=None,
                    base_request=base,
                    severity=profile.severity,
                    metadata=_metadata(profile, endpoint, check_kind),
                )
                planned.append(
                    ((-profile.severity.rank, *ep_rank, profile.id, -1), case)
                )
                continue
            if endpoint.mcp is not None and profile.check in MCP_TOOL_EXCLUDED_CHECKS:
                continue
            for index, point in enumerate(points):
                if not point_matches(profile.targets, point):
                    continue
                if not _applies(check, endpoint, point, profile, result):
                    continue
                case = AttackCase(
                    id=case_id(profile, endpoint, point),
                    profile_id=profile.id,
                    check=profile.check,
                    endpoint_key=endpoint.key,
                    injection=point,
                    base_request=base,
                    severity=profile.severity,
                    metadata=_metadata(profile, endpoint, check_kind),
                )
                planned.append(
                    ((-profile.severity.rank, *ep_rank, profile.id, index), case)
                )

    result.endpoints = [e for e in endpoints if e.key not in result.skipped]
    planned.sort(key=lambda item: item[0])
    seen: set[str] = set()
    for _key, case in planned:
        if case.id not in seen:
            seen.add(case.id)
            result.cases.append(case)
    return result


def _applies(
    check: ActiveCheck,
    endpoint: Endpoint,
    point: InjectionPoint | None,
    profile: AttackProfile,
    plan_result: Plan,
) -> bool:
    if type(check).applies_to is ActiveCheck.applies_to:
        # The default only re-applies the profile targets (with a looser
        # content-type rule and no JSON-pointer leaf matching): the planner has
        # already matched them, so only the check's scope remains to honour.
        return (point is None) == (check.scope == "endpoint")
    try:
        return bool(check.applies_to(endpoint, point, profile))
    except Exception as exc:  # a buggy precondition must not stop the plan
        prefix = f"check {profile.check!r} failed to evaluate"
        if not any(w.startswith(prefix) for w in plan_result.warnings):
            plan_result.warnings.append(
                f"{prefix} {endpoint.key}: {type(exc).__name__}: {exc} "
                "(skipped wherever it fails)"
            )
        return False


def plan(
    surface: ApiSurface,
    profiles: Sequence[AttackProfile],
    config: ChaosKittenConfig,
    *,
    focus: list[str] | None = None,
) -> list[AttackCase]:
    """The attack cases for ``surface`` (see :func:`build_plan` for details)."""
    return build_plan(surface, profiles, config, focus=focus).cases


__all__ = [
    "CHECK_TOGGLES",
    "HOST_WIDE_CHECKS",
    "MCP_ENDPOINT_CHECKS",
    "MCP_TOOL_EXCLUDED_CHECKS",
    "SKIP_DESTRUCTIVE",
    "SKIP_MCP_STATE",
    "Plan",
    "build_plan",
    "case_id",
    "endpoint_matches",
    "endpoint_skip_reason",
    "field_name_candidates",
    "fields_match",
    "matches_endpoint_pattern",
    "normalize_field_name",
    "plan",
    "point_matches",
    "select_endpoints",
    "skip_destructive_reason",
]
