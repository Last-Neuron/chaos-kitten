"""The rule-based attack planner: selection, matching, ordering, determinism."""

from __future__ import annotations

from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.ingest.openapi import parse_openapi
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import ParamLocation, Severity, stable_id
from chaos_kitten.models.profile import AttackProfile, ProfileTargets
from chaos_kitten.models.surface import ApiSurface
from chaos_kitten.planning import Plan, build_plan, plan
from chaos_kitten.planning.planner import (
    SKIP_DESTRUCTIVE,
    case_id,
    endpoint_matches,
    endpoint_skip_reason,
    field_name_candidates,
    fields_match,
    matches_endpoint_pattern,
    normalize_field_name,
    point_matches,
    select_endpoints,
)
from chaos_kitten.planning.requests import build_baseline_request
from chaos_kitten.profiles import load_profiles

BASE = "http://api.test"


def _param(
    name: str, where: str = "query", type_: str = "string", **extra: Any
) -> dict[str, Any]:
    return {
        "name": name,
        "in": where,
        "required": where == "path",
        "schema": {"type": type_, **extra},
    }


SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Planner API", "version": "1"},
    "paths": {
        "/search": {
            "get": {"parameters": [_param("q"), _param("width", type_="integer")]}
        },
        "/users/{userId}": {
            "get": {
                "parameters": [_param("userId", "path", "integer")],
                "security": [{"b": []}],
            },
            "delete": {
                "parameters": [_param("userId", "path", "integer")],
                "security": [{"b": []}],
            },
        },
        "/profile": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "user": {
                                        "type": "object",
                                        "properties": {"email": {"type": "string"}},
                                    },
                                    "age": {"type": "integer"},
                                    "nickname": {"type": "string"},
                                },
                            }
                        }
                    }
                }
            }
        },
        "/import": {
            "post": {
                "requestBody": {
                    "content": {"application/xml": {"schema": {"type": "string"}}}
                }
            }
        },
        "/admin/stats": {"get": {"security": [{"b": []}]}},
        "/health": {"get": {}},
    },
    "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
}


@pytest.fixture(scope="module")
def surface() -> ApiSurface:
    for methods in SPEC["paths"].values():
        for operation in methods.values():
            operation.setdefault("responses", {"200": {"description": "ok"}})
    return parse_openapi(SPEC, base_url=BASE)


def _config(**over: Any) -> ChaosKittenConfig:
    raw: dict[str, Any] = {"target": {"base_url": BASE}, "llm": {"provider": "none"}}
    for key, value in over.items():
        raw[key] = value
    return ChaosKittenConfig.model_validate(raw)


def _profile(
    profile_id: str,
    check: str = "sqli",
    severity: Severity = Severity.HIGH,
    payloads: list[Any] | None = None,
    **targets: Any,
) -> AttackProfile:
    return AttackProfile(
        id=profile_id,
        name=profile_id,
        category="injection",
        check=check,
        severity=severity,
        description="test profile",
        remediation="fix it",
        targets=ProfileTargets(**targets),
        payloads=payloads if payloads is not None else ["'"],
    )


def _point(
    name: str, location: ParamLocation = ParamLocation.QUERY, json_type: str = "string"
) -> InjectionPoint:
    return InjectionPoint(location=location, name=name, json_type=json_type)


def _keys(cases: list[Any]) -> list[tuple[str, str, str | None]]:
    return [
        (c.profile_id, c.endpoint_key, c.injection.name if c.injection else None)
        for c in cases
    ]


# ------------------------------------------------------------ name matching


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("userId", "user_id"),
        ("User-ID", "user_id"),
        ("user.id", "user_id"),
        ("q", "q"),
        ("httpStatus", "http_status"),
    ],
)
def test_normalize_field_name(raw: str, normalized: str) -> None:
    assert normalize_field_name(raw) == normalized


def test_id_never_matches_width() -> None:
    assert not fields_match(_point("width"), ["id"])
    assert not fields_match(_point("width"), ["*_id"])
    assert fields_match(_point("id"), ["id"])
    assert fields_match(_point("userId"), ["*id"])
    assert fields_match(_point("user_id"), ["*_id"])
    assert fields_match(_point("USER_ID"), ["user_id"])


def test_json_pointer_fields_match_full_name_and_leaf() -> None:
    point = _point("/user/email", ParamLocation.BODY)
    assert {"user_email", "email"} <= field_name_candidates(point)
    assert fields_match(point, ["email"])
    assert fields_match(point, ["user_email"])
    assert not fields_match(point, ["user"])
    assert not fields_match(_point("/items/0", ParamLocation.BODY), ["0"])


def test_point_matches_locations_and_types() -> None:
    targets = ProfileTargets(locations=[ParamLocation.QUERY], json_types=["number"])
    assert point_matches(
        targets, _point("n", json_type="integer")
    )  # number accepts integer
    assert point_matches(targets, _point("n", json_type="number"))
    assert not point_matches(targets, _point("n", json_type="string"))
    assert not point_matches(targets, _point("n", ParamLocation.BODY, "integer"))
    assert point_matches(
        ProfileTargets(locations=[]), _point("anything", ParamLocation.HEADER)
    )


def test_endpoint_matching(surface: ApiSurface) -> None:
    by_key = {e.key: e for e in surface.endpoints}
    search, xml, user = (
        by_key["GET /search"],
        by_key["POST /import"],
        by_key["GET /users/{userId}"],
    )
    assert endpoint_matches(ProfileTargets(methods=["GET"]), search)
    assert not endpoint_matches(ProfileTargets(methods=["POST"]), search)
    assert endpoint_matches(ProfileTargets(paths=["/sea*"]), search)
    assert not endpoint_matches(ProfileTargets(paths=["/users"]), search)
    assert endpoint_matches(ProfileTargets(requires_auth=True), user)
    assert not endpoint_matches(ProfileTargets(requires_auth=True), search)
    assert endpoint_matches(ProfileTargets(requires_auth=False), search)
    # content types are strict: the endpoint must accept one of them
    assert endpoint_matches(ProfileTargets(content_types=["application/xml"]), xml)
    assert endpoint_matches(ProfileTargets(content_types=["*/xml"]), xml)
    assert not endpoint_matches(
        ProfileTargets(content_types=["application/xml"]), search
    )
    assert not endpoint_matches(
        ProfileTargets(content_types=["application/xml"]), by_key["POST /profile"]
    )


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("GET /search", True),
        ("get /search", True),
        ("/search", True),
        ("search", True),
        ("POST /search", False),
        ("* /sea*", True),
        ("GET /users/*", False),
        ("/s*", True),
    ],
)
def test_endpoint_patterns(surface: ApiSurface, pattern: str, expected: bool) -> None:
    search = next(e for e in surface.endpoints if e.key == "GET /search")
    assert matches_endpoint_pattern(search, pattern) is expected


# -------------------------------------------------------- endpoint selection


def test_destructive_endpoints_are_skipped_with_a_reason(surface: ApiSurface) -> None:
    selected, skipped = select_endpoints(surface, _config())
    assert "DELETE /users/{userId}" not in {e.key for e in selected}
    assert skipped == {"DELETE /users/{userId}": SKIP_DESTRUCTIVE}
    allowed, skipped = select_endpoints(
        surface, _config(safety={"destructive_mode": True})
    )
    assert "DELETE /users/{userId}" in {e.key for e in allowed}
    assert skipped == {}


def test_include_exclude_and_exclude_paths(surface: ApiSurface) -> None:
    config = _config(
        scan={
            "include_endpoints": ["GET /*", "/profile"],
            "exclude_endpoints": ["/admin/*"],
        },
        safety={"exclude_paths": ["/health"]},
    )
    selected, skipped = select_endpoints(surface, config)
    assert [e.key for e in selected] == [
        "GET /search",
        "GET /users/{userId}",
        "POST /profile",
    ]
    assert "include_endpoints" in skipped["POST /import"]
    assert "exclude_endpoints" in skipped["GET /admin/stats"]
    assert "exclude_paths" in skipped["GET /health"]
    for endpoint in surface.endpoints:
        reason = endpoint_skip_reason(endpoint, config)
        assert (reason is None) == (endpoint.key in {e.key for e in selected})


def test_skipped_endpoints_get_no_cases(surface: ApiSurface) -> None:
    result = build_plan(
        surface, [_profile("pp")], _config(scan={"exclude_endpoints": ["/search"]})
    )
    assert all(c.endpoint_key != "GET /search" for c in result.cases)
    assert "GET /search" in result.skipped
    assert "GET /search" not in {e.key for e in result.endpoints}


# --------------------------------------------------------------- case shape


def test_injection_cases_follow_targets(surface: ApiSurface) -> None:
    profile = _profile(
        "strings",
        json_types=["string"],
        locations=[ParamLocation.QUERY, ParamLocation.BODY],
    )
    cases = plan(surface, [profile], _config())
    assert sorted(_keys(cases)) == sorted(
        [
            ("strings", "GET /search", "q"),
            ("strings", "POST /profile", "/user/email"),
            ("strings", "POST /profile", "/nickname"),
            ("strings", "POST /import", ""),  # the raw XML body
            ("strings", "POST /import", "/request"),  # and its root element
        ]
    )
    for case in cases:
        assert case.check == "sqli" and case.severity is Severity.HIGH
        assert case.base_request.tags.get("endpoint") == case.endpoint_key
        assert case.metadata["scope"] == "injection"
        assert case.metadata["endpoint"] == case.endpoint_key


def test_field_targets_use_normalized_names(surface: ApiSurface) -> None:
    ids = _profile(
        "ids",
        fields=["*_id", "id"],
        locations=[ParamLocation.PATH, ParamLocation.QUERY],
    )
    assert _keys(plan(surface, [ids], _config())) == [
        ("ids", "GET /users/{userId}", "userId")
    ]
    email = _profile("email", fields=["email"], locations=[ParamLocation.BODY])
    assert _keys(plan(surface, [email], _config())) == [
        ("email", "POST /profile", "/user/email")
    ]


def test_endpoint_scope_checks_get_one_case_per_endpoint(surface: ApiSurface) -> None:
    auth = _profile("auth", check="auth_missing", requires_auth=True)
    cases = plan(surface, [auth], _config())
    assert _keys(cases) == [
        ("auth", "GET /users/{userId}", None),
        ("auth", "GET /admin/stats", None),
    ]
    assert all(c.injection is None and c.metadata["scope"] == "endpoint" for c in cases)


def test_check_preconditions_are_honoured(surface: ApiSurface) -> None:
    xxe = next(p for p in load_profiles(include=["xxe"]) if p.check == "xxe")
    keys = {c.endpoint_key for c in plan(surface, [xxe], _config())}
    assert keys <= {"POST /import"}
    bola = _profile("bola", check="bola")
    assert {c.endpoint_key for c in plan(surface, [bola], _config())} == {
        "GET /users/{userId}"
    }


def test_phase_checks_never_become_cases(surface: ApiSurface) -> None:
    phase_profiles = [
        p
        for p in load_profiles(include=["race", "fuzz"])
        if p.check in ("race", "fuzz")
    ]
    assert phase_profiles
    result = build_plan(surface, phase_profiles, _config())
    assert result.cases == []
    assert result.warnings == []


def test_switched_off_checks_are_not_planned(surface: ApiSurface) -> None:
    profiles = [
        _profile("bola", check="bola"),
        _profile("auth", check="auth_missing"),
        _profile("sq"),
    ]
    config = _config(scan={"bola_checks": False, "auth_checks": False})
    assert {c.check for c in plan(surface, profiles, config)} == {"sqli"}


def test_destructive_only_profiles_need_destructive_mode(surface: ApiSurface) -> None:
    wipe = _profile(
        "wipe", payloads=[{"value": "'; DROP TABLE x;--", "destructive": True}]
    )
    assert plan(surface, [wipe], _config()) == []
    assert plan(surface, [wipe], _config(safety={"destructive_mode": True}))


def test_unknown_checks_produce_a_warning(surface: ApiSurface) -> None:
    result = build_plan(
        surface, [_profile("mystery", check="no_such_check"), _profile("sq")], _config()
    )
    assert any("no_such_check" in w for w in result.warnings)
    assert {c.profile_id for c in result.cases} == {"sq"}


def test_broken_check_preconditions_become_warnings(
    surface: ApiSurface, monkeypatch: pytest.MonkeyPatch
) -> None:
    from chaos_kitten.detection.registry import get_active_check

    check = get_active_check("bola")

    def broken(*args: Any) -> bool:
        raise KeyError("oops")

    monkeypatch.setattr(type(check), "applies_to", broken)
    result = build_plan(surface, [_profile("bola", check="bola")], _config())
    assert result.cases == []
    assert len(result.warnings) == 1 and "oops" in result.warnings[0]


def test_host_wide_checks_are_sampled(surface: ApiSurface) -> None:
    cors = _profile("cors", check="cors")
    medium = plan(surface, [cors], _config())
    assert len(medium) == 3
    assert all(c.endpoint_key.startswith("GET ") for c in medium)
    assert medium[0].endpoint_key == "GET /users/{userId}" or medium[
        0
    ].endpoint_key.startswith("GET")
    high = plan(surface, [cors], _config(scan={"intensity": "high"}))
    assert len(high) == len(select_endpoints(surface, _config())[0])
    one = cors.model_copy(update={"options": {"max_endpoints": 1}})
    assert len(plan(surface, [one], _config())) == 1


def test_base_requests_are_reused(surface: ApiSurface) -> None:
    search = next(e for e in surface.endpoints if e.key == "GET /search")
    base = build_baseline_request(search, surface=surface).model_copy(
        update={"headers": {"X-Marker": "1"}}
    )
    result = build_plan(
        surface, [_profile("sq")], _config(), base_requests={"GET /search": base}
    )
    case = next(c for c in result.cases if c.endpoint_key == "GET /search")
    assert case.base_request.headers == {"X-Marker": "1"}
    assert result.base_requests["GET /search"] is base


# ------------------------------------------------------- ordering and ids


def test_cases_are_ordered_by_severity_then_focus_then_spec_order(
    surface: ApiSurface,
) -> None:
    low = _profile("low", severity=Severity.LOW)
    critical = _profile("crit", severity=Severity.CRITICAL)
    cases = plan(surface, [low, critical], _config())
    ranks = [c.severity.rank for c in cases]
    assert ranks == sorted(ranks, reverse=True)
    focused = plan(surface, [low, critical], _config(), focus=["POST /profile"])
    crit_cases = [c for c in focused if c.profile_id == "crit"]
    assert crit_cases[0].endpoint_key == "POST /profile"
    assert focused[0].profile_id == "crit"  # focus never beats severity


def test_plans_are_deterministic(surface: ApiSurface) -> None:
    profiles = load_profiles()
    first = build_plan(surface, profiles, _config())
    second = build_plan(surface, list(reversed(profiles)), _config())
    assert [c.id for c in first.cases] == [c.id for c in second.cases]
    assert len({c.id for c in first.cases}) == len(first.cases)
    case = first.cases[0]
    endpoint = next(e for e in surface.endpoints if e.key == case.endpoint_key)
    profile = next(p for p in profiles if p.id == case.profile_id)
    assert case.id == case_id(profile, endpoint, case.injection)
    expected = stable_id(
        "case",
        profile.id,
        profile.check,
        endpoint.key,
        case.injection.location.value if case.injection else "",
        case.injection.name if case.injection else "",
    )
    assert case.id == expected


def test_plan_summary(surface: ApiSurface) -> None:
    result = build_plan(surface, [_profile("sq")], _config())
    assert isinstance(result, Plan)
    counts = result.cases_per_endpoint()
    assert sum(counts.values()) == len(result.cases)
    assert set(result.base_requests) >= set(counts)


def test_builtin_profiles_on_the_demo_lab_spec() -> None:
    import asyncio

    from chaos_kitten.demo import demo_spec_path
    from chaos_kitten.ingest import load_api_surface

    lab = asyncio.run(
        load_api_surface(str(demo_spec_path()), base_url="http://127.0.0.1:5000")
    )
    result = build_plan(
        lab, load_profiles(), _config(target={"base_url": "http://127.0.0.1:5000"})
    )
    assert result.warnings == []
    keys = {
        (c.check, c.endpoint_key, c.injection.name if c.injection else None)
        for c in result.cases
    }
    for expected in [
        ("sqli", "POST /api/login", "/username"),
        ("sqli", "GET /api/search", "q"),
        ("xss", "GET /api/greet", "name"),
        ("path_traversal", "GET /api/files", "name"),
        ("open_redirect", "GET /api/redirect", "next"),
        ("bola", "GET /api/users/{user_id}", None),
        ("auth_missing", "GET /api/admin/users", None),
        ("mass_assignment", "POST /api/register", None),
    ]:
        assert expected in keys, expected
    # the path-traversal profile only targets file-like names, never "q"
    assert ("path_traversal", "GET /api/search", "q") not in keys
