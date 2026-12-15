"""SafetyPolicy: destructive guard, exclude globs, budget, time limit."""

from __future__ import annotations

import pytest

from chaos_kitten.http.safety import SafetyPolicy, path_candidates, remove_dot_segments
from chaos_kitten.models.http import ErrorKind, FormBody, JsonBody, RequestSpec

from .conftest import FakeClock, make_config


def spec(method: str = "GET", path: str = "/items", **kw: object) -> RequestSpec:
    return RequestSpec(method=method, path=path, **kw)  # type: ignore[arg-type]


def test_delete_blocked_unless_destructive_mode() -> None:
    safe = SafetyPolicy()
    decision = safe.check(spec("DELETE", "/items/1"))
    assert not decision.allowed and decision.kind == ErrorKind.SAFETY_BLOCKED
    assert "--allow-destructive" in decision.reason
    assert safe.check(spec("delete")).allowed is False  # case-insensitive
    assert SafetyPolicy(destructive_mode=True).check(spec("DELETE")).allowed


@pytest.mark.parametrize(
    "method", ["GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS", "TRACE"]
)
def test_other_methods_allowed(method: str) -> None:
    assert SafetyPolicy().check(spec(method)).allowed


def test_spec_destructive_flag_blocked() -> None:
    decision = SafetyPolicy().check(
        spec("POST", destructive=True, body=JsonBody(value={}))
    )
    assert not decision.allowed and "destructive" in decision.reason
    assert (
        SafetyPolicy(destructive_mode=True)
        .check(spec("POST", destructive=True))
        .allowed
    )


@pytest.mark.parametrize(
    "kw",
    [
        {"headers": {"X-HTTP-Method-Override": "DELETE"}},
        {"headers": {"x-method-override": "delete"}},
        {"query": [("_method", "DELETE")]},
        {"body": FormBody(fields=[("_method", "DELETE")])},
    ],
)
def test_method_override_tricks_blocked(kw: dict[str, object]) -> None:
    assert not SafetyPolicy().check(spec("POST", **kw)).allowed


@pytest.mark.parametrize(
    ("path", "blocked"),
    [
        ("/logout", True),
        ("/LOGOUT", True),
        ("/logout/", True),
        ("/log%6fut", True),  # percent-encoded
        ("/api/../logout", True),  # dot segments
        ("/admin/users", True),
        ("/api/users/1/delete-all", True),
        ("/users", False),
        ("/logoutx", False),
    ],
)
def test_exclude_paths(path: str, blocked: bool) -> None:
    policy = SafetyPolicy(
        exclude_paths=["/logout", "admin/*", "*/delete*"], destructive_mode=True
    )
    decision = policy.check(spec("GET", path))
    assert decision.allowed is not blocked
    if blocked:
        assert decision.kind == ErrorKind.SAFETY_BLOCKED


def test_exclude_paths_apply_even_in_destructive_mode_and_to_extra_paths() -> None:
    policy = SafetyPolicy(exclude_paths=["/v1/reset"], destructive_mode=True)
    assert not policy.check(spec("GET", "/reset"), paths=["/v1/reset"]).allowed
    assert not policy.check_path(["/v1/reset?x=1"]).allowed


def test_budget_is_atomic_and_all_or_nothing() -> None:
    policy = SafetyPolicy(max_requests=3)
    assert policy.try_reserve() and policy.try_reserve()
    assert not policy.try_reserve(2)  # would exceed: nothing charged
    assert policy.used == 2 and policy.remaining == 1
    assert policy.try_reserve()
    assert policy.exhausted and not policy.try_reserve()
    assert policy.budget_decision().kind == ErrorKind.BUDGET_EXHAUSTED


def test_unlimited_budget() -> None:
    policy = SafetyPolicy(max_requests=None)
    assert all(policy.try_reserve() for _ in range(100))
    assert policy.remaining is None


def test_max_duration_uses_injected_clock() -> None:
    clock = FakeClock()
    policy = SafetyPolicy(max_duration=10, clock=clock)
    assert policy.check_time().allowed  # not started
    policy.start()
    clock.now += 9
    assert policy.check_time().allowed
    clock.now += 1
    decision = policy.check_time()
    assert not decision.allowed and decision.kind == ErrorKind.BUDGET_EXHAUSTED


def test_from_config() -> None:
    cfg = make_config(
        safety={
            "destructive_mode": True,
            "max_requests": 7,
            "exclude_paths": ["/x"],
            "dry_run": True,
        }
    )
    policy = SafetyPolicy.from_config(cfg)
    assert policy.destructive_mode and policy.dry_run and policy.max_requests == 7
    assert SafetyPolicy.from_config(cfg.safety).max_requests == 7


def test_remove_dot_segments() -> None:
    assert remove_dot_segments("/a/b/c/./../../g") == "/a/g"
    assert remove_dot_segments("/../etc/passwd") == "/etc/passwd"
    assert remove_dot_segments("/a/..") == "/"


def test_path_candidates_handle_double_encoding() -> None:
    assert "/logout" in path_candidates(["/%256cogout"])
