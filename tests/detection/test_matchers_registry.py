"""Tests for declarative matcher evaluation and the check registry."""

from __future__ import annotations

import pytest
from conftest import FakeTarget, json_response, send_one, text_response

from chaos_kitten.detection import matchers, registry
from chaos_kitten.detection.registry import (
    PHASE_CHECK_IDS,
    check_scope,
    get_active_check,
    is_phase_check,
)
from chaos_kitten.exceptions import ProfileError
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.profile import Matcher


async def _exchange(body: str, status: int = 200, json: bool = False):
    resp = json_response(body, status) if json else text_response(body, status)
    target = FakeTarget(handler=lambda request: resp)
    return await send_one(target, RequestSpec(method="GET", path="/x"))


class TestMatchers:
    async def test_word_match_fires_when_absent_from_baseline(self) -> None:
        attack = await _exchange("fatal: syntax error near token")
        baseline = await _exchange("all good, here is your data")
        m = [Matcher(type="word", values=["syntax error"])]
        result = matchers.evaluate(m, "or", attack, baseline)
        assert result.matched
        assert not result.status_only

    async def test_word_match_suppressed_when_present_in_baseline(self) -> None:
        # baseline_absent (default) => a string always present is not a finding.
        attack = await _exchange("syntax error near token")
        baseline = await _exchange("syntax error near token")
        m = [Matcher(type="word", values=["syntax error"])]
        assert not matchers.evaluate(m, "or", attack, baseline).matched

    async def test_status_only_match_is_flagged(self) -> None:
        attack = await _exchange("whatever", status=500)
        baseline = await _exchange("ok", status=200)
        m = [Matcher(type="status", values=["500"])]
        result = matchers.evaluate(m, "or", attack, baseline)
        assert result.matched
        assert result.status_only

    async def test_and_condition_requires_all(self) -> None:
        attack = await _exchange("boom: stacktrace", status=500)
        baseline = await _exchange("fine", status=200)
        both = [
            Matcher(type="status", values=["500"]),
            Matcher(type="word", values=["stacktrace"]),
        ]
        assert matchers.evaluate(both, "and", attack, baseline).matched
        missing = [
            Matcher(type="status", values=["500"]),
            Matcher(type="word", values=["not-present"]),
        ]
        assert not matchers.evaluate(missing, "and", attack, baseline).matched

    async def test_negative_matcher_inverts(self) -> None:
        attack = await _exchange("ok")
        m = [
            Matcher(type="word", values=["error"], negative=True, baseline_absent=False)
        ]
        assert matchers.evaluate(m, "or", attack, None).matched

    async def test_empty_matchers_never_fire(self) -> None:
        attack = await _exchange("anything")
        assert not matchers.evaluate([], "or", attack, None).matched


class TestRegistry:
    def test_active_ids(self) -> None:
        ids = set(registry.active_checks())
        expected = {
            "sqli",
            "nosqli",
            "xss",
            "ssti",
            "command_injection",
            "path_traversal",
            "xxe",
            "open_redirect",
            "ssrf",
            "generic",
            "auth_missing",
            "bola",
            "mass_assignment",
            "cors",
            "http_methods",
            "rate_limit",
            "jwt",
        }
        assert expected <= ids

    def test_passive_ids(self) -> None:
        ids = {c.id for c in registry.passive_checks()}
        assert {
            "security_headers",
            "verbose_errors",
            "secrets",
            "sensitive_data",
            "banner",
            "insecure_cookies",
        } <= ids

    def test_active_checks_returns_fresh_copy(self) -> None:
        a = registry.active_checks()
        a.clear()
        assert registry.active_checks(), (
            "mutating the returned dict must not affect the registry"
        )

    def test_get_active_check_returns_instance(self) -> None:
        assert get_active_check("sqli").id == "sqli"

    @pytest.mark.parametrize(
        ("check_id", "scope"),
        [
            ("sqli", "injection"),
            ("cors", "endpoint"),
            ("race", "phase"),
            ("fuzz", "phase"),
        ],
    )
    def test_check_scope(self, check_id: str, scope: str) -> None:
        assert check_scope(check_id) == scope

    def test_phase_helpers(self) -> None:
        assert PHASE_CHECK_IDS == frozenset({"race", "fuzz"})
        assert is_phase_check("race") and is_phase_check("fuzz")
        assert not is_phase_check("sqli")

    def test_get_active_check_on_phase_raises(self) -> None:
        with pytest.raises(ProfileError):
            get_active_check("race")

    def test_get_active_check_unknown_raises(self) -> None:
        with pytest.raises(ProfileError):
            get_active_check("does_not_exist")

    def test_check_scope_unknown_raises(self) -> None:
        with pytest.raises(ProfileError):
            check_scope("does_not_exist")
