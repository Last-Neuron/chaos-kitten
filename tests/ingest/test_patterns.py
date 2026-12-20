"""Regression tests for ``pattern`` handling in example generation.

Spec ``pattern`` values are attacker-controlled (a scanned API publishes its
own spec), so example generation must never run a catastrophically
backtracking regex, and a generated value must satisfy ``pattern`` together
with ``minLength`` / ``maxLength``.
"""

from __future__ import annotations

import re
import time
from typing import Any

import pytest

from chaos_kitten.ingest import example_for_schema, parse_openapi
from chaos_kitten.planning import build_baseline_request

HUGE = 2 * 1024 * 1024  # 2 MiB

HOSTILE_PATTERNS = [
    r"^(?:a|a){18}$x",
    r"^(?:a|a){24}$x",
    r"^(?:a|a){200}$x",
    r"^(a+)+$",
    r"^(a+)+b$",
    r"^(a|aa)+$",
    r"^(a|a?)+$",
    r"^(\w+\s?)*$",
    r"^(.*a){25}$",
    r"(x+x+)+y",
    r"^([a-z0-9]+[-.]?)*[a-z0-9]+@x$",
    r"^(?=(a+)+$)b",
    r"^(a*)*(b*)*$c",
    r"(\d+|\d+\.)*z",
]


def _elapsed(fn: Any, *args: Any, **kwargs: Any) -> float:
    started = time.perf_counter()
    fn(*args, **kwargs)
    return time.perf_counter() - started


class TestHostilePatterns:
    @pytest.mark.parametrize("pattern", HOSTILE_PATTERNS)
    def test_example_generation_is_fast(self, pattern: str) -> None:
        assert (
            _elapsed(example_for_schema, {"type": "string", "pattern": pattern}) < 2.0
        )

    @pytest.mark.parametrize("pattern", HOSTILE_PATTERNS)
    def test_with_huge_length_bounds(self, pattern: str) -> None:
        schema = {
            "type": "string",
            "pattern": pattern,
            "minLength": HUGE,
            "maxLength": HUGE,
        }
        started = time.perf_counter()
        value = example_for_schema(schema)
        assert time.perf_counter() - started < 2.0
        assert isinstance(value, str)

    def test_baseline_request_is_fast(self) -> None:
        props = {
            f"f{i}": {"type": "string", "pattern": p}
            for i, p in enumerate(HOSTILE_PATTERNS)
        }
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "t", "version": "1"},
            "paths": {
                "/x/{id}": {
                    "post": {
                        "parameters": [
                            {
                                "name": "id",
                                "in": "path",
                                "required": True,
                                "schema": {
                                    "type": "string",
                                    "pattern": r"^(?:a|a){30}$x",
                                },
                            },
                            {
                                "name": "q",
                                "in": "query",
                                "schema": {
                                    "type": "string",
                                    "pattern": r"^(a+)+$",
                                    "minLength": HUGE,
                                },
                            },
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"type": "object", "properties": props}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        started = time.perf_counter()
        endpoint = parse_openapi(doc).endpoints[0]
        build_baseline_request(endpoint)
        assert time.perf_counter() - started < 2.0

    def test_over_long_pattern_is_ignored(self) -> None:
        pattern = "(a|a)" * (HUGE // 5)
        assert (
            _elapsed(example_for_schema, {"type": "string", "pattern": pattern}) < 2.0
        )

    @pytest.mark.parametrize(
        "pattern",
        [
            r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$",
            r"^(?=.*[A-Z])(?=.*\d)[A-Za-z\d]{8,}$",
            r"^(\+\d{1,3})?\d{6,14}$",
            r"^[a-z]+(-[a-z]+)*$",
            r"^([01]\d|2[0-3]):[0-5]\d$",
        ],
    )
    def test_benign_patterns_still_satisfied(self, pattern: str) -> None:
        value = example_for_schema({"type": "string", "pattern": pattern})
        assert re.search(pattern, value), value


class TestPatternWithLength:
    @pytest.mark.parametrize(
        ("schema", "expected"),
        [
            ({"pattern": "^[0-9]+$", "minLength": 8, "maxLength": 17}, "11111111"),
            ({"pattern": r"^\d+$", "minLength": 6, "maxLength": 6}, "111111"),
            ({"pattern": "^[0-9]{6}$", "minLength": 6}, "111111"),
        ],
    )
    def test_value_is_stretched_not_padded(
        self, schema: dict[str, Any], expected: str
    ) -> None:
        assert example_for_schema({"type": "string", **schema}) == expected

    @pytest.mark.parametrize(
        "schema",
        [
            {
                "pattern": "^[A-Z]{2}[0-9]{2}[A-Z0-9]+$",
                "minLength": 15,
                "maxLength": 34,
            },
            {"pattern": "^#?[0-9a-fA-F]+$", "minLength": 6},
            {"pattern": "^[a-z]+(-[a-z]+)*$", "minLength": 20, "maxLength": 40},
            {"pattern": r"^\d+$", "minLength": 1000},
            {"pattern": "^(ab)+$", "minLength": 9},
        ],
    )
    def test_pattern_and_min_length_both_hold(self, schema: dict[str, Any]) -> None:
        value = example_for_schema({"type": "string", **schema})
        assert re.search(schema["pattern"], value), value
        assert len(value) >= min(schema["minLength"], 256)
        assert len(value) <= schema.get("maxLength", len(value))

    def test_preferred_value_kept_when_valid(self) -> None:
        schema = {
            "type": "string",
            "format": "email",
            "pattern": "^[^@]+@[^@]+$",
            "minLength": 5,
        }
        assert example_for_schema(schema) == example_for_schema(
            {"type": "string", "format": "email"}
        )

    def test_invalid_pattern_still_padded(self) -> None:
        # A pattern that does not compile is ignored, so minLength still applies.
        assert (
            example_for_schema({"type": "string", "pattern": "([", "minLength": 10})
            == "testxxxxxx"
        )

    def test_non_word_class(self) -> None:
        value = example_for_schema({"type": "string", "pattern": r"^\W\w$"})
        assert re.search(r"^\W\w$", value), value
