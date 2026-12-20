"""Tests for schema-driven example generation (``chaos_kitten.ingest.examples``)."""

from __future__ import annotations

import re
import time
import uuid
from datetime import datetime
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from chaos_kitten.ingest import example_for_schema
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.refs import CIRCULAR_KEY, TRUNCATED_KEY, UNRESOLVED_KEY


class TestFormats:
    def test_email(self) -> None:
        assert (
            example_for_schema({"type": "string", "format": "email"})
            == "kitten@example.com"
        )

    def test_uuid(self) -> None:
        value = example_for_schema({"type": "string", "format": "uuid"})
        assert str(uuid.UUID(value)) == value

    def test_date_time(self) -> None:
        value = example_for_schema({"type": "string", "format": "date-time"})
        datetime.fromisoformat(value.replace("Z", "+00:00"))

    def test_date(self) -> None:
        assert re.fullmatch(
            r"\d{4}-\d{2}-\d{2}",
            example_for_schema({"type": "string", "format": "date"}),
        )

    def test_uri(self) -> None:
        assert example_for_schema({"type": "string", "format": "uri"}).startswith(
            "https://"
        )

    @pytest.mark.parametrize(
        ("fmt", "expected"),
        [
            ("ipv4", "192.0.2.10"),
            ("ipv6", "2001:db8::10"),
            ("hostname", "example.com"),
            ("password", "Kitten-Passw0rd!"),
        ],
    )
    def test_other_formats(self, fmt: str, expected: str) -> None:
        assert example_for_schema({"type": "string", "format": fmt}) == expected

    def test_binary_and_byte(self) -> None:
        assert isinstance(
            example_for_schema({"type": "string", "format": "binary"}), str
        )
        assert (
            example_for_schema({"type": "string", "format": "byte"})
            == "Y2hhb3Mga2l0dGVu"
        )

    def test_unknown_format_falls_back(self) -> None:
        assert example_for_schema({"type": "string", "format": "x-weird"}) == "test"

    def test_format_without_type_implies_string(self) -> None:
        assert example_for_schema({"format": "email"}) == "kitten@example.com"


class TestNames:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("email", "kitten@example.com"),
            ("userEmail", "kitten@example.com"),
            ("user_name", "chaoskitten"),
            ("password", "Kitten-Passw0rd!"),
            ("phone_number", "+15555550123"),
            ("redirectUrl", "https://example.com/"),
            ("unrelated", "test"),
        ],
    )
    def test_string_names(self, name: str, expected: str) -> None:
        assert example_for_schema({"type": "string"}, field_name=name) == expected

    @pytest.mark.parametrize(
        ("name", "expected"),
        [("page", 1), ("limit", 10), ("pageSize", 10), ("offset", 0), ("user_id", 1)],
    )
    def test_integer_names(self, name: str, expected: int) -> None:
        assert example_for_schema({"type": "integer"}, field_name=name) == expected

    def test_number_names(self) -> None:
        assert example_for_schema({"type": "number"}, field_name="price") == 9.99

    def test_format_beats_name(self) -> None:
        assert (
            example_for_schema({"type": "string", "format": "uuid"}, field_name="email")
            == "3fa85f64-5717-4562-b3fc-2c963f66afa6"
        )

    def test_name_tokens(self) -> None:
        assert name_tokens("userEmailAddress") == ["user", "email", "address"]
        assert name_tokens("X-Request-Id") == ["x", "request", "id"]
        assert name_tokens(None) == []


class TestEnumsAndExplicitValues:
    def test_benign_enum_member_is_chosen(self) -> None:
        assert (
            example_for_schema(
                {"type": "string", "enum": ["admin", "superuser", "user"]}
            )
            == "user"
        )

    def test_all_privileged_enum_falls_back_to_first(self) -> None:
        assert example_for_schema({"enum": ["admin", "root"]}) == "admin"

    def test_enum_skips_null(self) -> None:
        assert example_for_schema({"enum": [None, "x"]}) == "x"

    def test_precedence(self) -> None:
        schema = {
            "type": "string",
            "const": "c",
            "example": "e",
            "default": "d",
            "enum": ["c", "e", "d"],
        }
        assert example_for_schema(schema) == "c"
        del schema["const"]
        assert example_for_schema(schema) == "e"
        del schema["example"]
        assert example_for_schema(schema) == "d"
        del schema["default"]
        assert example_for_schema(schema) == "c"

    def test_examples_list_and_map(self) -> None:
        assert example_for_schema({"type": "string", "examples": ["first"]}) == "first"
        assert (
            example_for_schema(
                {"type": "string", "examples": {"a": {"value": "mapped"}}}
            )
            == "mapped"
        )

    def test_mistyped_example_is_ignored(self) -> None:
        assert (
            example_for_schema({"type": "integer", "example": "nope", "minimum": 3})
            == 3
        )

    def test_object_example_is_used_as_overrides(self) -> None:
        schema = {
            "type": "object",
            "example": {"name": "Whiskers", "id": 9, "unknown": "x"},
            "properties": {
                "id": {"type": "integer", "readOnly": True},
                "name": {"type": "string"},
                "age": {"type": "integer"},
            },
        }
        assert example_for_schema(schema) == {"name": "Whiskers", "age": 30}


class TestNumbers:
    def test_integer_range(self) -> None:
        assert example_for_schema({"type": "integer", "minimum": 5, "maximum": 9}) == 5
        assert example_for_schema({"type": "integer", "maximum": -3}) == -3

    def test_name_preference_is_clamped(self) -> None:
        assert (
            example_for_schema(
                {"type": "integer", "minimum": 1, "maximum": 5}, field_name="limit"
            )
            == 5
        )

    def test_exclusive_bounds_30(self) -> None:
        value = example_for_schema(
            {"type": "integer", "minimum": 1, "exclusiveMinimum": True, "maximum": 3}
        )
        assert value == 2

    def test_exclusive_bounds_31(self) -> None:
        value = example_for_schema(
            {"type": "integer", "exclusiveMinimum": 0, "exclusiveMaximum": 5}
        )
        assert 0 < value < 5
        number = example_for_schema({"type": "number", "exclusiveMaximum": 1})
        assert number < 1

    def test_multiple_of(self) -> None:
        assert (
            example_for_schema({"type": "integer", "minimum": 1, "multipleOf": 5}) == 5
        )
        value = example_for_schema(
            {"type": "number", "multipleOf": 0.25, "minimum": 2.1}
        )
        assert value == 2.25

    def test_number_range(self) -> None:
        value = example_for_schema({"type": "number", "minimum": 0.5, "maximum": 20})
        assert 0.5 <= value <= 20

    def test_contradictory_range_terminates(self) -> None:
        assert isinstance(
            example_for_schema({"type": "integer", "minimum": 10, "maximum": 1}), int
        )

    def test_non_finite_bounds_are_ignored(self) -> None:
        assert (
            example_for_schema(
                {"type": "number", "minimum": float("nan"), "maximum": float("inf")}
            )
            == 1.5
        )

    def test_int_format_implies_integer(self) -> None:
        assert example_for_schema({"format": "int64", "minLength": 1}) == 1

    def test_booleans_default_false(self) -> None:
        assert example_for_schema({"type": "boolean"}) is False


class TestStrings:
    def test_max_length(self) -> None:
        assert len(example_for_schema({"type": "string", "maxLength": 2})) == 2

    def test_min_length(self) -> None:
        assert len(example_for_schema({"type": "string", "minLength": 12})) >= 12

    @pytest.mark.parametrize(
        "pattern",
        [
            r"^[A-Z]{3}$",
            r"^\d{5}$",
            r"^[a-z]+-[0-9]+$",
            r"^(foo|bar)_\w+$",
            r"^\+?[1-9]\d{1,14}$",
            r"^[^@]+@[^@]+$",
        ],
    )
    def test_pattern_is_satisfied(self, pattern: str) -> None:
        assert re.search(
            pattern, example_for_schema({"type": "string", "pattern": pattern})
        )

    def test_invalid_pattern_is_ignored(self) -> None:
        assert example_for_schema({"type": "string", "pattern": "(["}) == "test"

    def test_hostile_pattern_terminates_quickly(self) -> None:
        started = time.perf_counter()
        example_for_schema({"type": "string", "pattern": "^(a+)+$" + "x" * 400})
        example_for_schema({"type": "string", "pattern": "(" * 200 + ")" * 200})
        assert time.perf_counter() - started < 1.0


class TestContainers:
    def test_object_required_and_optional(self) -> None:
        schema = {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string"},
                "email": {"type": "string", "format": "email"},
            },
        }
        assert example_for_schema(schema) == {
            "name": "Chaos Kitten",
            "email": "kitten@example.com",
        }

    def test_read_only_and_write_only(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "readOnly": True},
                "password": {"type": "string", "writeOnly": True},
            },
        }
        assert example_for_schema(schema) == {"password": "Kitten-Passw0rd!"}
        assert example_for_schema(schema, include_read_only=True) == {
            "id": 1,
            "password": "Kitten-Passw0rd!",
        }

    def test_arrays(self) -> None:
        assert example_for_schema({"type": "array", "items": {"type": "integer"}}) == [
            1
        ]
        assert example_for_schema(
            {
                "type": "array",
                "minItems": 3,
                "uniqueItems": True,
                "items": {"type": "string"},
            }
        ) == ["test", "test1", "test2"]
        assert (
            example_for_schema(
                {"type": "array", "maxItems": 0, "items": {"type": "string"}}
            )
            == []
        )
        assert (
            example_for_schema(
                {"type": "array", "minItems": 1000, "items": {"type": "integer"}}
            )
            == [1] * 5
        )

    def test_array_item_names_are_singularized(self) -> None:
        assert example_for_schema(
            {"type": "array", "items": {"type": "string"}}, field_name="emails"
        ) == ["kitten@example.com"]

    def test_one_of_picks_first_non_null(self) -> None:
        schema = {"oneOf": [{"type": "null"}, {"type": "string", "format": "ipv4"}]}
        assert example_for_schema(schema) == "192.0.2.10"

    def test_all_of_is_merged(self) -> None:
        schema = {
            "allOf": [
                {
                    "type": "object",
                    "required": ["a"],
                    "properties": {"a": {"type": "integer"}},
                },
                {"properties": {"b": {"type": "boolean"}}},
            ]
        }
        assert example_for_schema(schema) == {"a": 1, "b": False}

    def test_additional_properties(self) -> None:
        assert example_for_schema(
            {"type": "object", "additionalProperties": {"type": "integer"}}
        ) == {"key": 1}

    def test_nullable_types(self) -> None:
        assert example_for_schema({"type": ["string", "null"]}) == "test"
        assert example_for_schema({"type": "null"}) is None

    def test_untyped_schema(self) -> None:
        assert example_for_schema({}) == "test"
        assert example_for_schema({"properties": {"x": {"type": "integer"}}}) == {
            "x": 1
        }
        assert example_for_schema({"items": {"type": "boolean"}}) == [False]


class TestBoundsAndMarkers:
    @pytest.mark.parametrize(
        "marker",
        [{CIRCULAR_KEY: "#/x"}, {TRUNCATED_KEY: True}, {UNRESOLVED_KEY: "#/y"}],
    )
    def test_markers_produce_none(self, marker: dict[str, Any]) -> None:
        assert example_for_schema(marker) is None

    def test_required_marker_property_gets_a_placeholder(self) -> None:
        schema = {
            "type": "object",
            "required": ["parent", "children"],
            "properties": {
                "label": {"type": "string"},
                "parent": {CIRCULAR_KEY: "#/Node"},
                "children": {"type": "array", "items": {CIRCULAR_KEY: "#/Node"}},
            },
        }
        assert example_for_schema(schema) == {
            "label": "test",
            "parent": None,
            "children": [],
        }

    def test_deep_optional_properties_are_dropped(self) -> None:
        schema: dict[str, Any] = {"type": "string"}
        for _ in range(8):
            schema = {"type": "object", "properties": {"child": schema}}
        text = str(example_for_schema(schema))
        assert 0 < text.count("child") < 8

    def test_deep_required_properties_are_kept_up_to_the_depth_limit(self) -> None:
        schema: dict[str, Any] = {"type": "string"}
        for _ in range(8):
            schema = {
                "type": "object",
                "required": ["child"],
                "properties": {"child": schema},
            }
        assert str(example_for_schema(schema)).count("child") == 8

    def test_extreme_depth_terminates(self) -> None:
        schema: dict[str, Any] = {"type": "string"}
        for _ in range(500):
            schema = {"type": "object", "required": ["c"], "properties": {"c": schema}}
        example_for_schema(schema)

    def test_wide_schema_is_bounded(self) -> None:
        schema = {
            "type": "object",
            "properties": {f"p{i}": {"type": "string"} for i in range(5000)},
        }
        assert len(example_for_schema(schema)) == 64

    def test_node_budget(self) -> None:
        inner = {
            "type": "object",
            "properties": {f"p{i}": {"type": "string"} for i in range(60)},
        }
        middle = {"type": "object", "properties": {f"m{i}": inner for i in range(60)}}
        started = time.perf_counter()
        example_for_schema(
            {"type": "object", "properties": {f"o{i}": middle for i in range(60)}}
        )
        assert time.perf_counter() - started < 1.0

    def test_non_dict_schema(self) -> None:
        assert example_for_schema("garbage") == "test"
        assert example_for_schema(None) == "test"

    def test_deterministic(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "a": {"type": "string", "format": "uuid"},
                "b": {"type": "array", "items": {"type": "number"}},
            },
        }
        assert example_for_schema(schema) == example_for_schema(schema)

    def test_schema_is_not_mutated(self) -> None:
        schema = {
            "allOf": [{"type": "object", "properties": {"a": {"type": "string"}}}]
        }
        before = repr(schema)
        example_for_schema(schema)
        assert repr(schema) == before


_schemas = st.recursive(
    st.fixed_dictionaries(
        {},
        optional={
            "type": st.sampled_from(
                [
                    "string",
                    "integer",
                    "number",
                    "boolean",
                    "null",
                    "array",
                    "object",
                    "bogus",
                ]
            ),
            "minimum": st.integers(-5, 5) | st.floats(allow_nan=True),
            "maximum": st.integers(-5, 5),
            "multipleOf": st.sampled_from([0, -1, 0.5, 3, 1e-9]),
            "minLength": st.integers(-1, 50),
            "maxLength": st.integers(-1, 50),
            "pattern": st.sampled_from(["^a+$", "[", "\\d{3}", "(x|y)*z"]),
            "enum": st.lists(st.none() | st.text(max_size=5), max_size=3),
            "format": st.sampled_from(["email", "int32", "binary", "nope"]),
        },
    ),
    lambda children: st.fixed_dictionaries(
        {"type": st.sampled_from(["object", "array"])},
        optional={
            "properties": st.dictionaries(st.text(max_size=5), children, max_size=3),
            "items": children,
            "required": st.lists(st.text(max_size=5), max_size=3),
            "oneOf": st.lists(children, max_size=2),
            "allOf": st.lists(children, max_size=2),
        },
    ),
    max_leaves=12,
)


@settings(max_examples=150, deadline=None)
@given(_schemas)
def test_never_crashes_on_arbitrary_schemas(schema: dict[str, Any]) -> None:
    example_for_schema(schema)
