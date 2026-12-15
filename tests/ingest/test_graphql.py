"""Tests for GraphQL SDL / introspection ingestion."""

from __future__ import annotations

import copy
import time
from typing import Any

import pytest
from graphql import (
    build_ast_schema,
    build_client_schema,
    introspection_from_schema,
    parse,
    validate,
)
from hypothesis import given, settings
from hypothesis import strategies as st

from chaos_kitten.ingest import (
    GRAPHQL_INTROSPECTION_QUERY,
    SpecError,
    example_for_schema,
    parse_graphql_introspection,
    parse_graphql_sdl,
)
from chaos_kitten.ingest.graphql import looks_like_sdl
from chaos_kitten.models import ApiSurface, Endpoint
from tests.ingest.conftest import fixture_path, load_fixture

SDL = fixture_path("schema.graphql").read_text(encoding="utf-8")


def by_field(surface: ApiSurface) -> dict[str, Endpoint]:
    out: dict[str, Endpoint] = {}
    for ep in surface.endpoints:
        assert ep.graphql is not None
        out[f"{ep.graphql.operation_type}.{ep.graphql.field_name}"] = ep
    return out


def assert_valid_documents(surface: ApiSurface, schema: Any) -> None:
    for ep in surface.endpoints:
        assert ep.graphql is not None
        errors = validate(schema, parse(ep.graphql.document))
        assert errors == [], (ep.graphql.document, errors)


@pytest.fixture
def sdl_surface() -> ApiSurface:
    return parse_graphql_sdl(SDL)


class TestSdl:
    def test_endpoints(self, sdl_surface: ApiSurface) -> None:
        assert sdl_surface.spec_format == "graphql"
        assert [e.key for e in sdl_surface.endpoints] == [
            "POST /graphql#query.cat",
            "POST /graphql#query.cats",
            "POST /graphql#query.search",
            "POST /graphql#query.ping",
            "POST /graphql#query.legacy",
            "POST /graphql#mutation.createCat",
            "POST /graphql#mutation.deleteCat",
        ]
        assert all(
            e.method == "POST" and e.source == "graphql" for e in sdl_surface.endpoints
        )

    def test_documents_validate_against_the_schema(
        self, sdl_surface: ApiSurface
    ) -> None:
        assert_valid_documents(sdl_surface, build_ast_schema(parse(SDL)))

    def test_document_shape_uses_variables(self, sdl_surface: ApiSurface) -> None:
        cat = by_field(sdl_surface)["query.cat"].graphql
        assert cat is not None
        assert cat.document.startswith("query Cat($id: ID!) { cat(id: $id) { ")
        # fields with required arguments are not selected; nested objects are
        assert "toys" not in cat.document
        assert "owner { " in cat.document

    def test_variables_schema(self, sdl_surface: ApiSurface) -> None:
        ops = by_field(sdl_surface)
        cat = ops["query.cat"].graphql
        assert cat is not None
        assert cat.variables_schema == {
            "type": "object",
            "properties": {"id": {"type": "string", "x-graphql-id": True}},
            "required": ["id"],
        }
        cats = ops["query.cats"].graphql
        assert cats is not None
        assert cats.variables_schema["properties"]["first"]["default"] == 10
        assert "required" not in cats.variables_schema

    def test_input_objects_enums_and_recursion(self, sdl_surface: ApiSurface) -> None:
        create = by_field(sdl_surface)["mutation.createCat"].graphql
        assert create is not None
        inp = create.variables_schema["properties"]["input"]
        assert inp["required"] == ["name"]
        assert inp["properties"]["role"] == {
            "type": "string",
            "enum": ["USER", "ADMIN"],
            "default": "USER",
        }
        assert inp["properties"]["tags"] == {
            "type": "array",
            "items": {"type": "string"},
        }
        assert inp["properties"]["friend"] == {"x-circular-ref": "CatInput"}

    def test_variables_example_is_benign_and_valid(
        self, sdl_surface: ApiSurface
    ) -> None:
        create = by_field(sdl_surface)["mutation.createCat"].graphql
        assert create is not None
        example = example_for_schema(create.variables_schema)
        assert example["input"]["role"] == "USER"
        assert isinstance(example["input"]["name"], str)

    def test_union_selects_typename(self, sdl_surface: ApiSurface) -> None:
        search = by_field(sdl_surface)["query.search"].graphql
        assert search is not None
        assert search.document.endswith("{ search(term: $term) { __typename } }")

    def test_scalar_result_has_no_selection(self, sdl_surface: ApiSurface) -> None:
        ping = by_field(sdl_surface)["query.ping"].graphql
        assert ping is not None
        assert ping.document == "query Ping { ping }"

    def test_deprecated_and_subscription_warning(self, sdl_surface: ApiSurface) -> None:
        assert by_field(sdl_surface)["query.legacy"].deprecated is True
        assert any("subscriptions" in w for w in sdl_surface.warnings)

    def test_custom_endpoint_path(self) -> None:
        surface = parse_graphql_sdl("type Query { a: Int }", endpoint_path="api/gql")
        assert surface.endpoints[0].key == "POST /api/gql#query.a"

    @pytest.mark.parametrize(
        "sdl",
        [
            "type Query {",
            "schema { query: Missing }",
            "type Query { a: Int } type Query { b: Int }",
            "type Query { a: Int } extend type Query { a: Int }",
            "type Query { a: [Int }",
        ],
    )
    def test_invalid_sdl(self, sdl: str) -> None:
        with pytest.raises(SpecError):
            parse_graphql_sdl(sdl)

    def test_deep_nesting_is_an_error_not_a_crash(self) -> None:
        sdl = "type Query { a(x: " + "[" * 5000 + "Int" + "]" * 5000 + "): Int }"
        with pytest.raises(SpecError):
            parse_graphql_sdl(sdl)

    def test_empty_query_type_warns(self) -> None:
        surface = parse_graphql_sdl(
            "type Query { _unused: Int } type Mutation { m(a: Int!): Int }"
        )
        assert [e.key for e in surface.endpoints] == [
            "POST /graphql#query._unused",
            "POST /graphql#mutation.m",
        ]

    def test_large_schema_selection_is_bounded(self) -> None:
        fields = " ".join(f"f{i}: Int" for i in range(200))
        surface = parse_graphql_sdl(
            f"type Big {{ {fields} }} type Query {{ big: Big }}"
        )
        document = surface.endpoints[0].graphql.document  # type: ignore[union-attr]
        assert document.count(" f") == 12


class TestIntrospection:
    def test_fixture(self) -> None:
        data = load_fixture("introspection.json")
        surface = parse_graphql_introspection(data)
        assert "query.cat" in by_field(surface)
        assert_valid_documents(surface, build_client_schema(data["data"]))

    @pytest.mark.parametrize("unwrap", ["full", "data", "schema"])
    def test_accepted_shapes(self, unwrap: str) -> None:
        data = load_fixture("introspection.json")
        shaped = {
            "full": data,
            "data": data["data"],
            "schema": data["data"]["__schema"],
        }[unwrap]
        assert len(parse_graphql_introspection(shaped).endpoints) == len(
            parse_graphql_introspection(data).endpoints
        )

    def test_sdl_and_introspection_agree(self) -> None:
        intro = introspection_from_schema(build_ast_schema(parse(SDL)))
        a = parse_graphql_introspection({"data": dict(intro)})
        b = parse_graphql_sdl(SDL)
        assert [e.graphql for e in a.endpoints] == [e.graphql for e in b.endpoints]

    def test_partial_data_with_errors(self) -> None:
        data = copy.deepcopy(load_fixture("introspection.json"))
        data["errors"] = [{"message": "field suggestions disabled"}]
        surface = parse_graphql_introspection(data)
        assert surface.endpoints
        assert any("1 error(s)" in w for w in surface.warnings)

    @pytest.mark.parametrize(
        "bad",
        [
            {"data": None, "errors": [{"message": "no"}]},
            {"foo": 1},
            {"data": {"x": 1}},
            [],
        ],
    )
    def test_not_introspection(self, bad: Any) -> None:
        with pytest.raises(SpecError):
            parse_graphql_introspection(bad)

    def test_null_query_type(self) -> None:
        surface = parse_graphql_introspection(
            {"__schema": {"queryType": None, "types": []}}
        )
        assert surface.endpoints == []
        assert any("no query or mutation" in w for w in surface.warnings)

    def test_missing_root_type(self) -> None:
        surface = parse_graphql_introspection(
            {"__schema": {"queryType": {"name": "Query"}, "types": []}}
        )
        assert any("'Query' is missing" in w for w in surface.warnings)

    def test_hostile_names_are_never_rendered(self) -> None:
        evil = "x } mutation { dropAll"
        schema = {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": evil,
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "String"},
                            },
                            {
                                "name": "ok",
                                "args": [
                                    {
                                        "name": evil,
                                        "type": {"kind": "SCALAR", "name": "String"},
                                    },
                                    {
                                        "name": "a",
                                        "type": {"kind": "SCALAR", "name": evil},
                                    },
                                    {
                                        "name": "b",
                                        "type": {"kind": "SCALAR", "name": "Int"},
                                        "defaultValue": "{{{",
                                    },
                                ],
                                "type": {"kind": "OBJECT", "name": "Thing"},
                            },
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Thing",
                        "fields": [
                            {
                                "name": evil,
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "String"},
                            }
                        ],
                    },
                ],
            }
        }
        surface = parse_graphql_introspection(schema)
        assert [e.key for e in surface.endpoints] == ["POST /graphql#query.ok"]
        document = surface.endpoints[0].graphql.document  # type: ignore[union-attr]
        assert "dropAll" not in document
        assert document == "query Ok($b: Int) { ok(b: $b) { __typename } }"
        assert any("invalid name" in w for w in surface.warnings)
        assert any("unknown type" in w for w in surface.warnings)

    @pytest.mark.parametrize(
        "patch",
        [
            {"types": 5},
            {"types": {"a": 1}},
            {"types": [{"kind": "OBJECT", "name": "Query", "fields": {"x": 1}}]},
            {
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [{"name": "f", "args": 3, "type": None}],
                    }
                ]
            },
            {
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "f",
                                "args": [
                                    {
                                        "name": "i",
                                        "type": {"kind": "INPUT_OBJECT", "name": "I"},
                                    }
                                ],
                            }
                        ],
                    },
                    {"kind": "INPUT_OBJECT", "name": "I", "inputFields": "x"},
                ]
            },
            {
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "f",
                                "type": {
                                    "kind": "LIST",
                                    "ofType": {"kind": "LIST", "ofType": None},
                                },
                            }
                        ],
                    }
                ]
            },
        ],
    )
    def test_malformed_introspection_does_not_crash(
        self, patch: dict[str, Any]
    ) -> None:
        schema = {"queryType": {"name": "Query"}, **patch}
        parse_graphql_introspection({"__schema": schema})

    def test_deep_type_wrapping_is_bounded(self) -> None:
        ref: dict[str, Any] = {"kind": "SCALAR", "name": "Int"}
        for _ in range(50):
            ref = {"kind": "LIST", "ofType": ref}
        schema = {
            "queryType": {"name": "Query"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {
                            "name": "f",
                            "args": [{"name": "a", "type": ref}],
                            "type": {"kind": "SCALAR", "name": "Int"},
                        }
                    ],
                }
            ],
        }
        surface = parse_graphql_introspection({"__schema": schema})
        assert any("unknown type" in w for w in surface.warnings)


_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=4)
        | st.dictionaries(
            st.sampled_from(
                [
                    "name",
                    "kind",
                    "fields",
                    "args",
                    "type",
                    "ofType",
                    "types",
                    "inputFields",
                    "enumValues",
                    "defaultValue",
                ]
            ),
            children,
            max_size=5,
        )
    ),
    max_leaves=30,
)


@settings(max_examples=200, deadline=None)
@given(_json)
def test_arbitrary_introspection_never_crashes(types: Any) -> None:
    schema = {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "name"},
            "types": types,
        }
    }
    parse_graphql_introspection(schema)


def test_introspection_query_is_valid_graphql() -> None:
    schema = build_ast_schema(parse(SDL))
    assert validate(schema, parse(GRAPHQL_INTROSPECTION_QUERY)) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("type Query { a: Int }", True),
        ("schema { query: Q }", True),
        ('{"openapi": "3.0.0"}', False),
        ("hello", False),
    ],
)
def test_looks_like_sdl(text: str, expected: bool) -> None:
    assert looks_like_sdl(text) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("  extend type Query { a: Int }", True),
        ("\tinput I { a: Int }", True),
        ("directive @key(fields: String) on OBJECT\ntype Q { a: Int }", True),
        ("typeQuery { a: Int }", False),
        ("  \n\t\n  {", False),
    ],
)
def test_looks_like_sdl_variants(text: str, expected: bool) -> None:
    assert looks_like_sdl(text) is expected


@pytest.mark.parametrize("chunk", [" \n", " ", "\t \r\n", "extend ", "extend\t\n"])
def test_looks_like_sdl_is_linear_on_hostile_input(chunk: str) -> None:
    text = chunk * (2 * 1024 * 1024 // len(chunk)) + "{"
    started = time.perf_counter()
    looks_like_sdl(text)
    assert time.perf_counter() - started < 0.5


# --------------------------------------------------------------------------- SDL dialects

FEDERATION_2 = """
extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key", "@shareable"])

type Product @key(fields: "id") {
  id: ID!
  name: String @shareable
}

type Query { product(id: ID!): Product  topProducts(first: Int = 5): [Product] }
type Mutation { updatePrice(id: ID!, price: Int!): Product }
"""

FEDERATION_1 = """
extend type Query { me: User }
type User @key(fields: "id") { id: ID! username: String }
extend type Product @key(fields: "upc") { upc: String! @external reviews: [Review] }
type Review { body: String author: User @provides(fields: "username") product: Product }
extend type Mutation { addReview(upc: String!, body: String): Review }
"""

APPSYNC = """
type Todo @aws_cognito_user_pools @aws_iam { id: ID! title: String! createdAt: AWSDateTime! meta: AWSJSON }
type Query { getTodo(id: ID!): Todo @aws_iam  listTodos(limit: Int): [Todo] }
type Mutation { createTodo(title: String!, dueAt: AWSDateTime, owner: AWSEmail): Todo @aws_cognito_user_pools }
type Subscription { onCreateTodo: Todo @aws_subscribe(mutations: ["createTodo"]) }
schema { query: Query mutation: Mutation subscription: Subscription }
"""


class TestSdlDialects:
    def test_federation_2_subgraph(self) -> None:
        surface = parse_graphql_sdl(FEDERATION_2)
        assert [e.key for e in surface.endpoints] == [
            "POST /graphql#query.product",
            "POST /graphql#query.topProducts",
            "POST /graphql#mutation.updatePrice",
        ]
        assert any(
            "ignored undeclared directives" in w and "key" in w and "shareable" in w
            for w in surface.warnings
        )

    def test_federation_1_subgraph(self) -> None:
        surface = parse_graphql_sdl(FEDERATION_1)
        assert [e.key for e in surface.endpoints] == [
            "POST /graphql#query.me",
            "POST /graphql#mutation.addReview",
        ]
        assert any("'extend' of undefined types" in w for w in surface.warnings)

    def test_appsync(self) -> None:
        surface = parse_graphql_sdl(APPSYNC)
        keys = [e.key for e in surface.endpoints]
        assert keys == [
            "POST /graphql#query.getTodo",
            "POST /graphql#query.listTodos",
            "POST /graphql#mutation.createTodo",
        ]
        assert any(
            "custom scalars" in w and "AWSDateTime" in w for w in surface.warnings
        )
        create = by_field(surface)["mutation.createTodo"].graphql
        assert create is not None
        assert "$dueAt: AWSDateTime" in create.document
        assert (
            "createdAt" in create.document
        )  # custom scalar fields are selectable leaves

    def test_dialect_documents_validate_against_the_real_schema(self) -> None:
        """Generated documents must be valid for the server, which knows the directives/scalars."""
        prelude = (
            "scalar AWSDateTime scalar AWSJSON scalar AWSEmail "
            "directive @aws_iam on OBJECT | FIELD_DEFINITION "
            "directive @aws_cognito_user_pools on OBJECT | FIELD_DEFINITION "
            "directive @aws_subscribe(mutations: [String]) on FIELD_DEFINITION "
        )
        schema = build_ast_schema(parse(prelude + APPSYNC))
        for ep in parse_graphql_sdl(APPSYNC).endpoints:
            assert ep.graphql is not None
            assert validate(schema, parse(ep.graphql.document)) == []

    def test_valid_sdl_has_no_dialect_warnings(self) -> None:
        surface = parse_graphql_sdl(
            'directive @key(fields: String) on OBJECT type T @key(fields: "id") { id: ID } type Query { t: T }'
        )
        assert not any("undeclared" in w or "'extend'" in w for w in surface.warnings)

    def test_undeclared_type_becomes_scalar(self) -> None:
        surface = parse_graphql_sdl("type Query { a: Nope }")
        assert [e.key for e in surface.endpoints] == ["POST /graphql#query.a"]
        assert any("custom scalars: Nope" in w for w in surface.warnings)

    def test_union_and_interface_of_unknown_types_are_dropped(self) -> None:
        surface = parse_graphql_sdl(
            "type A implements Missing { a: Int } union U = A | Gone type Query { u: U a: A }"
        )
        assert {e.key for e in surface.endpoints} == {
            "POST /graphql#query.u",
            "POST /graphql#query.a",
        }
