"""Tests for baseline request building and payload injection (``chaos_kitten.planning.requests``)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from chaos_kitten.ingest import parse_graphql_sdl, parse_openapi
from chaos_kitten.models import (
    ApiSurface,
    Endpoint,
    FormBody,
    GraphQLBody,
    InjectionPoint,
    JsonBody,
    MultipartBody,
    Parameter,
    ParamLocation,
    RawBody,
    RequestBody,
    RequestSpec,
    SecurityScheme,
)
from chaos_kitten.planning import (
    build_baseline_request,
    inject,
    injection_points,
    is_destructive,
    with_identity,
    without_auth,
    writes_existing_object,
)
from chaos_kitten.planning.requests import (
    body_example,
    is_create_mutation,
    point_value,
    to_text,
    to_xml,
)

P = ParamLocation


def ep(method: str = "GET", path: str = "/x", **kw: Any) -> Endpoint:
    return Endpoint(method=method, path=path, **kw)


def param(
    name: str, location: ParamLocation, schema: dict[str, Any] | None = None, **kw: Any
) -> Parameter:
    return Parameter(
        name=name, location=location, schema=schema or {"type": "string"}, **kw
    )


def json_ep(
    schema: dict[str, Any],
    example: Any = None,
    media: str = "application/json",
    method: str = "POST",
) -> Endpoint:
    return ep(
        method,
        "/x",
        request_body=RequestBody(media_type=media, schema=schema, example=example),
    )


def point(
    location: ParamLocation, name: str, json_type: str = "string"
) -> InjectionPoint:
    return InjectionPoint(location=location, name=name, json_type=json_type)


def labels(points: list[InjectionPoint]) -> list[tuple[str, str, str]]:
    return [(p.location.value, p.name, p.json_type) for p in points]


USER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["name"],
    "properties": {
        "id": {"type": "integer", "readOnly": True},
        "name": {"type": "string"},
        "password": {"type": "string", "writeOnly": True},
        "age": {"type": "integer", "minimum": 18},
        "address": {
            "type": "object",
            "properties": {"city": {"type": "string"}, "zip": {"type": "string"}},
        },
        "tags": {"type": "array", "items": {"type": "string"}},
        "a/b": {"type": "string"},
        "m~n": {"type": "boolean"},
    },
}


# --------------------------------------------------------------------------- baseline


class TestBaselinePathAndQuery:
    def test_path_values_precedence(self) -> None:
        endpoint = ep(
            path="/users/{id}/posts/{post}/{undeclared}",
            parameters=[
                param("id", P.PATH, {"type": "integer"}, required=True, example=7),
                param(
                    "post", P.PATH, {"type": "string", "format": "uuid"}, required=True
                ),
            ],
        )
        request = build_baseline_request(endpoint)
        assert request.path_params == {
            "id": "7",
            "post": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "undeclared": "1",
        }
        request = build_baseline_request(
            endpoint, path_values={"id": "42", "undeclared": "u"}
        )
        assert request.path_params["id"] == "42"
        assert request.path_params["undeclared"] == "u"
        assert request.path == "/users/{id}/posts/{post}/{undeclared}"

    def test_base_path_is_prefixed(self) -> None:
        request = build_baseline_request(ep(path="/pets", base_path="/v1"))
        assert request.path == "/v1/pets"

    def test_query_parameters_including_optional(self) -> None:
        endpoint = ep(
            parameters=[
                param("q", P.QUERY, required=True),
                param("page", P.QUERY, {"type": "integer"}),
                param(
                    "status",
                    P.QUERY,
                    {"type": "string", "enum": ["admin", "available"]},
                ),
            ]
        )
        assert build_baseline_request(endpoint).query == [
            ("q", "kitten"),
            ("page", "1"),
            ("status", "available"),
        ]

    @pytest.mark.parametrize(
        ("schema", "expected"),
        [
            ({"type": "array", "items": {"type": "string"}}, [("ids", "test")]),
            (
                {"type": "array", "minItems": 2, "items": {"type": "integer"}},
                [("ids", "1"), ("ids", "1")],
            ),
            (
                {
                    "type": "array",
                    "minItems": 2,
                    "items": {"type": "integer"},
                    "x-explode": False,
                },
                [("ids", "1,1")],
            ),
            (
                {
                    "type": "array",
                    "minItems": 2,
                    "items": {"type": "integer"},
                    "x-style": "pipeDelimited",
                    "x-explode": False,
                },
                [("ids", "1|1")],
            ),
            (
                {
                    "type": "array",
                    "minItems": 2,
                    "items": {"type": "integer"},
                    "x-collection-format": "csv",
                },
                [("ids", "1,1")],
            ),
            (
                {
                    "type": "array",
                    "minItems": 2,
                    "items": {"type": "integer"},
                    "x-collection-format": "multi",
                },
                [("ids", "1"), ("ids", "1")],
            ),
            (
                {
                    "type": "object",
                    "properties": {"a": {"type": "integer"}},
                    "x-style": "deepObject",
                },
                [("ids[a]", "1")],
            ),
            (
                {"type": "object", "properties": {"a": {"type": "integer"}}},
                [("a", "1")],
            ),
            (
                {
                    "type": "object",
                    "properties": {"a": {"type": "integer"}},
                    "x-explode": False,
                },
                [("ids", "a,1")],
            ),
        ],
    )
    def test_query_styles(
        self, schema: dict[str, Any], expected: list[tuple[str, str]]
    ) -> None:
        assert (
            build_baseline_request(ep(parameters=[param("ids", P.QUERY, schema)])).query
            == expected
        )

    def test_query_value_types(self) -> None:
        endpoint = ep(
            parameters=[
                param("flag", P.QUERY, {"type": "boolean"}),
                param("ratio", P.QUERY, {"type": "number"}),
            ]
        )
        assert build_baseline_request(endpoint).query == [
            ("flag", "false"),
            ("ratio", "1.5"),
        ]

    def test_api_key_query_param_is_excluded(self) -> None:
        surface = ApiSurface(
            security_schemes={
                "k": SecurityScheme(
                    name="k", type="apiKey", location=P.QUERY, param_name="API_KEY"
                )
            }
        )
        endpoint = ep(parameters=[param("api_key", P.QUERY), param("q", P.QUERY)])
        assert build_baseline_request(endpoint, surface=surface).query == [
            ("q", "kitten")
        ]
        # without the surface the declared parameter is an ordinary one
        assert [k for k, _ in build_baseline_request(endpoint).query] == [
            "api_key",
            "q",
        ]


class TestBaselineHeadersAndCookies:
    def test_required_or_explicit_only(self) -> None:
        endpoint = ep(
            parameters=[
                param(
                    "X-Request-Id",
                    P.HEADER,
                    {"type": "string", "format": "uuid"},
                    required=True,
                ),
                param("X-Optional", P.HEADER),
                param("X-Version", P.HEADER, {"type": "string", "default": "2"}),
                param("lang", P.COOKIE, required=True),
                param("theme", P.COOKIE, example="dark"),
                param("unused", P.COOKIE),
            ]
        )
        request = build_baseline_request(endpoint)
        assert request.headers == {
            "X-Request-Id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "X-Version": "2",
        }
        assert request.cookies == {"lang": "en", "theme": "dark"}

    @pytest.mark.parametrize(
        "name",
        [
            "Authorization",
            "X-API-Key",
            "X-Auth-Token",
            "Cookie",
            "Host",
            "Content-Length",
        ],
    )
    def test_credential_and_transport_headers_are_never_sent(self, name: str) -> None:
        request = build_baseline_request(
            ep(parameters=[param(name, P.HEADER, required=True)])
        )
        assert request.headers == {}

    def test_secret_cookies_and_scheme_headers(self) -> None:
        surface = ApiSurface(
            security_schemes={
                "h": SecurityScheme(
                    name="h",
                    type="apiKey",
                    location=P.HEADER,
                    param_name="X-Tenant-Key",
                )
            }
        )
        endpoint = ep(
            parameters=[
                param("session_id", P.COOKIE, required=True),
                param("x-tenant-key", P.HEADER, required=True),
            ]
        )
        request = build_baseline_request(endpoint, surface=surface)
        assert request.cookies == {}
        assert request.headers == {}

    def test_header_array_uses_simple_style(self) -> None:
        endpoint = ep(
            parameters=[
                param(
                    "X-Ids",
                    P.HEADER,
                    {"type": "array", "items": {"type": "integer"}, "minItems": 2},
                    required=True,
                )
            ]
        )
        assert build_baseline_request(endpoint).headers == {"X-Ids": "1,1"}


class TestBaselineBodies:
    def test_json_body_excludes_read_only_and_overlays_example(self) -> None:
        endpoint = json_ep(
            USER_SCHEMA,
            example={"id": 999, "name": "Whiskers", "unknown": "dropped", "age": None},
        )
        request = build_baseline_request(endpoint)
        assert isinstance(request.body, JsonBody)
        value = request.body.value
        assert "id" not in value and "unknown" not in value
        assert value["name"] == "Whiskers"
        assert value["age"] == 30  # null example ignored: the field is not nullable
        assert value["password"] == "Kitten-Passw0rd!"  # writeOnly fields are sent
        assert request.headers == {}

    def test_vendor_json_sets_content_type(self) -> None:
        request = build_baseline_request(
            json_ep(
                {"type": "object", "properties": {"a": {"type": "string"}}},
                media="application/vnd.api+json",
            )
        )
        assert isinstance(request.body, JsonBody)
        assert request.headers == {"Content-Type": "application/vnd.api+json"}

    def test_wildcard_media_is_json(self) -> None:
        request = build_baseline_request(json_ep({"type": "object"}, media="*/*"))
        assert isinstance(request.body, JsonBody)
        assert request.headers == {}

    def test_form_body(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "username": {"type": "string"},
                "roles": {"type": "array", "items": {"type": "string"}},
            },
        }
        request = build_baseline_request(
            json_ep(schema, media="application/x-www-form-urlencoded")
        )
        assert request.body == FormBody(
            fields=[("username", "chaoskitten"), ("roles", "test")]
        )

    def test_multipart_body(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "file": {"type": "string", "format": "binary"},
                "caption": {"type": "string"},
                "extra": {
                    "type": "array",
                    "items": {"type": "string", "format": "binary"},
                },
            },
        }
        request = build_baseline_request(json_ep(schema, media="multipart/form-data"))
        assert isinstance(request.body, MultipartBody)
        assert request.body.fields == [("caption", "test")]
        assert [f.field for f in request.body.files] == ["file", "extra"]

    def test_multipart_without_schema_uploads_a_file(self) -> None:
        request = build_baseline_request(json_ep({}, media="multipart/form-data"))
        assert isinstance(request.body, MultipartBody)
        assert [f.field for f in request.body.files] == ["file"]

    def test_xml_body(self) -> None:
        schema = {
            "type": "object",
            "xml": {"name": "pet"},
            "properties": {
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
        }
        request = build_baseline_request(json_ep(schema, media="application/xml"))
        assert isinstance(request.body, RawBody)
        assert request.body.content_type == "application/xml"
        root = ET.fromstring(request.body.content.split("?>", 1)[1])
        assert root.tag == "pet"
        assert root.findtext("name") == "Chaos Kitten"

    @pytest.mark.parametrize(
        ("media", "schema", "content"),
        [
            (
                "application/octet-stream",
                {"type": "string", "format": "binary"},
                "chaos kitten test file\n",
            ),
            ("text/plain", {"type": "string"}, "test"),
            (
                "text/csv",
                {"type": "object", "properties": {"a": {"type": "integer"}}},
                '{"a":1}',
            ),
        ],
    )
    def test_raw_bodies(self, media: str, schema: dict[str, Any], content: str) -> None:
        request = build_baseline_request(json_ep(schema, media=media))
        assert request.body == RawBody(content=content, content_type=media)

    def test_graphql_body(self) -> None:
        surface = parse_graphql_sdl(
            "type Query { cat(id: ID!, first: Int = 10): String  ping: String }"
        )
        cat, ping = surface.endpoints
        request = build_baseline_request(cat)
        assert isinstance(request.body, GraphQLBody)
        assert request.body.operation_name == "Cat"
        assert request.body.variables == {"id": "1", "first": 10}
        assert request.method == "POST" and request.path == "/graphql"
        ping_body = build_baseline_request(ping).body
        assert isinstance(ping_body, GraphQLBody)
        assert ping_body.variables is None

    def test_no_body(self) -> None:
        assert build_baseline_request(ep()).body is None

    def test_tags_and_identity(self) -> None:
        request = build_baseline_request(ep(path="/users/{id}"))
        assert request.tags == {"endpoint": "GET /users/{id}"}
        assert request.identity == "default"

    def test_from_parsed_petstore(self) -> None:
        from tests.ingest.test_openapi import parse_fixture

        surface = parse_fixture("petstore-3.0.yaml")
        get_pets = surface.find("GET", "/pets")
        assert get_pets is not None
        request = build_baseline_request(get_pets, surface=surface)
        assert "Authorization" not in request.headers
        assert ("status", "available") in request.query
        assert ("limit", "10") in request.query
        create = surface.find("POST", "/pets")
        assert create is not None
        body = build_baseline_request(create, surface=surface).body
        assert isinstance(body, JsonBody)
        assert body.value["name"] == "Whiskers"
        assert body.value["role"] == "user"
        assert (
            "id" not in body.value
            and "createdAt" not in body.value
            and "unknown" not in body.value
        )


class TestBodyExample:
    def test_scalar_examples(self) -> None:
        assert (
            body_example(RequestBody(schema={"type": "string"}, example="hello"))
            == "hello"
        )
        assert (
            body_example(RequestBody(schema={"type": "integer"}, example="nope")) == 1
        )
        assert body_example(RequestBody(schema={}, example=[1, 2])) == [1, 2]

    def test_nullable_example_is_kept(self) -> None:
        schema = {
            "type": "object",
            "properties": {"note": {"type": "string", "nullable": True}},
        }
        assert body_example(RequestBody(schema=schema, example={"note": None})) == {
            "note": None
        }

    def test_example_is_not_shared(self) -> None:
        body = RequestBody(
            schema={"type": "object", "properties": {"a": {"type": "array"}}},
            example={"a": [1]},
        )
        first = body_example(body)
        first["a"].append(2)
        assert body.example == {"a": [1]}


class TestDestructive:
    @pytest.mark.parametrize(
        ("endpoint", "expected"),
        [
            (ep("DELETE", "/users/{id}"), True),
            (ep("POST", "/users/{id}/delete"), True),
            (ep("POST", "/users/{id}/purge-cache", operation_id="purgeCache"), True),
            (ep("PUT", "/users", operation_id="removeUsers"), True),
            (ep("POST", "/users"), False),
            # A GET whose path names a destructive verb is treated as destructive: many
            # real APIs mutate on GET, and non-destructive mode must fail closed.
            (ep("GET", "/delete"), True),
            (ep("POST", "/deleted-items"), False),
            (ep("POST", "/users/{delete}"), False),
            (ep("PATCH", "/u", operation_id="updateUser"), False),
        ],
    )
    def test_rest(self, endpoint: Endpoint, expected: bool) -> None:
        assert is_destructive(endpoint) is expected
        assert build_baseline_request(endpoint).destructive is expected

    def test_graphql(self) -> None:
        surface = parse_graphql_sdl(
            "type Query { deleteLog: Int } type Mutation { deleteCat(id: ID!): Boolean  createCat: Int  dropTable: Int }"
        )
        flags = {e.graphql.field_name: is_destructive(e) for e in surface.endpoints}  # type: ignore[union-attr]
        assert flags == {
            "deleteLog": False,
            "deleteCat": True,
            "createCat": False,
            "dropTable": True,
        }


class TestWritesExistingObject:
    """Safe mode keeps fuzzing / privilege probes off updates of existing objects."""

    @pytest.mark.parametrize(
        ("endpoint", "expected"),
        [
            (ep("PUT", "/users/{id}"), True),
            (ep("PATCH", "/users/{id}"), True),
            (ep("PUT", "/settings"), True),
            (ep("POST", "/users"), False),
            (ep("GET", "/users/{id}"), False),
            (ep("DELETE", "/users/{id}"), False),  # is_destructive covers it
        ],
    )
    def test_rest(self, endpoint: Endpoint, expected: bool) -> None:
        assert writes_existing_object(endpoint) is expected

    def test_graphql_only_create_mutations_are_new_objects(self) -> None:
        surface = parse_graphql_sdl(
            "type Query { user(id: ID!): Int } type Mutation { createUser: Int "
            "productCreate: Int signUp: Int updateUser: Int setRole: Int "
            "createOrUpdateUser: Int addRoleToUser: Int renameThing: Int }"
        )
        flags = {
            e.graphql.field_name: writes_existing_object(e)  # type: ignore[union-attr]
            for e in surface.endpoints
        }
        assert flags == {
            "user": False,
            "createUser": False,
            "productCreate": False,
            "signUp": False,
            "updateUser": True,
            "setRole": True,
            "createOrUpdateUser": True,
            "addRoleToUser": True,
            "renameThing": True,
        }

    def test_unknown_mutation_names_count_as_updates(self) -> None:
        assert not is_create_mutation("frobnicate")
        assert not is_create_mutation("")


# --------------------------------------------------------------------------- injection points


class TestInjectionPoints:
    def test_every_location(self) -> None:
        endpoint = ep(
            "POST",
            "/users/{id}",
            parameters=[
                param("id", P.PATH, {"type": "integer"}, required=True),
                param("q", P.QUERY),
                param("opt", P.QUERY, {"type": "boolean"}),
                param("X-Trace", P.HEADER),
                param("Authorization", P.HEADER),
                param("lang", P.COOKIE),
            ],
            request_body=RequestBody(schema=USER_SCHEMA),
        )
        request = build_baseline_request(endpoint)
        request.query.append(("undeclared", "1"))
        result = labels(injection_points(endpoint, request))
        assert result[:6] == [
            ("path", "id", "integer"),
            ("query", "q", "string"),
            ("query", "opt", "boolean"),
            ("query", "undeclared", "string"),
            ("header", "X-Trace", "string"),
            ("cookie", "lang", "string"),
        ]
        body = result[6:]
        assert ("body", "/name", "string") in body
        assert ("body", "/age", "integer") in body
        assert ("body", "/address/city", "string") in body
        assert ("body", "/tags/0", "string") in body
        assert ("body", "/a~1b", "string") in body
        assert ("body", "/m~0n", "boolean") in body
        assert not any(
            name == "/id" for _, name, _ in body
        )  # readOnly: not in the body
        assert not any(name.lower() == "authorization" for _, name, _ in result)

    def test_api_key_params_are_not_points(self) -> None:
        surface = ApiSurface(
            security_schemes={
                "k": SecurityScheme(
                    name="k", type="apiKey", location=P.QUERY, param_name="key"
                )
            }
        )
        endpoint = ep(parameters=[param("key", P.QUERY), param("q", P.QUERY)])
        request = build_baseline_request(endpoint)
        assert labels(injection_points(endpoint, request, surface=surface)) == [
            ("query", "q", "string")
        ]

    def test_arrays_are_capped_and_nested(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 5,
                    "items": {
                        "type": "object",
                        "properties": {"id": {"type": "integer"}},
                    },
                }
            },
        }
        endpoint = json_ep(schema)
        points = labels(injection_points(endpoint, build_baseline_request(endpoint)))
        assert points == [
            ("body", "/items/0/id", "integer"),
            ("body", "/items/1/id", "integer"),
            ("body", "/items/2/id", "integer"),
        ]

    def test_scalar_and_empty_json_bodies(self) -> None:
        endpoint = json_ep({"type": "string"})
        assert labels(injection_points(endpoint, build_baseline_request(endpoint))) == [
            ("body", "", "string")
        ]
        endpoint = json_ep({"type": "object"})
        assert labels(injection_points(endpoint, build_baseline_request(endpoint))) == [
            ("body", "", "object")
        ]

    def test_form_and_multipart(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "age": {"type": "integer"},
                "avatar": {"type": "string", "format": "binary"},
            },
        }
        form = json_ep(schema, media="application/x-www-form-urlencoded")
        assert labels(injection_points(form, build_baseline_request(form))) == [
            ("body", "age", "integer"),
            ("body", "avatar", "file"),
        ]
        multipart = json_ep(schema, media="multipart/form-data")
        assert labels(
            injection_points(multipart, build_baseline_request(multipart))
        ) == [("body", "age", "integer"), ("body", "avatar", "file")]

    def test_graphql_variables(self) -> None:
        surface = parse_graphql_sdl(
            "input F { name: String!, n: Int! } type Query { cats(filter: F!, first: Int = 3): String }"
        )
        endpoint = surface.endpoints[0]
        points = labels(injection_points(endpoint, build_baseline_request(endpoint)))
        assert points == [
            ("body", "/filter/name", "string"),
            ("body", "/filter/n", "integer"),
            ("body", "/first", "integer"),
        ]

    def test_xml_and_raw(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "owner": {
                    "type": "object",
                    "properties": {"email": {"type": "string"}},
                },
            },
        }
        endpoint = json_ep(schema, media="application/xml")
        points = labels(injection_points(endpoint, build_baseline_request(endpoint)))
        assert points == [
            ("body", "", "string"),
            ("body", "/request/name", "string"),
            ("body", "/request/owner/email", "string"),
        ]
        raw = json_ep({"type": "string"}, media="text/plain")
        assert labels(injection_points(raw, build_baseline_request(raw))) == [
            ("body", "", "string")
        ]

    def test_xml_with_dtd_yields_no_element_points(self) -> None:
        endpoint = json_ep({"type": "string"}, media="application/xml")
        request = RequestSpec(
            method="POST",
            path="/x",
            body=RawBody(
                content='<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>',
                content_type="application/xml",
            ),
        )
        assert labels(injection_points(endpoint, request)) == [("body", "", "string")]

    def test_point_count_is_capped(self) -> None:
        schema = {
            "type": "object",
            "properties": {f"p{i}": {"type": "string"} for i in range(60)},
        }
        wide = {
            "type": "object",
            "properties": {f"o{i}": schema for i in range(20)},
            "required": [f"o{i}" for i in range(20)],
        }
        endpoint = json_ep(wide)
        request = build_baseline_request(endpoint)
        assert len(injection_points(endpoint, request)) <= 500

    def test_parsed_swagger_points(self) -> None:
        from tests.ingest.test_openapi import parse_fixture

        surface = parse_fixture("swagger-2.0.json")
        products = surface.find("GET", "/products")
        assert products is not None
        points = labels(
            injection_points(
                products,
                build_baseline_request(products, surface=surface),
                surface=surface,
            )
        )
        assert ("query", "page", "integer") in points
        assert ("query", "tags", "array") in points


# --------------------------------------------------------------------------- inject


@pytest.fixture
def full_request() -> RequestSpec:
    return RequestSpec(
        method="POST",
        path="/users/{id}",
        path_params={"id": "7"},
        query=[("q", "kitten"), ("page", "1")],
        headers={"X-Trace": "abc", "Authorization": "Bearer t"},
        cookies={"lang": "en"},
        body=JsonBody(
            value={
                "user": {"email": "a@b.c", "tags": ["x", "y"]},
                "a/b": 1,
                "m~n": True,
            }
        ),
    )


class TestInject:
    @pytest.mark.parametrize(
        ("pt", "check"),
        [
            (point(P.PATH, "id"), lambda r: r.path_params["id"] == "PAYLOAD"),
            (
                point(P.QUERY, "q"),
                lambda r: r.query == [("q", "PAYLOAD"), ("page", "1")],
            ),
            (point(P.HEADER, "x-trace"), lambda r: r.headers["X-Trace"] == "PAYLOAD"),
            (point(P.COOKIE, "lang"), lambda r: r.cookies["lang"] == "PAYLOAD"),
            (
                point(P.BODY, "/user/email"),
                lambda r: r.body.value["user"]["email"] == "PAYLOAD",
            ),
            (
                point(P.BODY, "/user/tags/1"),
                lambda r: r.body.value["user"]["tags"] == ["x", "PAYLOAD"],
            ),
            (point(P.BODY, "/a~1b"), lambda r: r.body.value["a/b"] == "PAYLOAD"),
            (point(P.BODY, "/m~0n"), lambda r: r.body.value["m~n"] == "PAYLOAD"),
            (
                point(P.BODY, "/user/tags/-"),
                lambda r: r.body.value["user"]["tags"] == ["x", "y", "PAYLOAD"],
            ),
            (point(P.BODY, "/new"), lambda r: r.body.value["new"] == "PAYLOAD"),
            (point(P.BODY, ""), lambda r: r.body.value == "PAYLOAD"),
        ],
    )
    def test_replace_everywhere_is_pure(
        self, full_request: RequestSpec, pt: InjectionPoint, check: Any
    ) -> None:
        snapshot = full_request.model_dump()
        result = inject(full_request, pt, "PAYLOAD")
        assert check(result)
        assert full_request.model_dump() == snapshot
        assert result is not full_request

    @pytest.mark.parametrize(
        ("pt", "check"),
        [
            (point(P.PATH, "id"), lambda r: r.path_params["id"] == "7'"),
            (point(P.QUERY, "q"), lambda r: r.query[0] == ("q", "kitten'")),
            (point(P.HEADER, "X-Trace"), lambda r: r.headers["X-Trace"] == "abc'"),
            (point(P.COOKIE, "lang"), lambda r: r.cookies["lang"] == "en'"),
            (
                point(P.BODY, "/user/email"),
                lambda r: r.body.value["user"]["email"] == "a@b.c'",
            ),
            (point(P.BODY, "/m~0n"), lambda r: r.body.value["m~n"] == "true'"),
            (point(P.BODY, "/missing"), lambda r: r.body.value["missing"] == "'"),
        ],
    )
    def test_append(
        self, full_request: RequestSpec, pt: InjectionPoint, check: Any
    ) -> None:
        assert check(inject(full_request, pt, "'", mode="append"))

    def test_json_payloads_keep_their_type(self, full_request: RequestSpec) -> None:
        payload: dict[str, Any] = {"$ne": None}
        result = inject(full_request, point(P.BODY, "/user/email"), payload)
        assert isinstance(result.body, JsonBody)
        assert result.body.value["user"]["email"] == {"$ne": None}
        payload["$ne"] = "mutated"
        assert result.body.value["user"]["email"] == {"$ne": None}
        query = inject(full_request, point(P.QUERY, "q"), {"$ne": None})
        assert query.query[0] == ("q", '{"$ne":null}')

    def test_non_string_payload_text(self, full_request: RequestSpec) -> None:
        assert inject(full_request, point(P.PATH, "id"), 5).path_params["id"] == "5"
        assert (
            inject(full_request, point(P.HEADER, "X-Trace"), True).headers["X-Trace"]
            == "true"
        )
        assert inject(full_request, point(P.QUERY, "q"), None).query[0] == ("q", "")

    def test_missing_parameters_are_added(self, full_request: RequestSpec) -> None:
        assert inject(full_request, point(P.QUERY, "debug"), "1").query[-1] == (
            "debug",
            "1",
        )
        assert (
            inject(full_request, point(P.HEADER, "X-New"), "v").headers["X-New"] == "v"
        )
        assert inject(full_request, point(P.COOKIE, "c"), "v").cookies["c"] == "v"
        assert (
            inject(full_request, point(P.PATH, "other"), "v").path_params["other"]
            == "v"
        )

    def test_duplicate_query_keys_replace_the_first(self) -> None:
        request = RequestSpec(
            method="GET", path="/", query=[("ids", "1"), ("ids", "2")]
        )
        assert inject(request, point(P.QUERY, "ids"), "X").query == [
            ("ids", "X"),
            ("ids", "2"),
        ]

    def test_bare_body_name_is_a_top_level_member(
        self, full_request: RequestSpec
    ) -> None:
        result = inject(full_request, point(P.BODY, "user"), "flat")
        assert isinstance(result.body, JsonBody)
        assert result.body.value["user"] == "flat"

    def test_invalid_pointers_raise_value_error(
        self, full_request: RequestSpec
    ) -> None:
        with pytest.raises(ValueError, match="JSON pointer"):
            inject(full_request, point(P.BODY, "/user/tags/9"), "x")
        with pytest.raises(ValueError, match="JSON pointer"):
            inject(full_request, point(P.BODY, "/user/tags/abc"), "x")

    def test_invalid_mode(self, full_request: RequestSpec) -> None:
        with pytest.raises(ValueError, match="mode"):
            inject(full_request, point(P.QUERY, "q"), "x", mode="prepend")  # type: ignore[arg-type]

    def test_no_body_creates_one(self) -> None:
        request = RequestSpec(method="POST", path="/")
        json_result = inject(request, point(P.BODY, "/a/b"), 1)
        assert json_result.body == JsonBody(value={"a": {"b": 1}})
        form_result = inject(request, point(P.BODY, "field"), "v")
        assert form_result.body == FormBody(fields=[("field", "v")])
        assert request.body is None

    def test_form_body(self) -> None:
        request = RequestSpec(
            method="POST",
            path="/",
            body=FormBody(fields=[("user", "alice"), ("pw", "x")]),
        )
        assert inject(
            request, point(P.BODY, "user"), "'", mode="append"
        ).body == FormBody(fields=[("user", "alice'"), ("pw", "x")])
        assert inject(request, point(P.BODY, "/user"), "R").body == FormBody(
            fields=[("user", "R"), ("pw", "x")]
        )
        assert inject(request, point(P.BODY, "new"), {"a": 1}).body == FormBody(
            fields=[("user", "alice"), ("pw", "x"), ("new", '{"a":1}')]
        )

    def test_multipart_body(self) -> None:
        endpoint = json_ep(
            {
                "type": "object",
                "properties": {
                    "caption": {"type": "string"},
                    "file": {"type": "string", "format": "binary"},
                },
            },
            media="multipart/form-data",
        )
        request = build_baseline_request(endpoint)
        result = inject(request, point(P.BODY, "caption"), "<svg onload=alert(1)>")
        assert isinstance(result.body, MultipartBody)
        assert result.body.fields == [("caption", "<svg onload=alert(1)>")]
        file_result = inject(
            request, point(P.BODY, "file"), "<?php system($_GET[c]); ?>"
        )
        assert isinstance(file_result.body, MultipartBody)
        assert file_result.body.files[0].content == "<?php system($_GET[c]); ?>"
        assert isinstance(request.body, MultipartBody)
        assert request.body.files[0].content == "chaos kitten test file\n"

    def test_graphql_variables(self) -> None:
        surface = parse_graphql_sdl("type Query { user(id: ID!): String }")
        request = build_baseline_request(surface.endpoints[0])
        result = inject(request, point(P.BODY, "/id"), "1 OR 1=1")
        assert isinstance(result.body, GraphQLBody)
        assert result.body.variables == {"id": "1 OR 1=1"}
        assert result.body.query == request.body.query  # type: ignore[union-attr]
        assert request.body.variables == {"id": "1"}  # type: ignore[union-attr]

    def test_xml_body(self) -> None:
        content = to_xml({"name": "Tom", "owner": {"email": "a@b.c"}})
        request = RequestSpec(
            method="POST",
            path="/",
            body=RawBody(content=content, content_type="application/xml"),
        )
        result = inject(request, point(P.BODY, "/request/owner/email"), "<&>")
        assert isinstance(result.body, RawBody)
        assert result.body.content.startswith('<?xml version="1.0"')
        assert (
            ET.fromstring(result.body.content.split("?>", 1)[1]).findtext("owner/email")
            == "<&>"
        )
        appended = inject(request, point(P.BODY, "/request/name"), "'", mode="append")
        assert "<name>Tom'</name>" in appended.body.content  # type: ignore[union-attr]
        whole = inject(request, point(P.BODY, ""), "<!DOCTYPE x>")
        assert whole.body.content == "<!DOCTYPE x>"  # type: ignore[union-attr]

    @pytest.mark.parametrize(
        "name", ["/request/missing", "/other/name", "/request/*", "/request/.."]
    )
    def test_xml_missing_element(self, name: str) -> None:
        request = RequestSpec(
            method="POST",
            path="/",
            body=RawBody(
                content=to_xml({"name": "Tom"}), content_type="application/xml"
            ),
        )
        with pytest.raises(ValueError, match="not found"):
            inject(request, point(P.BODY, name), "x")

    def test_xml_with_dtd_is_never_reparsed(self) -> None:
        content = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><r><a>&e;</a></r>'
        request = RequestSpec(
            method="POST",
            path="/",
            body=RawBody(content=content, content_type="application/xml"),
        )
        with pytest.raises(ValueError, match="DTD"):
            inject(request, point(P.BODY, "/r/a"), "x")

    def test_raw_body(self) -> None:
        request = RequestSpec(
            method="POST",
            path="/",
            body=RawBody(content="hello", content_type="text/plain"),
        )
        assert inject(
            request, point(P.BODY, ""), " world", mode="append"
        ).body == RawBody(content="hello world", content_type="text/plain")


@settings(max_examples=100, deadline=None)
@given(
    st.lists(st.text(min_size=1, max_size=6), min_size=1, max_size=4),
    st.one_of(
        st.text(max_size=10),
        st.integers(),
        st.none(),
        st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
    ),
)
def test_inject_round_trip_for_arbitrary_keys(keys: list[str], payload: Any) -> None:
    from chaos_kitten.ingest.jsonpointer import join_pointer, resolve_pointer

    value: Any = "leaf"
    for key in reversed(keys):
        value = {key: value}
    request = RequestSpec(method="POST", path="/", body=JsonBody(value=value))
    pointer = join_pointer(keys)
    result = inject(request, point(P.BODY, pointer), payload)
    assert isinstance(result.body, JsonBody)
    assert resolve_pointer(result.body.value, keys) == payload
    assert resolve_pointer(request.body.value, keys) == "leaf"  # type: ignore[union-attr]


# --------------------------------------------------------------------------- identities


class TestIdentities:
    def test_without_auth_strips_every_credential(self) -> None:
        request = RequestSpec(
            method="GET",
            path="/",
            identity="alice",
            headers={
                "Authorization": "Bearer x",
                "proxy-authorization": "Basic y",
                "Cookie": "sid=1",
                "X-API-Key": "k",
                "X-Trace": "t",
            },
            cookies={"session": "s", "theme": "dark"},
            query=[("access_token", "a"), ("q", "kitten")],
        )
        result = without_auth(request)
        assert result.identity is None
        assert result.headers == {"X-Trace": "t"}
        assert result.cookies == {"theme": "dark"}
        assert result.query == [("q", "kitten")]
        assert request.identity == "alice"
        assert "Authorization" in request.headers

    def test_with_identity(self) -> None:
        request = RequestSpec(method="GET", path="/")
        result = with_identity(request, "bob")
        assert result.identity == "bob"
        assert request.identity == "default"
        assert with_identity(without_auth(request), "alice").identity == "alice"

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_with_identity_rejects_empty(self, bad: Any) -> None:
        with pytest.raises(ValueError):
            with_identity(RequestSpec(method="GET", path="/"), bad)


# --------------------------------------------------------------------------- helpers


class TestHelpers:
    @pytest.mark.parametrize(
        ("value", "text"),
        [
            ("s", "s"),
            (True, "true"),
            (False, "false"),
            (None, ""),
            (3, "3"),
            (1.5, "1.5"),
            ({"a": [1]}, '{"a":[1]}'),
            (["é"], '["é"]'),
        ],
    )
    def test_to_text(self, value: Any, text: str) -> None:
        assert to_text(value) == text

    def test_to_xml_escapes_and_sanitizes(self) -> None:
        xml = to_xml(
            {"a b": "<script>&", "1st": 1, "xmlns": "x", "list": [1, 2]}, root="my root"
        )
        body = xml.split("?>", 1)[1]
        root = ET.fromstring(body)
        assert root.tag == "my_root"
        assert root.findtext("a_b") == "<script>&"
        assert root.find("_1st") is not None
        assert root.find("_xmlns") is not None
        assert [e.text for e in root.findall("list")] == ["1", "2"]
        assert "<!DOCTYPE" not in xml

    def test_to_xml_depth_is_bounded(self) -> None:
        value: Any = "leaf"
        for _ in range(200):
            value = {"n": value}
        to_xml(value)

    def test_parse_openapi_integration(self) -> None:
        doc = {
            "openapi": "3.0.0",
            "components": {
                "securitySchemes": {
                    "key": {"type": "apiKey", "in": "header", "name": "X-Key"}
                }
            },
            "paths": {
                "/items/{itemId}": {
                    "post": {
                        "parameters": [
                            {
                                "name": "itemId",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "integer", "minimum": 100},
                            },
                            {
                                "name": "X-Key",
                                "in": "header",
                                "required": True,
                                "schema": {"type": "string"},
                            },
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {
                                                "type": "string",
                                                "format": "email",
                                            }
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {},
                    }
                }
            },
        }
        surface = parse_openapi(doc)
        endpoint = surface.endpoints[0]
        request = build_baseline_request(endpoint, surface=surface)
        assert request.path_params == {"itemId": "100"}
        assert request.headers == {}
        assert request.body == JsonBody(value={"email": "kitten@example.com"})
        assert labels(injection_points(endpoint, request, surface=surface)) == [
            ("path", "itemId", "integer"),
            ("body", "/email", "string"),
        ]


# --------------------------------------------------------------------------- review regressions


def _spec(paths: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": paths,
        **extra,
    }


def _op(**fields: Any) -> dict[str, Any]:
    return {"responses": {"200": {"description": "ok"}}, **fields}


def _target(request: RequestSpec) -> str:
    """The request-target the executor would put on the wire (percent-decoded)."""
    from urllib.parse import unquote

    from chaos_kitten.http.urls import build_url

    url = build_url("http://api.test", request.path, request.path_params, request.query)
    return unquote(url.target.decode())


class TestDestructiveNaming:
    """Non-destructive mode is a hard promise: every common delete naming is caught."""

    @pytest.mark.parametrize(
        "endpoint",
        [
            ep("POST", "/graphql-ish", operation_id="productDelete"),
            ep("POST", "/users/bulk", operation_id="bulkDeleteUsers"),
            ep("POST", "/orders/{id}", operation_id="orderCancel"),
            ep("POST", "/users", operation_id="Users_Delete"),
            ep("POST", "/users", operation_id="RemoveUser"),
            ep("POST", "/api/deleteUser"),
            ep("POST", "/api/delete-account"),
            ep("POST", "/api/user/remove"),
            ep("POST", "/users.delete"),
            ep("POST", "/RemoveUser"),
            ep("POST", "/drop_table"),
            ep("POST", "/emptyTrash"),
            ep("GET", "/users/{id}/delete"),
            ep("GET", "/api/users/delete-me"),
            ep("POST", "/v1/{name}:purge"),
            ep("POST", "/v1/documents:batchDelete"),
            ep("POST", "/vms/{id}/PowerOff"),
            ep("POST", "/vms/{id}/power-off"),
            ep("POST", "/subscriptions/{id}/cancel"),
            ep("POST", "/sessions/logout"),
            ep("POST", "/tokens/{id}/revoke"),
            ep("POST", "/accounts/{id}/terminate"),
            ep("GET", "/#Action=StopInstances"),
            ep("POST", "/?Action=TerminateInstances"),
            ep("GET", "/rpc?action=users.delete"),
            ep("PURGE", "/cache"),
            ep("DELETE", "/anything"),
        ],
        ids=lambda e: f"{e.method} {e.path} {e.operation_id or ''}".strip(),
    )
    def test_destructive(self, endpoint: Endpoint) -> None:
        assert is_destructive(endpoint) is True
        assert build_baseline_request(endpoint).destructive is True

    @pytest.mark.parametrize(
        "endpoint",
        [
            ep("GET", "/deleted-items"),
            ep("POST", "/deleted-items"),
            ep("POST", "/users/{delete}"),
            ep("PATCH", "/u", operation_id="updateUser"),
            ep("GET", "/stops"),
            ep("GET", "/bus/stops/{id}"),
            ep("GET", "/users", operation_id="listDeletedUsers"),
            ep("GET", "/reports/cancellations"),
            ep("GET", "/users", operation_id="getUser"),
            ep("GET", "/history/archived"),
            ep("GET", "/#Action=DescribeInstances"),
            ep("GET", "/v1/projects/{p}:undelete"),
            ep("POST", "/search"),
            ep("POST", "/users"),
            ep("PUT", "/users/{id}", operation_id="replaceUser"),
        ],
        ids=lambda e: f"{e.method} {e.path} {e.operation_id or ''}".strip(),
    )
    def test_not_destructive(self, endpoint: Endpoint) -> None:
        assert is_destructive(endpoint) is False

    def test_graphql_mutations_any_position(self) -> None:
        surface = parse_graphql_sdl(
            "type Query { deleteLog: Int stopwatch: Int } "
            "type Mutation { productDelete(id: ID!): Int productCreate: Int customerRemove: Int "
            "bulkDeleteUsers: Int updateUser: Int orderCancel: Int }"
        )
        flags = {e.graphql.field_name: is_destructive(e) for e in surface.endpoints}  # type: ignore[union-attr]
        assert flags == {
            "deleteLog": False,
            "stopwatch": False,
            "productDelete": True,
            "productCreate": False,
            "customerRemove": True,
            "bulkDeleteUsers": True,
            "updateUser": False,
            "orderCancel": True,
        }


class TestOperationDiscriminatorRequests:
    def test_aws_query_action_is_sent(self) -> None:
        doc = _spec(
            {
                "/#Action=StartInstances": {"post": _op()},
                "/#Action=DescribeInstances": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "Action",
                                "in": "query",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ]
                    )
                },
            }
        )
        surface = parse_openapi(doc)
        targets = {
            e.key: _target(build_baseline_request(e, surface=surface))
            for e in surface.endpoints
        }
        assert targets == {
            "POST /#Action=StartInstances": "/?Action=StartInstances",
            "GET /#Action=DescribeInstances": "/?Action=DescribeInstances",
        }

    def test_rpc_query_discriminator_with_other_params(self) -> None:
        doc = _spec(
            {
                "/rpc?action=getUser": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "id",
                                "in": "query",
                                "required": True,
                                "schema": {"type": "integer"},
                            }
                        ]
                    )
                }
            }
        )
        endpoint = parse_openapi(doc).endpoints[0]
        request = build_baseline_request(endpoint)
        assert request.query == [("id", "1"), ("action", "getUser")]
        assert request.path == "/rpc"
        assert _target(request) == "/rpc?id=1&action=getUser"

    def test_hand_built_endpoint_with_discriminator(self) -> None:
        request = build_baseline_request(ep("GET", "/api?op=list"))
        assert request.path == "/api"
        assert request.query == [("op", "list")]

    def test_plain_path_has_no_extra_query(self) -> None:
        assert build_baseline_request(ep("GET", "/api")).query == []


class TestContentParameterRequests:
    def test_json_query_parameter_is_one_pair(self) -> None:
        media = {
            "schema": {
                "type": "object",
                "properties": {"type": {"type": "string"}, "color": {"type": "string"}},
            },
            "example": {"type": "t-shirt", "color": "blue"},
        }
        doc = _spec(
            {
                "/q": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "filter",
                                "in": "query",
                                "required": True,
                                "content": {"application/json": media},
                            }
                        ]
                    )
                }
            }
        )
        request = build_baseline_request(parse_openapi(doc).endpoints[0])
        assert request.query == [("filter", '{"type":"t-shirt","color":"blue"}')]

    def test_json_query_parameter_without_example(self) -> None:
        schema = {
            "type": "object",
            "properties": {"lat": {"type": "number"}, "long": {"type": "number"}},
        }
        doc = _spec(
            {
                "/q": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "coords",
                                "in": "query",
                                "required": True,
                                "content": {"application/json": {"schema": schema}},
                            }
                        ]
                    )
                }
            }
        )
        [(name, value)] = build_baseline_request(parse_openapi(doc).endpoints[0]).query
        import json

        assert name == "coords"
        assert set(json.loads(value)) == {"lat", "long"}

    def test_json_header_parameter(self) -> None:
        media = {
            "schema": {"type": "object", "properties": {"a": {"type": "integer"}}},
            "example": {"a": 1},
        }
        doc = _spec(
            {
                "/q": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "X-Filter",
                                "in": "header",
                                "required": True,
                                "content": {"application/json": media},
                            }
                        ]
                    )
                }
            }
        )
        assert (
            build_baseline_request(parse_openapi(doc).endpoints[0]).headers["X-Filter"]
            == '{"a":1}'
        )

    def test_injection_point_targets_the_parameter(self) -> None:
        media = {"schema": {"type": "object", "properties": {"a": {"type": "string"}}}}
        doc = _spec(
            {
                "/q": {
                    "get": _op(
                        parameters=[
                            {
                                "name": "filter",
                                "in": "query",
                                "required": True,
                                "content": {"application/json": media},
                            }
                        ]
                    )
                }
            }
        )
        endpoint = parse_openapi(doc).endpoints[0]
        points = injection_points(endpoint, build_baseline_request(endpoint))
        assert any(p.location == P.QUERY and p.name == "filter" for p in points)


class TestFormEncoding:
    """Stripe-style form bodies: nested objects/arrays use bracket notation."""

    ADDRESS = {
        "type": "object",
        "properties": {"city": {"type": "string"}, "line1": {"type": "string"}},
    }

    def form_endpoint(
        self, props: dict[str, Any], encoding: dict[str, Any] | None = None
    ) -> Endpoint:
        media: dict[str, Any] = {"schema": {"type": "object", "properties": props}}
        if encoding is not None:
            media["encoding"] = encoding
        doc = _spec(
            {
                "/v1/customers": {
                    "post": _op(
                        requestBody={
                            "content": {"application/x-www-form-urlencoded": media}
                        }
                    )
                }
            }
        )
        return parse_openapi(doc).endpoints[0]

    def test_deep_object_fields(self) -> None:
        props = {
            "name": {"type": "string"},
            "address": self.ADDRESS,
            "shipping": {
                "type": "object",
                "properties": {"address": self.ADDRESS, "name": {"type": "string"}},
            },
            "expand": {"type": "array", "items": {"type": "string"}},
            "metadata": {"type": "object", "additionalProperties": {"type": "string"}},
        }
        encoding = {
            k: {"style": "deepObject", "explode": True}
            for k in ("address", "shipping", "expand", "metadata")
        }
        request = build_baseline_request(self.form_endpoint(props, encoding))
        assert isinstance(request.body, FormBody)
        names = [k for k, _ in request.body.fields]
        assert names == [
            "name",
            "address[city]",
            "address[line1]",
            "shipping[address][city]",
            "shipping[address][line1]",
            "shipping[name]",
            "expand[]",
            "metadata[key]",
        ]
        assert not any(v.startswith("{") for _, v in request.body.fields)

    def test_nested_object_defaults_to_brackets_without_encoding(self) -> None:
        request = build_baseline_request(self.form_endpoint({"address": self.ADDRESS}))
        assert isinstance(request.body, FormBody)
        assert [k for k, _ in request.body.fields] == [
            "address[city]",
            "address[line1]",
        ]

    def test_json_content_type_field(self) -> None:
        request = build_baseline_request(
            self.form_endpoint(
                {"address": self.ADDRESS},
                {"address": {"contentType": "application/json"}},
            )
        )
        assert isinstance(request.body, FormBody)
        [(name, value)] = request.body.fields
        assert name == "address" and value.startswith("{") and '"city"' in value

    def test_form_style_object_without_explode(self) -> None:
        request = build_baseline_request(
            self.form_endpoint(
                {"address": self.ADDRESS},
                {"address": {"style": "form", "explode": False}},
            )
        )
        assert isinstance(request.body, FormBody)
        [(name, value)] = request.body.fields
        assert name == "address" and value.startswith("city,")

    def test_scalar_arrays_stay_repeated_keys(self) -> None:
        props = {"roles": {"type": "array", "minItems": 2, "items": {"type": "string"}}}
        request = build_baseline_request(self.form_endpoint(props))
        assert isinstance(request.body, FormBody)
        assert [k for k, _ in request.body.fields] == ["roles", "roles"]

    def test_nested_fields_are_injectable(self) -> None:
        props = {
            "address": self.ADDRESS,
            "expand": {"type": "array", "items": {"type": "string"}},
        }
        endpoint = self.form_endpoint(
            props, {"expand": {"style": "deepObject", "explode": True}}
        )
        request = build_baseline_request(endpoint)
        points = [
            p.name for p in injection_points(endpoint, request) if p.location == P.BODY
        ]
        assert "address[city]" in points and "expand[]" in points
        injected = inject(
            request,
            InjectionPoint(location=P.BODY, name="address[city]", json_type="string"),
            "'",
        )
        assert isinstance(injected.body, FormBody)
        assert ("address[city]", "'") in injected.body.fields
        assert (
            "address[line1]",
            dict(request.body.fields)["address[line1]"],
        ) in injected.body.fields  # type: ignore[union-attr]

    def test_deep_object_query_array(self) -> None:
        params = [
            {
                "name": "expand",
                "in": "query",
                "required": True,
                "style": "deepObject",
                "explode": True,
                "schema": {"type": "array", "items": {"type": "string"}},
            }
        ]
        doc = _spec({"/v1/customers": {"get": _op(parameters=params)}})
        assert build_baseline_request(parse_openapi(doc).endpoints[0]).query == [
            ("expand[]", "test")
        ]

    def test_multipart_file_part_uses_encoding_content_type(self) -> None:
        media = {
            "schema": {
                "type": "object",
                "properties": {
                    "file": {"type": "string", "format": "binary"},
                    "doc": {"type": "string", "format": "binary"},
                    "meta": self.ADDRESS,
                },
            },
            "encoding": {
                "file": {"contentType": "image/png"},
                "doc": {"contentType": "application/pdf"},
                "meta": {"contentType": "application/json"},
            },
        }
        doc = _spec(
            {
                "/upload": {
                    "post": _op(requestBody={"content": {"multipart/form-data": media}})
                }
            }
        )
        request = build_baseline_request(parse_openapi(doc).endpoints[0])
        assert isinstance(request.body, MultipartBody)
        files = {f.field: f for f in request.body.files}
        assert files["file"].content_type == "image/png"
        assert files["file"].filename.endswith(".png")
        assert files["file"].content.encode("latin-1").startswith(b"\x89PNG\r\n\x1a\n")
        assert files["doc"].content_type == "application/pdf"
        assert files["doc"].content.startswith("%PDF-")
        meta = dict(request.body.fields)["meta"]
        assert meta.startswith("{") and '"city"' in meta

    def test_multipart_file_without_encoding_is_text(self) -> None:
        media = {
            "schema": {
                "type": "object",
                "properties": {"file": {"type": "string", "format": "binary"}},
            }
        }
        doc = _spec(
            {
                "/upload": {
                    "post": _op(requestBody={"content": {"multipart/form-data": media}})
                }
            }
        )
        request = build_baseline_request(parse_openapi(doc).endpoints[0])
        assert isinstance(request.body, MultipartBody)
        assert request.body.files[0].content_type in (
            "text/plain",
            "application/octet-stream",
        )


class TestPathStyles:
    ARR = ["blue", "black", "brown"]
    OBJ = {"R": 100, "G": 200, "B": 150}

    @staticmethod
    def endpoint(
        name: str,
        style: str | None,
        explode: bool | None,
        example: Any,
        schema: dict[str, Any],
    ) -> Endpoint:
        param_def: dict[str, Any] = {
            "name": name,
            "in": "path",
            "required": True,
            "example": example,
            "schema": schema,
        }
        if style is not None:
            param_def["style"] = style
        if explode is not None:
            param_def["explode"] = explode
        return parse_openapi(
            _spec({f"/p/{{{name}}}": {"get": _op(parameters=[param_def])}})
        ).endpoints[0]

    ARRAY = {"type": "array", "items": {"type": "string"}}
    OBJECT = {
        "type": "object",
        "properties": {
            "R": {"type": "integer"},
            "G": {"type": "integer"},
            "B": {"type": "integer"},
        },
    }

    @pytest.mark.parametrize(
        ("name", "style", "explode", "example", "schema", "expected"),
        [
            ("id", "matrix", False, 5, {"type": "integer"}, "/p/;id=5"),
            ("color", "matrix", False, ARR, ARRAY, "/p/;color=blue,black,brown"),
            (
                "color",
                "matrix",
                True,
                ARR,
                ARRAY,
                "/p/;color=blue;color=black;color=brown",
            ),
            ("color", "matrix", False, OBJ, OBJECT, "/p/;color=R,100,G,200,B,150"),
            ("color", "matrix", True, OBJ, OBJECT, "/p/;R=100;G=200;B=150"),
            ("id", "label", False, 5, {"type": "integer"}, "/p/.5"),
            # RFC 6570 / OAS 3.0.4+: {.list} is ".blue,black,brown"; {.list*} is ".blue.black.brown".
            ("color", "label", False, ARR, ARRAY, "/p/.blue,black,brown"),
            ("color", "label", True, ARR, ARRAY, "/p/.blue.black.brown"),
            ("color", "label", True, OBJ, OBJECT, "/p/.R=100.G=200.B=150"),
            ("id", None, None, 5, {"type": "integer"}, "/p/5"),
            ("color", "simple", False, ARR, ARRAY, "/p/blue,black,brown"),
            ("color", "simple", False, OBJ, OBJECT, "/p/R,100,G,200,B,150"),
            ("color", "simple", True, OBJ, OBJECT, "/p/R=100,G=200,B=150"),
        ],
    )
    def test_style(
        self,
        name: str,
        style: str | None,
        explode: bool | None,
        example: Any,
        schema: dict[str, Any],
        expected: str,
    ) -> None:
        request = build_baseline_request(
            self.endpoint(name, style, explode, example, schema)
        )
        assert _target(request) == expected

    def test_injected_value_keeps_the_style_prefix(self) -> None:
        endpoint = self.endpoint("id", "matrix", False, 5, {"type": "integer"})
        request = build_baseline_request(endpoint)
        injected = inject(
            request,
            InjectionPoint(location=P.PATH, name="id", json_type="integer"),
            "1 OR 1=1",
        )
        assert _target(injected) == "/p/;id=1 OR 1=1"

    def test_path_values_override_with_style(self) -> None:
        endpoint = self.endpoint("id", "label", False, 5, {"type": "integer"})
        assert (
            _target(build_baseline_request(endpoint, path_values={"id": "42"}))
            == "/p/.42"
        )

    def test_reserved_characters_in_values_are_encoded(self) -> None:
        from chaos_kitten.http.urls import build_url

        endpoint = self.endpoint("color", "matrix", True, ["a;b", "c/d"], self.ARRAY)
        request = build_baseline_request(endpoint)
        raw = build_url(
            "http://api.test", request.path, request.path_params, request.query
        ).target.decode()
        assert raw == "/p/;color=a%3Bb;color=c%2Fd"


# ---------------------------------------------------------------- point_value


@pytest.mark.parametrize(
    ("spec", "point", "expected"),
    [
        (
            RequestSpec(method="GET", path="/u/{id}", path_params={"id": "7"}),
            InjectionPoint(location=ParamLocation.PATH, name="id"),
            "7",
        ),
        (
            RequestSpec(method="GET", path="/s", query=[("q", "cats"), ("q", "dogs")]),
            InjectionPoint(location=ParamLocation.QUERY, name="q"),
            "cats",
        ),
        (
            RequestSpec(method="GET", path="/s", headers={"X-Trace": "abc"}),
            InjectionPoint(location=ParamLocation.HEADER, name="x-trace"),
            "abc",
        ),
        (
            RequestSpec(method="GET", path="/s", cookies={"sid": "s1"}),
            InjectionPoint(location=ParamLocation.COOKIE, name="sid"),
            "s1",
        ),
        (
            RequestSpec(
                method="POST",
                path="/mcp",
                body=JsonBody(value={"params": {"arguments": {"n": 3, "c": "Paris"}}}),
            ),
            InjectionPoint(location=ParamLocation.BODY, name="/params/arguments/n"),
            "3",
        ),
        (
            RequestSpec(method="POST", path="/f", body=FormBody(fields=[("a", "1")])),
            InjectionPoint(location=ParamLocation.BODY, name="/a"),
            "1",
        ),
        (
            RequestSpec(method="POST", path="/r", body=RawBody(content="x=1")),
            InjectionPoint(location=ParamLocation.BODY, name=""),
            "x=1",
        ),
        (
            RequestSpec(method="POST", path="/j", body=JsonBody(value={"a": None})),
            InjectionPoint(location=ParamLocation.BODY, name="/a"),
            None,
        ),
        (
            RequestSpec(method="POST", path="/j", body=JsonBody(value=[1])),
            InjectionPoint(location=ParamLocation.BODY, name="/missing/deep"),
            None,
        ),
        (
            RequestSpec(method="GET", path="/s"),
            InjectionPoint(location=ParamLocation.QUERY, name="q"),
            None,
        ),
    ],
)
def test_point_value_reads_what_inject_appends_to(
    spec: RequestSpec, point: InjectionPoint, expected: str | None
) -> None:
    assert point_value(spec, point) == expected
    if expected is not None:
        appended = inject(spec, point, "!", mode="append")
        assert point_value(appended, point) == expected + "!"
