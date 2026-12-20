"""Tests for the OpenAPI 2.0 / 3.0 / 3.1 normalizer."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.ingest import SpecError, parse_openapi, safe_load_document
from chaos_kitten.ingest.openapi import detect_openapi_version, media_rank, prefer_media
from chaos_kitten.ingest.refs import CIRCULAR_KEY
from chaos_kitten.models import ApiSurface, Endpoint, ParamLocation
from tests.ingest.conftest import fixture_path


def parse_fixture(name: str, **kwargs: Any) -> ApiSurface:
    path = fixture_path(name)
    doc = safe_load_document(path.read_text(encoding="utf-8"), source=name)
    return parse_openapi(doc, source_dir=path.parent, **kwargs)


def spec(paths: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "T", "version": "1"},
        "paths": paths,
        **extra,
    }


def op(**fields: Any) -> dict[str, Any]:
    return {"responses": {"200": {"description": "ok"}}, **fields}


def endpoint(surface: ApiSurface, method: str, path: str) -> Endpoint:
    found = surface.find(method, path)
    assert found is not None, (
        f"{method} {path} not in {[e.key for e in surface.endpoints]}"
    )
    return found


def param(ep: Endpoint, name: str, location: ParamLocation | None = None) -> Any:
    for p in ep.parameters:
        if p.name == name and (location is None or p.location == location):
            return p
    raise AssertionError(
        f"parameter {name!r} not found in {[p.name for p in ep.parameters]}"
    )


# --------------------------------------------------------------------------- versions


class TestVersions:
    @pytest.mark.parametrize(
        ("doc", "expected"),
        [
            ({"swagger": "2.0"}, "openapi-2.0"),
            ({"swagger": 2.0}, "openapi-2.0"),
            ({"openapi": "3.0.0"}, "openapi-3.0"),
            ({"openapi": "3.0"}, "openapi-3.0"),
            ({"openapi": "3.1.0"}, "openapi-3.1"),
            ({"openapi": "3.1.1"}, "openapi-3.1"),
        ],
    )
    def test_detects(self, doc: dict[str, Any], expected: str) -> None:
        assert detect_openapi_version(doc)[0] == expected

    def test_future_3x_uses_31_rules_with_warning(self) -> None:
        fmt, warnings = detect_openapi_version({"openapi": "3.2.0"})
        assert fmt == "openapi-3.1"
        assert warnings

    def test_missing_version_with_paths_assumes_30(self) -> None:
        surface = parse_openapi({"paths": {"/x": {"get": op()}}})
        assert surface.spec_format == "openapi-3.0"
        assert any("no 'openapi'" in w for w in surface.warnings)

    @pytest.mark.parametrize(
        "doc",
        [{"openapi": "4.0.0"}, {"swagger": "1.2"}, {"info": {}}, {"openapi": "banana"}],
    )
    def test_rejects(self, doc: dict[str, Any]) -> None:
        with pytest.raises(SpecError):
            parse_openapi(doc)

    def test_rejects_non_object(self) -> None:
        with pytest.raises(SpecError):
            parse_openapi([])  # type: ignore[arg-type]

    def test_fixture_versions_are_verbatim(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        assert surface.spec_format == "openapi-3.0"
        assert surface.title == "Kitten Store"
        assert surface.version == "1.10"


# --------------------------------------------------------------------------- parameters


class TestParameters:
    def test_operation_overrides_path_level(self) -> None:
        """Ported from legacy test_parameter_merging_operation_overrides_path."""
        doc = spec(
            {
                "/users/{userId}": {
                    "parameters": [
                        {
                            "name": "userId",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                            "description": "Path-level",
                        },
                        {
                            "name": "filter",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "Path-level filter parameter",
                        },
                    ],
                    "get": op(
                        parameters=[
                            {
                                "name": "userId",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "integer"},
                                "description": "Operation-level userId parameter (should override)",
                            }
                        ]
                    ),
                }
            }
        )
        ep = endpoint(parse_openapi(doc), "GET", "/users/{userId}")
        assert len(ep.parameters) == 2
        user_id = param(ep, "userId")
        assert user_id.json_schema["type"] == "integer"
        assert (
            user_id.description == "Operation-level userId parameter (should override)"
        )
        assert param(ep, "filter").description == "Path-level filter parameter"

    def test_merge_is_by_name_and_location(self) -> None:
        """Same name in different locations are different parameters."""
        doc = spec(
            {
                "/items": {
                    "parameters": [
                        {"name": "id", "in": "header", "schema": {"type": "string"}}
                    ],
                    "get": op(
                        parameters=[
                            {"name": "id", "in": "query", "schema": {"type": "integer"}}
                        ]
                    ),
                }
            }
        )
        ep = endpoint(parse_openapi(doc), "GET", "/items")
        assert {(p.name, p.location) for p in ep.parameters} == {
            ("id", ParamLocation.HEADER),
            ("id", ParamLocation.QUERY),
        }

    def test_override_can_make_parameter_optional(self) -> None:
        doc = spec(
            {
                "/v": {
                    "parameters": [
                        {
                            "name": "apiKey",
                            "in": "header",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "post": op(
                        parameters=[
                            {
                                "name": "apiKey",
                                "in": "header",
                                "required": False,
                                "description": "optional now",
                                "schema": {"type": "string"},
                            }
                        ]
                    ),
                }
            }
        )
        p = param(endpoint(parse_openapi(doc), "POST", "/v"), "apiKey")
        assert p.required is False
        assert p.description == "optional now"

    def test_parameters_without_name_or_in_are_dropped(self) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {
                                "name": "param1",
                                "in": "query",
                                "schema": {"type": "integer"},
                            },
                            {"in": "query", "schema": {"type": "string"}},
                            {"name": "orphan"},
                            "garbage",
                            {"name": "weird", "in": "matrix"},
                        ]
                    )
                }
            }
        )
        surface = parse_openapi(doc)
        ep = endpoint(surface, "GET", "/x")
        assert [p.name for p in ep.parameters] == ["param1"]
        assert any("without 'name'/'in'" in w for w in surface.warnings)
        assert any("unknown location" in w for w in surface.warnings)

    def test_ref_parameters_and_content_style(self) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {"$ref": "#/components/parameters/Limit"},
                            {
                                "name": "filter",
                                "in": "query",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"a": {"type": "string"}},
                                        }
                                    }
                                },
                            },
                        ]
                    )
                }
            },
            components={
                "parameters": {
                    "Limit": {
                        "name": "limit",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "integer", "maximum": 10},
                    }
                }
            },
        )
        ep = endpoint(parse_openapi(doc), "GET", "/x")
        limit = param(ep, "limit", ParamLocation.QUERY)
        assert limit.required is True
        assert limit.json_schema == {"type": "integer", "maximum": 10}
        assert param(ep, "filter").json_schema["properties"] == {
            "a": {"type": "string"}
        }

    def test_style_and_explode_are_kept_as_extensions(self) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {
                                "name": "f",
                                "in": "query",
                                "style": "deepObject",
                                "explode": True,
                                "schema": {"type": "object"},
                            }
                        ]
                    )
                }
            }
        )
        schema = param(endpoint(parse_openapi(doc), "GET", "/x"), "f").json_schema
        assert schema["x-style"] == "deepObject"
        assert schema["x-explode"] is True

    def test_examples_are_read(self) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {
                                "name": "a",
                                "in": "query",
                                "example": "alpha",
                                "schema": {"type": "string"},
                            },
                            {
                                "name": "b",
                                "in": "query",
                                "examples": {"one": {"value": "beta"}},
                                "schema": {"type": "string"},
                            },
                            {
                                "name": "c",
                                "in": "query",
                                "examples": {
                                    "one": {"$ref": "#/components/examples/C"}
                                },
                                "schema": {"type": "string"},
                            },
                        ]
                    )
                }
            },
            components={"examples": {"C": {"value": "gamma"}}},
        )
        ep = endpoint(parse_openapi(doc), "GET", "/x")
        assert [param(ep, n).example for n in "abc"] == ["alpha", "beta", "gamma"]

    @pytest.mark.parametrize("name", ["Authorization", "accept", "Content-Type"])
    def test_reserved_header_parameters_are_ignored(self, name: str) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(
                        parameters=[
                            {"name": name, "in": "header", "schema": {"type": "string"}}
                        ]
                    )
                }
            }
        )
        assert endpoint(parse_openapi(doc), "GET", "/x").parameters == []

    def test_path_params_are_required_and_reconciled(self) -> None:
        doc = spec(
            {
                "/users/{id}/posts/{postId}": {
                    "get": op(
                        parameters=[
                            {"name": "id", "in": "path", "schema": {"type": "integer"}},
                            {
                                "name": "ghost",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            },
                        ]
                    )
                }
            }
        )
        surface = parse_openapi(doc)
        ep = endpoint(surface, "GET", "/users/{id}/posts/{postId}")
        path_params = {p.name: p for p in ep.params_in(ParamLocation.PATH)}
        assert set(path_params) == {"id", "postId"}
        assert all(p.required for p in path_params.values())
        assert path_params["id"].json_schema["type"] == "integer"
        assert path_params["postId"].json_schema == {"type": "string"}
        assert any("'ghost' is not in the path" in w for w in surface.warnings)
        assert any("'postId' is not declared" in w for w in surface.warnings)

    def test_unresolvable_parameter_ref(self) -> None:
        doc = spec(
            {
                "/x": {
                    "get": op(parameters=[{"$ref": "#/components/parameters/Missing"}])
                }
            }
        )
        surface = parse_openapi(doc)
        assert endpoint(surface, "GET", "/x").parameters == []
        assert any("unresolvable parameter" in w for w in surface.warnings)

    def test_circular_parameter_refs_terminate(self) -> None:
        surface = parse_fixture("recursive.yaml")
        assert endpoint(surface, "GET", "/loop").parameters == []
        assert any("cycle" in w for w in surface.warnings)


# --------------------------------------------------------------------------- security


class TestSecurity:
    def _surface(
        self, op_security: Any = "absent", global_security: Any = "absent"
    ) -> Endpoint:
        operation = op()
        if op_security != "absent":
            operation["security"] = op_security
        extra: dict[str, Any] = {
            "components": {
                "securitySchemes": {
                    "bearer": {"type": "http", "scheme": "bearer"},
                    "key": {"type": "apiKey", "in": "header", "name": "X-Key"},
                    "oauth": {"type": "oauth2", "flows": {}},
                }
            }
        }
        if global_security != "absent":
            extra["security"] = global_security
        return endpoint(
            parse_openapi(spec({"/x": {"get": operation}}, **extra)), "GET", "/x"
        )

    def test_undeclared_is_none(self) -> None:
        ep = self._surface()
        assert ep.security is None
        assert ep.security_requirements is None
        assert ep.requires_auth is False

    def test_global_security_is_inherited(self) -> None:
        ep = self._surface(global_security=[{"bearer": []}])
        assert ep.security == [["bearer"]]
        assert ep.requires_auth is True

    def test_operation_overrides_global(self) -> None:
        ep = self._surface(op_security=[{"key": []}], global_security=[{"bearer": []}])
        assert ep.security == [["key"]]

    def test_empty_list_is_public(self) -> None:
        ep = self._surface(op_security=[], global_security=[{"bearer": []}])
        assert ep.security == []
        assert ep.requires_auth is False

    def test_empty_object_means_optional(self) -> None:
        ep = self._surface(op_security=[{"bearer": []}, {}])
        assert ep.security == [["bearer"], []]
        assert ep.requires_auth is False

    def test_and_requirements_and_scopes(self) -> None:
        ep = self._surface(
            op_security=[{"bearer": [], "key": []}, {"oauth": ["read", "write"]}]
        )
        assert ep.security == [["bearer", "key"], ["oauth"]]
        assert ep.security_requirements == [
            {"bearer": [], "key": []},
            {"oauth": ["read", "write"]},
        ]

    @pytest.mark.parametrize("broken", ["bearer", [42], {"bearer": []}])
    def test_malformed_operation_security_keeps_global(self, broken: Any) -> None:
        """A broken declaration must never make an endpoint look public."""
        ep = self._surface(op_security=broken, global_security=[{"bearer": []}])
        assert ep.security == [["bearer"]]

    def test_unknown_scheme_is_kept_with_warning(self) -> None:
        doc = spec({"/x": {"get": op(security=[{"ghost": []}])}})
        surface = parse_openapi(doc)
        assert endpoint(surface, "GET", "/x").security == [["ghost"]]
        assert any("unknown scheme 'ghost'" in w for w in surface.warnings)

    def test_petstore_effective_security(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        assert surface.global_security == [["bearerAuth"]]
        assert endpoint(surface, "GET", "/pets").security == []
        assert endpoint(surface, "POST", "/pets").security == [["bearerAuth"]]
        get_pet = endpoint(surface, "GET", "/pets/{petId}")
        assert get_pet.security == [["bearerAuth"], []]
        assert get_pet.requires_auth is False
        delete = endpoint(surface, "DELETE", "/pets/{petId}")
        assert delete.security_requirements == [{"oauth": ["pets:admin"]}]
        assert endpoint(surface, "POST", "/login").security == []

    def test_schemes(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        schemes = surface.security_schemes
        assert schemes["bearerAuth"].type == "http"
        assert schemes["bearerAuth"].scheme == "bearer"
        assert schemes["bearerAuth"].bearer_format == "JWT"
        assert schemes["apiKey"].location == ParamLocation.HEADER
        assert schemes["apiKey"].param_name == "X-API-Key"
        assert schemes["oauth"].type == "oauth2"

    def test_invalid_schemes_are_skipped(self) -> None:
        doc = spec(
            {},
            components={
                "securitySchemes": {
                    "pathKey": {"type": "apiKey", "in": "path", "name": "k"},
                    "noName": {"type": "apiKey", "in": "header"},
                    "weird": {"type": "kerberos"},
                    "ok": {"type": "openIdConnect", "openIdConnectUrl": "https://x"},
                }
            },
        )
        surface = parse_openapi(doc)
        assert list(surface.security_schemes) == ["ok"]
        assert (
            sum("unsupported or invalid security scheme" in w for w in surface.warnings)
            == 3
        )

    def test_swagger_schemes(self) -> None:
        surface = parse_fixture("swagger-2.0.json")
        schemes = surface.security_schemes
        assert schemes["BasicAuth"].type == "http"
        assert schemes["BasicAuth"].scheme == "basic"
        assert schemes["Key"].location == ParamLocation.QUERY
        assert schemes["Key"].param_name == "api_key"
        assert schemes["OAuth"].type == "oauth2"
        assert endpoint(surface, "GET", "/products").security == [["Key"]]
        assert endpoint(surface, "PUT", "/products/{id}").security == [["BasicAuth"]]
        assert endpoint(surface, "POST", "/contact").security == []


# --------------------------------------------------------------------------- servers


class TestServers:
    def test_variables_are_substituted(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        assert surface.servers == ["https://api.kitten.example/v1"]
        ep = endpoint(surface, "GET", "/pets")
        assert ep.base_url == "https://api.kitten.example/v1"
        assert ep.base_path == "/v1"

    def test_base_path_is_relative_to_the_target(self) -> None:
        surface = parse_fixture(
            "petstore-3.0.yaml", base_url="https://staging.local/v1"
        )
        assert endpoint(surface, "GET", "/pets").base_path == ""

    def test_operation_level_relative_server(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml", base_url="http://127.0.0.1:8080")
        upload = endpoint(surface, "POST", "/pets/{petId}/photo")
        assert upload.base_path == "/uploads"
        assert upload.base_url == "http://127.0.0.1:8080/uploads"
        assert endpoint(surface, "GET", "/pets").base_path == "/v1"

    def test_path_item_servers(self) -> None:
        doc = spec(
            {
                "/a": {"servers": [{"url": "https://h/pathlevel"}], "get": op()},
                "/b": {"get": op()},
            },
            servers=[{"url": "https://h/doclevel"}],
        )
        surface = parse_openapi(doc)
        assert endpoint(surface, "GET", "/a").base_path == "/pathlevel"
        assert endpoint(surface, "GET", "/b").base_path == "/doclevel"

    def test_relative_server_without_target(self) -> None:
        surface = parse_fixture("oas31.yaml")
        assert surface.servers == ["/api"]
        assert endpoint(surface, "POST", "/items").base_path == "/api"

    def test_relative_server_against_target(self) -> None:
        surface = parse_fixture("oas31.yaml", base_url="https://target.example/mount")
        assert surface.servers == ["https://target.example/mount/api"]
        assert endpoint(surface, "POST", "/items").base_path == "/api"

    def test_relative_server_against_remote_source(self) -> None:
        doc = spec({"/x": {"get": op()}}, servers=[{"url": "v2"}])
        surface = parse_openapi(
            doc, source_url="https://docs.example/specs/openapi.json"
        )
        assert surface.servers == ["https://docs.example/specs/v2"]

    def test_server_matching_the_target_host_wins(self) -> None:
        doc = spec(
            {"/x": {"get": op()}},
            servers=[
                {"url": "https://prod.example/p"},
                {"url": "http://localhost:5000/local"},
            ],
        )
        ep = endpoint(parse_openapi(doc, base_url="http://localhost:5000"), "GET", "/x")
        assert ep.base_path == "/local"

    def test_undefined_server_variable_is_removed(self) -> None:
        doc = spec(
            {"/x": {"get": op()}},
            servers=[{"url": "https://h/{missing}/api"}, {"nourl": 1}],
        )
        surface = parse_openapi(doc)
        assert surface.servers == ["https://h//api"] or surface.servers == [
            "https://h/api"
        ]
        assert endpoint(surface, "GET", "/x").base_path == "/api"
        assert any("'missing'" in w for w in surface.warnings)
        assert any("without a 'url'" in w for w in surface.warnings)

    def test_no_servers(self) -> None:
        ep = endpoint(parse_openapi(spec({"/x": {"get": op()}})), "GET", "/x")
        assert ep.base_path == ""
        assert ep.base_url is None


# --------------------------------------------------------------------------- swagger 2.0


class TestSwagger:
    def test_host_base_path_and_schemes(self) -> None:
        surface = parse_fixture("swagger-2.0.json")
        assert surface.spec_format == "openapi-2.0"
        assert surface.servers == [
            "https://api.legacy.example/v1",
            "http://api.legacy.example/v1",
        ]
        assert all(ep.base_path == "/v1" for ep in surface.endpoints)

    def test_no_host_uses_the_target(self) -> None:
        doc = {"swagger": "2.0", "basePath": "/api", "paths": {"/x": {"get": op()}}}
        surface = parse_openapi(doc, base_url="http://127.0.0.1:9000")
        assert surface.servers == ["http://127.0.0.1:9000/api"]
        assert endpoint(surface, "GET", "/x").base_path == "/api"

    def test_param_keywords_become_schemas(self) -> None:
        ep = endpoint(parse_fixture("swagger-2.0.json"), "GET", "/products")
        page = param(ep, "page")
        assert page.json_schema == {"type": "integer", "minimum": 1, "default": 1}
        tags = param(ep, "tags")
        assert tags.json_schema["x-collection-format"] == "multi"
        assert tags.json_schema["items"] == {"type": "string"}

    def test_body_parameter_prefers_json(self) -> None:
        ep = endpoint(parse_fixture("swagger-2.0.json"), "PUT", "/products/{id}")
        body = ep.request_body
        assert body is not None
        assert body.media_type == "application/json"
        assert body.alternative_media_types == ["application/xml"]
        assert body.required is True
        props = body.json_schema["properties"]
        assert props["price"]["nullable"] is True
        assert props["category"] == {
            "type": "object",
            "properties": {"name": {"type": "string"}},
        }
        assert param(ep, "id", ParamLocation.PATH).json_schema["format"] == "int64"

    def test_form_data_with_file_is_multipart(self) -> None:
        body = endpoint(
            parse_fixture("swagger-2.0.json"), "POST", "/upload"
        ).request_body
        assert body is not None
        assert body.media_type == "multipart/form-data"
        assert body.json_schema["properties"]["file"] == {
            "type": "string",
            "format": "binary",
        }
        assert body.json_schema["required"] == ["file"]

    def test_form_data_urlencoded(self) -> None:
        body = endpoint(
            parse_fixture("swagger-2.0.json"), "POST", "/contact"
        ).request_body
        assert body is not None
        assert body.media_type == "application/x-www-form-urlencoded"
        assert body.json_schema["properties"]["email"]["format"] == "email"

    def test_head_is_kept(self) -> None:
        assert (
            parse_fixture("swagger-2.0.json").find("HEAD", "/products/{id}") is not None
        )

    def test_body_and_form_data_together_prefers_body(self) -> None:
        doc = {
            "swagger": "2.0",
            "paths": {
                "/x": {
                    "post": op(
                        parameters=[
                            {"in": "body", "name": "b", "schema": {"type": "object"}},
                            {"in": "formData", "name": "f", "type": "string"},
                        ]
                    )
                }
            },
        }
        surface = parse_openapi(doc)
        body = endpoint(surface, "POST", "/x").request_body
        assert body is not None
        assert body.media_type == "application/json"
        assert any("both 'body' and 'formData'" in w for w in surface.warnings)


# --------------------------------------------------------------------------- bodies


class TestRequestBodies:
    def test_json_preferred_over_xml_and_example_kept(self) -> None:
        body = endpoint(
            parse_fixture("petstore-3.0.yaml"), "POST", "/pets"
        ).request_body
        assert body is not None
        assert body.media_type == "application/json"
        assert body.alternative_media_types == ["application/xml"]
        assert body.example == {"name": "Whiskers", "id": 999, "unknown": "dropped"}
        props = body.json_schema["properties"]
        assert props["id"]["readOnly"] is True
        # allOf is merged
        assert set(props["owner"]["properties"]) == {"name", "phone", "nickname"}
        # direct self-reference terminates with a marker
        assert props["parent"] == {CIRCULAR_KEY: "#/components/schemas/Pet"}

    def test_media_type_parameters_are_normalized(self) -> None:
        doc = spec(
            {
                "/x": {
                    "post": op(
                        requestBody={
                            "content": {
                                "Application/JSON; charset=utf-8": {
                                    "schema": {"type": "object"}
                                }
                            }
                        }
                    )
                }
            }
        )
        body = endpoint(parse_openapi(doc), "POST", "/x").request_body
        assert body is not None
        assert body.media_type == "application/json"

    def test_vendor_json(self) -> None:
        doc = spec(
            {
                "/x": {
                    "post": op(
                        requestBody={
                            "content": {
                                "text/plain": {},
                                "application/vnd.api+json": {
                                    "schema": {"type": "object"}
                                },
                            }
                        }
                    )
                }
            }
        )
        body = endpoint(parse_openapi(doc), "POST", "/x").request_body
        assert body is not None
        assert body.media_type == "application/vnd.api+json"
        assert body.is_json

    def test_ref_request_body(self) -> None:
        doc = spec(
            {"/x": {"post": op(requestBody={"$ref": "#/components/requestBodies/B"})}},
            components={
                "requestBodies": {
                    "B": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "array"}}},
                    }
                }
            },
        )
        body = endpoint(parse_openapi(doc), "POST", "/x").request_body
        assert body is not None
        assert body.required is True
        assert body.json_schema == {"type": "array"}

    def test_multipart_and_form(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        photo = endpoint(surface, "POST", "/pets/{petId}/photo").request_body
        assert photo is not None
        assert photo.is_multipart
        login = endpoint(surface, "POST", "/login").request_body
        assert login is not None
        assert login.is_form

    def test_empty_or_broken_bodies(self) -> None:
        doc = spec(
            {
                "/a": {"post": op(requestBody={"content": {}})},
                "/b": {"post": op(requestBody={"$ref": "#/nope"})},
            }
        )
        surface = parse_openapi(doc)
        assert endpoint(surface, "POST", "/a").request_body is None
        assert endpoint(surface, "POST", "/b").request_body is None
        assert any("request body could not be resolved" in w for w in surface.warnings)

    @pytest.mark.parametrize(
        ("types", "expected"),
        [
            (["application/xml", "application/json"], "application/json"),
            (["text/plain", "multipart/form-data"], "multipart/form-data"),
            (
                ["*/*", "application/x-www-form-urlencoded"],
                "application/x-www-form-urlencoded",
            ),
            (["application/octet-stream", "text/xml"], "text/xml"),
        ],
    )
    def test_prefer_media(self, types: list[str], expected: str) -> None:
        assert prefer_media(types) == expected

    def test_media_rank_ordering(self) -> None:
        assert (
            media_rank("application/json")
            < media_rank("application/problem+json")
            < media_rank("application/x-www-form-urlencoded")
        )


# --------------------------------------------------------------------------- 3.1


class TestOpenAPI31:
    def test_type_arrays_const_and_examples(self) -> None:
        surface = parse_fixture("oas31.yaml")
        assert surface.spec_format == "openapi-3.1"
        body = endpoint(surface, "POST", "/items").request_body
        assert body is not None
        props = body.json_schema["properties"]
        assert props["label"]["type"] == ["string", "null"]
        assert props["kind"] == {"const": "widget"}
        assert props["count"]["exclusiveMinimum"] == 0

    def test_webhooks_produce_a_warning_not_endpoints(self) -> None:
        surface = parse_fixture("oas31.yaml")
        assert [e.key for e in surface.endpoints] == ["POST /items"]
        assert any("webhook" in w for w in surface.warnings)


# --------------------------------------------------------------------------- misc


class TestEndpoints:
    def test_all_methods_are_kept(self) -> None:
        methods = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
        doc = spec({"/x": {m: op() for m in methods}})
        surface = parse_openapi(doc)
        assert sorted(e.method for e in surface.endpoints) == sorted(
            m.upper() for m in methods
        )

    def test_petstore_endpoint_list(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        assert [e.key for e in surface.endpoints] == [
            "GET /pets",
            "POST /pets",
            "GET /pets/{petId}",
            "DELETE /pets/{petId}",
            "OPTIONS /pets/{petId}",
            "HEAD /pets/{petId}",
            "POST /pets/{petId}/photo",
            "POST /login",
        ]

    def test_metadata(self) -> None:
        surface = parse_fixture("petstore-3.0.yaml")
        get_pets = endpoint(surface, "GET", "/pets")
        assert get_pets.operation_id == "listPets"
        assert get_pets.tags == ["pets"]
        assert get_pets.response_codes == ["200", "default"]
        assert get_pets.source == "openapi-3.0"
        get_pet = endpoint(surface, "GET", "/pets/{petId}")
        pet_id = param(get_pet, "petId")
        assert pet_id.description == "operation-level"
        assert pet_id.json_schema["type"] == "integer"
        assert param(get_pet, "verbose").location == ParamLocation.QUERY

    def test_non_method_keys_are_ignored(self) -> None:
        doc = spec(
            {"/x": {"summary": "s", "description": "d", "x-ext": {}, "get": op()}}
        )
        assert [e.key for e in parse_openapi(doc).endpoints] == ["GET /x"]

    def test_hostile_paths(self) -> None:
        doc = spec(
            {
                "/ok": {"get": op()},
                "/bad path": {"get": op()},
                "/nul\x00": {"get": op()},
                "/q?x=1": {"get": op()},
                "noslash": {"get": op()},
                "": {"get": op()},
            }
        )
        surface = parse_openapi(doc)
        keys = [e.key for e in surface.endpoints]
        # A query in a path key is an operation discriminator: kept in the key
        # and pinned as a required query parameter.
        assert keys == ["GET /ok", "GET /q?x=1", "GET /noslash"]
        assert any("invalid characters" in w for w in surface.warnings)
        pinned = surface.endpoints[1].parameters
        assert [(p.name, p.location, p.required, p.example) for p in pinned] == [
            ("x", ParamLocation.QUERY, True, "1")
        ]

    def test_integer_keys_and_non_dict_items(self) -> None:
        doc = safe_load_document(
            "openapi: 3.0.0\ninfo: {title: t, version: 1}\npaths:\n  /x:\n    get:\n      responses:\n        200: {description: ok}\n  /y: 5\n"
        )
        surface = parse_openapi(doc)
        assert endpoint(surface, "GET", "/x").response_codes == ["200"]
        assert any("'/y'" in w for w in surface.warnings)

    def test_missing_or_invalid_paths(self) -> None:
        assert parse_openapi({"openapi": "3.0.0"}).endpoints == []
        surface = parse_openapi({"openapi": "3.0.0", "paths": []})
        assert surface.endpoints == []
        assert any("'paths' is not an object" in w for w in surface.warnings)

    def test_bad_operation_does_not_sink_the_spec(self) -> None:
        doc = spec(
            {
                "/a": {"get": "nope", "post": op()},
                "/b": {"get": op(tags="notalist", operationId=["x"])},
            }
        )
        surface = parse_openapi(doc)
        assert [e.key for e in surface.endpoints] == ["POST /a", "GET /b"]
        assert endpoint(surface, "GET", "/b").tags == []
        assert endpoint(surface, "GET", "/b").operation_id is None

    def test_deprecated_and_long_text(self) -> None:
        doc = spec(
            {"/x": {"get": op(deprecated=True, description="d" * 10_000, summary=123)}}
        )
        ep = endpoint(parse_openapi(doc), "GET", "/x")
        assert ep.deprecated is True
        assert ep.description is not None
        assert len(ep.description) == 4096
        assert ep.summary == "123"

    def test_input_document_is_not_mutated(self) -> None:
        path = fixture_path("petstore-3.0.yaml")
        doc = safe_load_document(path.read_text(encoding="utf-8"))
        snapshot = copy.deepcopy(doc)
        parse_openapi(doc, base_url="http://x")
        assert doc == snapshot

    def test_endpoints_do_not_share_mutable_top_level_schemas(self) -> None:
        doc = spec(
            {
                "/a": {
                    "post": op(
                        requestBody={
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/S"}
                                }
                            }
                        }
                    )
                },
                "/b": {
                    "post": op(
                        requestBody={
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/S"}
                                }
                            }
                        }
                    )
                },
            },
            components={
                "schemas": {
                    "S": {"type": "object", "properties": {"x": {"type": "string"}}}
                }
            },
        )
        surface = parse_openapi(doc)
        a = endpoint(surface, "POST", "/a").request_body
        b = endpoint(surface, "POST", "/b").request_body
        assert a is not None and b is not None
        a.json_schema["mutated"] = True
        assert "mutated" not in b.json_schema

    def test_recursive_schema_endpoint(self) -> None:
        surface = parse_fixture("recursive.yaml")
        body = endpoint(surface, "POST", "/nodes").request_body
        assert body is not None
        props = body.json_schema["properties"]
        assert props["name"] == {"type": "string"}
        assert props["children"]["items"] == {CIRCULAR_KEY: "#/components/schemas/Node"}
        assert props["parent"] == {CIRCULAR_KEY: "#/components/schemas/Node"}

    def test_file_refs_are_confined(self, tmp_path: Path) -> None:
        (tmp_path / "secret.yaml").write_text("type: string\ndescription: SECRET\n")
        spec_dir = tmp_path / "spec"
        spec_dir.mkdir()
        doc = spec(
            {
                "/x": {
                    "post": op(
                        requestBody={
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "../secret.yaml"}
                                }
                            }
                        }
                    )
                }
            }
        )
        surface = parse_openapi(
            doc, source_dir=spec_dir, source_url=(spec_dir / "api.json").as_uri()
        )
        body = endpoint(surface, "POST", "/x").request_body
        assert body is not None
        assert "SECRET" not in str(body.json_schema)
        assert any("outside the spec directory" in w for w in surface.warnings)


# --------------------------------------------------------------------------- review regressions


class TestOperationDiscriminators:
    """Path keys with ``?k=v`` / ``#k=v`` (AWS on APIs.guru, RPC gateways) stay distinct."""

    ACTIONS = ("DescribeInstances", "StartInstances", "StopInstances")

    def aws(self) -> ApiSurface:
        paths = {
            f"/#Action={a}": {
                "get": op(
                    operationId=f"GET_{a}",
                    parameters=[
                        {
                            "name": "Action",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string", "enum": [a]},
                        },
                        {
                            "name": "InstanceId",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                    ],
                ),
                "post": op(operationId=f"POST_{a}"),
            }
            for a in self.ACTIONS
        }
        paths["/rpc?action=listUsers"] = {"get": op(operationId="listUsers")}
        paths["/rpc?action=getUser"] = {
            "get": op(
                operationId="getUser",
                parameters=[
                    {
                        "name": "id",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
            )
        }
        return parse_openapi(spec(paths))

    def test_every_operation_is_kept(self) -> None:
        surface = self.aws()
        assert len(surface.endpoints) == 2 * len(self.ACTIONS) + 2
        assert len({e.key for e in surface.endpoints}) == len(surface.endpoints)
        assert "GET /#Action=StopInstances" in [e.key for e in surface.endpoints]
        assert [
            e.operation_id for e in surface.endpoints if e.path.startswith("/rpc")
        ] == ["listUsers", "getUser"]
        assert not surface.warnings

    def test_declared_parameter_is_pinned(self) -> None:
        get = endpoint(self.aws(), "GET", "/#Action=StartInstances")
        action = param(get, "Action", ParamLocation.QUERY)
        assert action.required is True and action.example == "StartInstances"

    def test_undeclared_discriminator_becomes_a_pinned_query_parameter(self) -> None:
        post = endpoint(self.aws(), "POST", "/#Action=StopInstances")
        action = param(post, "Action", ParamLocation.QUERY)
        assert action.required is True
        assert action.example == "StopInstances"
        assert action.json_schema == {"type": "string", "enum": ["StopInstances"]}
        rpc = endpoint(self.aws(), "GET", "/rpc?action=getUser")
        assert [(p.name, p.location) for p in rpc.parameters] == [
            ("id", ParamLocation.QUERY),
            ("action", ParamLocation.QUERY),
        ]

    def test_header_discriminator_matches_declared_header(self) -> None:
        doc = spec(
            {
                "/#X-Amz-Target=Svc.Op": {
                    "post": op(
                        parameters=[
                            {
                                "name": "x-amz-target",
                                "in": "header",
                                "schema": {"type": "string"},
                            }
                        ]
                    )
                }
            }
        )
        post = parse_openapi(doc).endpoints[0]
        assert [
            (p.name, p.location, p.required, p.example) for p in post.parameters
        ] == [("x-amz-target", ParamLocation.HEADER, True, "Svc.Op")]

    def test_path_template_with_discriminator(self) -> None:
        doc = spec(
            {
                "/c/{id}?op=get": {
                    "get": op(
                        parameters=[
                            {
                                "name": "id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "integer"},
                            }
                        ]
                    )
                }
            }
        )
        ep = parse_openapi(doc).endpoints[0]
        assert ep.key == "GET /c/{id}?op=get"
        assert [(p.name, p.location) for p in ep.parameters] == [
            ("id", ParamLocation.PATH),
            ("op", ParamLocation.QUERY),
        ]

    def test_true_duplicates_warn_instead_of_silently_dropping(self) -> None:
        surface = parse_openapi(
            spec(
                {
                    "/a": {"get": op(operationId="first")},
                    "/a?": {"get": op(operationId="second")},
                }
            )
        )
        assert [(e.key, e.operation_id) for e in surface.endpoints] == [
            ("GET /a", "first")
        ]
        assert any("same method and path" in w for w in surface.warnings)

    def test_plain_paths_are_unaffected(self) -> None:
        surface = parse_openapi(spec({"/a": {"get": op()}, "/b": {"get": op()}}))
        assert [e.key for e in surface.endpoints] == ["GET /a", "GET /b"]
        assert not surface.warnings
        assert all(not e.parameters for e in surface.endpoints)

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("/a", ("/a", "", [])),
            ("/a?x=1&y=2", ("/a", "?", [("x", "1"), ("y", "2")])),
            ("/#Action=X", ("/", "#", [("Action", "X")])),
            ("/a?x=1#y=2", ("/a", "?", [("x", "1"), ("y", "2")])),
            ("/a?flag", ("/a", "?", [])),
            ("/a?=1", ("/a", "?", [])),
            ("/a?x=%2F", ("/a", "?", [("x", "/")])),
            ("/a?x={v}", ("/a", "?", [])),
        ],
    )
    def test_split_operation_path(
        self, raw: str, expected: tuple[str, str, list[tuple[str, str]]]
    ) -> None:
        from chaos_kitten.ingest.openapi import split_operation_path

        assert split_operation_path(raw) == expected


class TestContentParameters:
    """``content``-encoded parameters keep their name and example (OAS 3 ``content`` map)."""

    FILTER_SCHEMA = {
        "type": "object",
        "properties": {"type": {"type": "string"}, "color": {"type": "string"}},
    }

    def test_json_query_parameter(self) -> None:
        media = {
            "schema": self.FILTER_SCHEMA,
            "example": {"type": "t-shirt", "color": "blue"},
        }
        doc = spec(
            {
                "/q": {
                    "get": op(
                        parameters=[
                            {
                                "name": "filter",
                                "in": "query",
                                "content": {"application/json": media},
                            }
                        ]
                    )
                }
            }
        )
        filt = param(parse_openapi(doc).endpoints[0], "filter", ParamLocation.QUERY)
        assert filt.json_schema["x-content-type"] == "application/json"
        assert filt.example == {"type": "t-shirt", "color": "blue"}

    def test_example_from_media_examples(self) -> None:
        media = {
            "schema": self.FILTER_SCHEMA,
            "examples": {"one": {"value": {"type": "a", "color": "b"}}},
        }
        doc = spec(
            {
                "/q": {
                    "get": op(
                        parameters=[
                            {
                                "name": "filter",
                                "in": "query",
                                "content": {"application/json; charset=utf-8": media},
                            }
                        ]
                    )
                }
            }
        )
        filt = param(parse_openapi(doc).endpoints[0], "filter")
        assert filt.json_schema["x-content-type"] == "application/json"
        assert filt.example == {"type": "a", "color": "b"}

    def test_schema_parameters_have_no_content_type(self) -> None:
        doc = spec(
            {
                "/q": {
                    "get": op(
                        parameters=[
                            {
                                "name": "filter",
                                "in": "query",
                                "schema": self.FILTER_SCHEMA,
                            }
                        ]
                    )
                }
            }
        )
        assert (
            "x-content-type"
            not in param(parse_openapi(doc).endpoints[0], "filter").json_schema
        )


class TestPolymorphism:
    """Discriminated bodies use a mapping key or a schema name, never a placeholder."""

    PET = {
        "type": "object",
        "required": ["petType", "name"],
        "properties": {"petType": {"type": "string"}, "name": {"type": "string"}},
    }

    def components(self, **extra: Any) -> dict[str, Any]:
        return {
            "schemas": {
                "Pet": self.PET,
                "Cat": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Pet"},
                        {
                            "type": "object",
                            "properties": {"hunts": {"type": "boolean"}},
                        },
                    ]
                },
                "Dog": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Pet"},
                        {
                            "type": "object",
                            "properties": {"packSize": {"type": "integer"}},
                        },
                    ]
                },
                **extra,
            }
        }

    def body_for(self, schema: dict[str, Any], **extra: Any) -> Any:
        from chaos_kitten.planning import build_baseline_request

        doc = spec(
            {
                "/pets": {
                    "post": op(
                        requestBody={
                            "content": {"application/json": {"schema": schema}}
                        }
                    )
                }
            },
            components=self.components(**extra),
        )
        surface = parse_openapi(doc)
        request = build_baseline_request(surface.endpoints[0], surface=surface)
        assert request.body is not None
        return request.body.value

    ONE_OF = [
        {"$ref": "#/components/schemas/Cat"},
        {"$ref": "#/components/schemas/Dog"},
    ]

    def test_mapping_key(self) -> None:
        mapping = {"cat": "#/components/schemas/Cat", "dog": "#/components/schemas/Dog"}
        body = self.body_for(
            {
                "oneOf": self.ONE_OF,
                "discriminator": {"propertyName": "petType", "mapping": mapping},
            }
        )
        assert body["petType"] == "cat"
        assert "hunts" in body

    def test_bare_name_mapping(self) -> None:
        body = self.body_for(
            {
                "oneOf": self.ONE_OF,
                "discriminator": {
                    "propertyName": "petType",
                    "mapping": {"kitty": "Cat"},
                },
            }
        )
        assert body["petType"] == "kitty"

    def test_schema_name_without_mapping(self) -> None:
        assert (
            self.body_for(
                {"oneOf": self.ONE_OF, "discriminator": {"propertyName": "petType"}}
            )["petType"]
            == "Cat"
        )

    def test_allof_inheritance_from_base_discriminator(self) -> None:
        pet = {
            **self.PET,
            "discriminator": {
                "propertyName": "petType",
                "mapping": {"c": "#/components/schemas/Cat"},
            },
        }
        doc = spec(
            {
                "/cats": {
                    "post": op(
                        requestBody={
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Cat"}
                                }
                            }
                        }
                    )
                }
            },
            components={
                "schemas": {"Pet": pet, "Cat": self.components()["schemas"]["Cat"]}
            },
        )
        from chaos_kitten.planning import build_baseline_request

        surface = parse_openapi(doc)
        body = build_baseline_request(surface.endpoints[0], surface=surface).body
        assert body is not None and body.value["petType"] == "c"

    def test_swagger2_string_discriminator(self) -> None:
        from chaos_kitten.planning import build_baseline_request

        doc = {
            "swagger": "2.0",
            "info": {"title": "t", "version": "1"},
            "paths": {
                "/pets": {
                    "post": {
                        "parameters": [
                            {
                                "name": "body",
                                "in": "body",
                                "schema": {"$ref": "#/definitions/Pet"},
                            }
                        ],
                        "responses": {"201": {"description": "ok"}},
                    }
                },
                "/cats": {
                    "post": {
                        "parameters": [
                            {
                                "name": "body",
                                "in": "body",
                                "schema": {"$ref": "#/definitions/Cat"},
                            }
                        ],
                        "responses": {"201": {"description": "ok"}},
                    }
                },
            },
            "definitions": {
                "Pet": {**self.PET, "discriminator": "petType"},
                "Cat": {
                    "allOf": [
                        {"$ref": "#/definitions/Pet"},
                        {
                            "type": "object",
                            "properties": {"hunts": {"type": "boolean"}},
                        },
                    ]
                },
            },
        }
        surface = parse_openapi(doc)
        values = {
            e.path: build_baseline_request(e, surface=surface).body.value["petType"]
            for e in surface.endpoints
        }  # type: ignore[union-attr]
        assert values == {"/pets": "Cat", "/cats": "Cat"}

    def test_enum_pinned_property_is_respected(self) -> None:
        cat = {
            "type": "object",
            "properties": {
                "petType": {"type": "string", "enum": ["feline"]},
                "name": {"type": "string"},
            },
        }
        body = self.body_for(
            {
                "oneOf": [{"$ref": "#/components/schemas/Feline"}],
                "discriminator": {"propertyName": "petType"},
            },
            Feline=cat,
        )
        assert body["petType"] == "feline"

    def test_mapping_key_allowed_by_enum(self) -> None:
        pet = {
            **self.PET,
            "properties": {
                **self.PET["properties"],
                "petType": {"type": "string", "enum": ["dog", "cat"]},
            },
        }
        mapping = {"cat": "#/components/schemas/Cat", "dog": "#/components/schemas/Dog"}
        body = self.body_for(
            {
                "oneOf": self.ONE_OF,
                "discriminator": {"propertyName": "petType", "mapping": mapping},
            },
            Pet=pet,
        )
        assert body["petType"] == "cat"

    def test_non_polymorphic_body_is_untouched(self) -> None:
        body = self.body_for({"$ref": "#/components/schemas/Pet"})
        assert body["petType"] != "Cat" and body["petType"] != "cat"
