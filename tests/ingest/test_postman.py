"""Tests for the Postman collection normalizer."""

from __future__ import annotations

import json
from typing import Any

import pytest

from chaos_kitten.ingest import SpecError, parse_postman
from chaos_kitten.ingest.postman import (
    is_postman_collection,
    is_secret_name,
    iter_postman_requests,
    looks_secret,
)
from chaos_kitten.models import ApiSurface, Endpoint, ParamLocation
from tests.ingest.conftest import load_fixture

SECRETS = (
    "SUPER-SECRET-COLLECTION-TOKEN",
    "STAGING-SECRET",
    "hunter2",
    "eyJhbGciOiJIUzI1NiJ9",
    "abc123",
    "/home/someone",
)
V21 = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"


def collection(*items: Any, **extra: Any) -> dict[str, Any]:
    return {"info": {"name": "c", "schema": V21}, "item": list(items), **extra}


def request(name: str = "r", **req: Any) -> dict[str, Any]:
    req.setdefault("method", "GET")
    return {"name": name, "request": req}


def endpoint(surface: ApiSurface, key: str) -> Endpoint:
    for ep in surface.endpoints:
        if ep.key == key:
            return ep
    raise AssertionError(f"{key} not in {[e.key for e in surface.endpoints]}")


@pytest.fixture
def fixture_surface() -> ApiSurface:
    return parse_postman(load_fixture("postman-collection.json"))


@pytest.fixture
def staging_surface() -> ApiSurface:
    return parse_postman(
        load_fixture("postman-collection.json"),
        environment=load_fixture("postman-environment.json"),
    )


class TestFixture:
    def test_structure(self, fixture_surface: ApiSurface) -> None:
        """Ported from legacy test_parse_collection_structure."""
        assert fixture_surface.spec_format == "postman-2.1"
        assert fixture_surface.title == "Kitten Collection"
        assert [e.key for e in fixture_surface.endpoints] == [
            "POST /auth/login",
            "GET /users/{id}",
            "PUT /users/{user_id}/profile/{unknown_segment}",
            "POST /avatars",
            "POST /graphql#query.cat",
        ]

    def test_folders_become_tags(self, fixture_surface: ApiSurface) -> None:
        assert endpoint(fixture_surface, "POST /auth/login").tags == ["Auth"]
        assert endpoint(fixture_surface, "GET /users/{id}").tags == ["Users"]
        assert endpoint(fixture_surface, "POST /auth/login").summary == "Login"

    def test_base_url_variable_is_the_server(self, fixture_surface: ApiSurface) -> None:
        login = endpoint(fixture_surface, "POST /auth/login")
        assert login.base_url == "https://api.kitten.example/v2"
        assert login.base_path == "/v2"
        assert fixture_surface.servers == [
            "https://api.kitten.example/v2",
            "https://files.kitten.example",
        ]

    def test_environment_overrides_collection_variables(
        self, staging_surface: ApiSurface
    ) -> None:
        """Ported from legacy test_environment_variables."""
        assert "https://staging.kitten.example/v2" in staging_surface.servers
        get_user = endpoint(staging_surface, "GET /users/{id}")
        assert next(p for p in get_user.parameters if p.name == "id").example == "7"

    def test_disabled_environment_values_are_ignored(
        self, staging_surface: ApiSurface
    ) -> None:
        ep = endpoint(staging_surface, "PUT /users/{user_id}/profile/{unknown_segment}")
        params = {p.name: p for p in ep.params_in(ParamLocation.PATH)}
        assert params["user_id"].example == "7"
        assert params["unknown_segment"].example is None

    def test_path_variables(self, fixture_surface: ApiSurface) -> None:
        get_user = endpoint(fixture_surface, "GET /users/{id}")
        path = get_user.params_in(ParamLocation.PATH)
        assert [(p.name, p.required, p.example) for p in path] == [("id", True, "42")]

    def test_query_and_headers(self, fixture_surface: ApiSurface) -> None:
        get_user = endpoint(fixture_surface, "GET /users/{id}")
        assert [
            (p.name, p.example) for p in get_user.params_in(ParamLocation.QUERY)
        ] == [("expand", "profile")]
        headers = {p.name: p.example for p in get_user.params_in(ParamLocation.HEADER)}
        assert headers == {"X-Trace": "trace-1", "X-NoValue": None}

    def test_auth_inheritance(self, fixture_surface: ApiSurface) -> None:
        assert fixture_surface.global_security == [["bearerAuth"]]
        assert (
            endpoint(fixture_surface, "POST /auth/login").security == []
        )  # folder noauth
        assert endpoint(fixture_surface, "GET /users/{id}").security == [
            ["bearerAuth", "apiKey_query_api_key"]
        ]
        assert endpoint(
            fixture_surface, "PUT /users/{user_id}/profile/{unknown_segment}"
        ).security == [["apiKey_header_X-API-Key"]]
        assert endpoint(fixture_surface, "POST /avatars").security == [["bearerAuth"]]
        assert endpoint(fixture_surface, "POST /graphql#query.cat").security == [
            ["bearerAuth"]
        ]
        scheme = fixture_surface.security_schemes["apiKey_header_X-API-Key"]
        assert (scheme.type, scheme.location, scheme.param_name) == (
            "apiKey",
            ParamLocation.HEADER,
            "X-API-Key",
        )
        assert endpoint(fixture_surface, "GET /users/{id}").security_requirements == [
            {"bearerAuth": [], "apiKey_query_api_key": []}
        ]

    def test_json_body_keeps_schema_but_drops_secret_values(
        self, fixture_surface: ApiSurface
    ) -> None:
        body = endpoint(fixture_surface, "POST /auth/login").request_body
        assert body is not None
        assert body.media_type == "application/json"
        assert set(body.json_schema["properties"]) == {
            "username",
            "password",
            "remember",
        }
        assert body.example == {"username": "admin", "remember": True}

    def test_urlencoded_body(self, fixture_surface: ApiSurface) -> None:
        body = endpoint(
            fixture_surface, "PUT /users/{user_id}/profile/{unknown_segment}"
        ).request_body
        assert body is not None
        assert body.is_form
        props = body.json_schema["properties"]
        assert props["display_name"] == {"type": "string", "example": "Kitty"}
        assert props["token"] == {"type": "string"}
        assert "off" not in props

    def test_formdata_with_file(self, fixture_surface: ApiSurface) -> None:
        ep = endpoint(fixture_surface, "POST /avatars")
        assert ep.base_url == "https://files.kitten.example"
        body = ep.request_body
        assert body is not None
        assert body.is_multipart
        assert body.json_schema["properties"]["file"] == {
            "type": "string",
            "format": "binary",
        }

    def test_graphql_body(self, fixture_surface: ApiSurface) -> None:
        gql = endpoint(fixture_surface, "POST /graphql#query.cat").graphql
        assert gql is not None
        assert gql.operation_type == "query"
        assert gql.field_name == "cat"
        assert gql.variables_schema["properties"]["id"] == {
            "type": "string",
            "example": "7",
        }

    @pytest.mark.parametrize("env", [False, True])
    def test_no_secret_is_stored_anywhere(self, env: bool) -> None:
        surface = parse_postman(
            load_fixture("postman-collection.json"),
            environment=load_fixture("postman-environment.json") if env else None,
        )
        dump = surface.model_dump_json()
        for secret in SECRETS:
            assert secret not in dump, secret

    def test_warnings(self, fixture_surface: ApiSurface) -> None:
        assert any(
            "credential header 'Authorization'" in w for w in fixture_surface.warnings
        )
        assert any("{{unknown_segment}}" in w for w in fixture_surface.warnings)


class TestVariables:
    def test_plain_mapping_environment(self) -> None:
        doc = collection(request(url="{{host}}/x"))
        surface = parse_postman(doc, environment={"host": "https://env.example"})
        assert surface.servers == ["https://env.example"]

    def test_nested_variables(self) -> None:
        doc = collection(
            request(url="{{base}}/x"),
            variable=[
                {"key": "base", "value": "https://{{domain}}"},
                {"key": "domain", "value": "nest.example"},
            ],
        )
        assert parse_postman(doc).servers == ["https://nest.example"]

    def test_self_referencing_variables_terminate(self) -> None:
        doc = collection(
            request(url="https://h/{{a}}"),
            variable=[{"key": "a", "value": "{{a}}{{a}}"}],
        )
        surface = parse_postman(doc)
        assert len(surface.endpoints) == 1

    def test_dynamic_variables(self) -> None:
        doc = collection(request(url="https://h/x?id={{$guid}}&ts={{$timestamp}}"))
        params = {p.name: p.example for p in parse_postman(doc).endpoints[0].parameters}
        assert params == {
            "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            "ts": "1700000000",
        }

    def test_secret_variables_never_become_examples(self) -> None:
        doc = collection(
            request(
                url="https://h/x?q={{search}}&sig={{signature}}",
                header=[{"key": "X-Mode", "value": "{{mode}}"}],
            ),
            variable=[
                {"key": "search", "value": "kittens"},
                {"key": "signature", "value": "LEAKED-SIG"},
                {"key": "mode", "value": "LEAKED-MODE", "type": "secret"},
            ],
        )
        surface = parse_postman(doc)
        assert "LEAKED" not in surface.model_dump_json()
        ep = surface.endpoints[0]
        # "sig" is not a credential-like name, but its value comes from a
        # secret variable: the parameter is kept without an example.
        assert [(p.name, p.example) for p in ep.params_in(ParamLocation.QUERY)] == [
            ("q", "kittens"),
            ("sig", None),
        ]
        assert [(p.name, p.example) for p in ep.params_in(ParamLocation.HEADER)] == [
            ("X-Mode", None)
        ]

    def test_variable_segment_becomes_path_parameter(self) -> None:
        doc = collection(
            request(url="https://h.example/users/{{user_id}}/posts/:post"),
            variable=[{"key": "user_id", "value": "42"}],
        )
        ep = parse_postman(doc).endpoints[0]
        assert ep.key == "GET /users/{user_id}/posts/{post}"
        assert [(p.name, p.example) for p in ep.parameters] == [
            ("user_id", "42"),
            ("post", None),
        ]

    def test_secret_variable_segment_is_not_leaked(self) -> None:
        doc = collection(
            request(url="https://h/{{token}}/x"),
            variable=[{"key": "token", "value": "TOKVALUE"}],
        )
        surface = parse_postman(doc)
        assert surface.endpoints[0].key == "GET /{token}/x"
        assert "TOKVALUE" not in surface.model_dump_json()

    def test_variable_holding_a_path_stays_literal(self) -> None:
        doc = collection(
            request(url="{{prefix}}/users/{{seg}}"),
            variable=[
                {"key": "prefix", "value": "/api/"},
                {"key": "seg", "value": "a/b"},
            ],
        )
        assert parse_postman(doc).endpoints[0].key == "GET /api/users/a/b"


class TestUrls:
    @pytest.mark.parametrize(
        ("url", "variables", "key", "server"),
        [
            (
                "{{host}}:8080/x",
                {"host": "localhost"},
                "GET /x",
                "http://localhost:8080",
            ),
            (
                "{{scheme}}://{{host}}/x",
                {"scheme": "https", "host": "h.example"},
                "GET /x",
                "https://h.example",
            ),
            ("localhost:5000/api/x?y=1", {}, "GET /api/x", "http://localhost:5000"),
            ("/relative/{{id}}", {"id": "1"}, "GET /relative/{id}", None),
            (
                "{{base}}",
                {"base": "http://only.example"},
                "GET /",
                "http://only.example",
            ),
        ],
    )
    def test_url_shapes(
        self, url: str, variables: dict[str, str], key: str, server: str | None
    ) -> None:
        doc = collection(
            request(url=url),
            variable=[{"key": k, "value": v} for k, v in variables.items()],
        )
        ep = parse_postman(doc).endpoints[0]
        assert ep.key == key
        assert ep.base_url == server

    @pytest.mark.parametrize("url", ["{{nope}}/x/y", "https://{{nope}}/x/y"])
    def test_unresolved_host_variable_uses_the_target(self, url: str) -> None:
        surface = parse_postman(collection(request(url=url)))
        ep = surface.endpoints[0]
        assert ep.key == "GET /x/y"
        assert ep.base_url is None
        assert any("host variable {{nope}}" in w for w in surface.warnings)

    def test_non_http_urls_are_skipped(self) -> None:
        surface = parse_postman(
            collection(request(url="ftp://files/x"), request("ok", url="https://h/ok"))
        )
        assert [e.key for e in surface.endpoints] == ["GET /ok"]
        assert any("does not use http(s)" in w for w in surface.warnings)

    def test_url_object_without_raw(self) -> None:
        url = {
            "protocol": "http",
            "host": ["api", "example", "com"],
            "port": "8080",
            "path": ["v1", ":id"],
        }
        ep = parse_postman(collection(request(url=url))).endpoints[0]
        assert ep.key == "GET /v1/{id}"
        assert ep.base_url == "http://api.example.com:8080"

    def test_query_from_raw_url_and_fragment(self) -> None:
        ep = parse_postman(
            collection(request(url="https://h/x?a=1&b=&a=2#frag"))
        ).endpoints[0]
        assert [(p.name, p.example) for p in ep.parameters] == [
            ("a", "1"),
            ("b", ""),
            ("a", "2"),
        ]

    def test_hardcoded_host_is_rebased_onto_the_target_path(self) -> None:
        doc = collection(
            request(url="https://h.example/api/users/{{id}}"),
            variable=[{"key": "id", "value": "9"}],
        )
        ep = parse_postman(doc, base_url="https://h.example/api").endpoints[0]
        assert ep.key == "GET /users/{id}"
        assert ep.base_url == "https://h.example/api"
        assert ep.base_path == ""

    def test_base_path_relative_to_target(self) -> None:
        doc = load_fixture("postman-collection.json")
        surface = parse_postman(doc, base_url="https://api.kitten.example/v2")
        assert endpoint(surface, "POST /auth/login").base_path == ""

    def test_string_request_and_missing_url(self) -> None:
        doc = collection(
            {"name": "s", "request": "https://h/str"},
            request("nourl"),
            request("blank", url="  "),
        )
        surface = parse_postman(doc)
        assert [e.key for e in surface.endpoints] == ["GET /str"]
        assert any("'nourl' has no URL" in w for w in surface.warnings)


class TestAuth:
    def _security(
        self,
        item_auth: Any = None,
        folder_auth: Any = None,
        collection_auth: Any = None,
    ) -> Any:
        req = request(url="https://h/x")
        if item_auth is not None:
            req["request"]["auth"] = item_auth
        folder: dict[str, Any] = {"name": "f", "item": [req]}
        if folder_auth is not None:
            folder["auth"] = folder_auth
        extra = {"auth": collection_auth} if collection_auth is not None else {}
        return parse_postman(collection(folder, **extra)).endpoints[0].security

    def test_no_auth_anywhere_is_undeclared(self) -> None:
        assert self._security() is None

    def test_inherit_type_defers_to_parent(self) -> None:
        assert self._security(
            item_auth={"type": "inherit"}, collection_auth={"type": "bearer"}
        ) == [["bearerAuth"]]
        assert self._security(
            folder_auth={"type": "inherit"}, collection_auth={"type": "basic"}
        ) == [["basicAuth"]]

    def test_noauth_is_public(self) -> None:
        assert (
            self._security(
                item_auth={"type": "noauth"}, collection_auth={"type": "bearer"}
            )
            == []
        )

    def test_request_overrides_folder(self) -> None:
        apikey = {
            "type": "apikey",
            "apikey": [
                {"key": "key", "value": "token"},
                {"key": "in", "value": "query"},
            ],
        }
        assert self._security(item_auth=apikey, folder_auth={"type": "bearer"}) == [
            ["apiKey_query_token"]
        ]

    @pytest.mark.parametrize(
        ("kind", "scheme"),
        [
            ("oauth2", "oauth2Auth"),
            ("digest", "digestAuth"),
            ("awsv4", "awsv4Auth"),
            ("ntlm", "ntlmAuth"),
        ],
    )
    def test_other_auth_types(self, kind: str, scheme: str) -> None:
        assert self._security(collection_auth={"type": kind}) == [[scheme]]

    def test_auth_attribute_values_are_never_stored(self) -> None:
        doc = collection(
            request(url="https://h/x"),
            auth={
                "type": "basic",
                "basic": [
                    {"key": "username", "value": "USERLEAK"},
                    {"key": "password", "value": "PASSLEAK"},
                ],
            },
        )
        assert "LEAK" not in parse_postman(doc).model_dump_json()

    @pytest.mark.parametrize(
        ("header", "value", "scheme"),
        [
            ("Authorization", "Bearer x.y.z", "bearerAuth"),
            ("Authorization", "Basic dXNlcjpwYXNz", "basicAuth"),
            ("Authorization", "custom-token", "authorizationHeader"),
            ("X-Api-Key", "k", "apiKey_header_X-Api-Key"),
            (
                "X-Custom",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
                "apiKey_header_X-Custom",
            ),
        ],
    )
    def test_credential_headers_become_schemes(
        self, header: str, value: str, scheme: str
    ) -> None:
        surface = parse_postman(
            collection(
                request(url="https://h/x", header=[{"key": header, "value": value}])
            )
        )
        ep = surface.endpoints[0]
        assert ep.security == [[scheme]]
        assert ep.params_in(ParamLocation.HEADER) == []
        assert value not in surface.model_dump_json()

    def test_cookie_header_is_dropped(self) -> None:
        surface = parse_postman(
            collection(
                request(
                    url="https://h/x",
                    header=[{"key": "Cookie", "value": "sid=COOKIELEAK"}],
                )
            )
        )
        assert "COOKIELEAK" not in surface.model_dump_json()
        assert surface.endpoints[0].parameters == []


class TestBodies:
    def _body(
        self, body: dict[str, Any], header: list[dict[str, Any]] | None = None
    ) -> Any:
        req = request(url="https://h/x", method="POST", body=body, header=header or [])
        return parse_postman(collection(req)).endpoints[0].request_body

    def test_raw_json_with_placeholders(self) -> None:
        body = self._body(
            {
                "mode": "raw",
                "raw": '{"id": {{id}}, "name": "{{name}}", "s": "a \\" {{x}}", "n": 1}',
            }
        )
        assert body.media_type == "application/json"
        assert set(body.json_schema["properties"]) == {"id", "name", "s", "n"}
        assert body.json_schema["properties"]["name"] == {"type": "string"}
        assert body.example == {"n": 1}

    def test_raw_json_vendor_content_type(self) -> None:
        body = self._body(
            {"mode": "raw", "raw": '{"a": 1}'},
            [
                {
                    "key": "Content-Type",
                    "value": "application/vnd.api+json; charset=utf-8",
                }
            ],
        )
        assert body.media_type == "application/vnd.api+json"

    def test_nested_secrets_are_scrubbed(self) -> None:
        raw = json.dumps(
            {
                "user": {
                    "name": "k",
                    "api_key": "NESTEDLEAK",
                    "list": ["Bearer LISTLEAK", "ok", None],
                }
            }
        )
        body = self._body({"mode": "raw", "raw": raw})
        assert body.example == {"user": {"name": "k", "list": ["ok"]}}

    def test_raw_xml_and_text(self) -> None:
        xml = self._body(
            {"mode": "raw", "raw": "<a>1</a>", "options": {"raw": {"language": "xml"}}}
        )
        assert xml.media_type == "application/xml"
        assert xml.example == "<a>1</a>"
        text = self._body(
            {"mode": "raw", "raw": "hello"},
            [{"key": "Content-Type", "value": "text/plain"}],
        )
        assert text.media_type == "text/plain"
        assert text.json_schema == {"type": "string"}

    def test_raw_text_with_secret_is_not_kept(self) -> None:
        body = self._body(
            {"mode": "raw", "raw": "Bearer RAWLEAK123"},
            [{"key": "Content-Type", "value": "text/plain"}],
        )
        assert body.example is None

    def test_file_mode(self) -> None:
        body = self._body({"mode": "file", "file": {"src": "/etc/passwd"}})
        assert body.media_type == "application/octet-stream"
        assert body.json_schema == {"type": "string", "format": "binary"}

    def test_empty_and_disabled_bodies(self) -> None:
        assert self._body({"mode": "raw", "raw": "  "}) is None
        assert self._body({"mode": "raw", "raw": "{}", "disabled": True}) is None
        assert self._body({"mode": "urlencoded", "urlencoded": []}) is None
        assert self._body({"mode": "mystery"}) is None

    def test_graphql_get_becomes_post(self) -> None:
        req = request(
            url="https://h/graphql",
            method="GET",
            body={
                "mode": "graphql",
                "graphql": {"query": "mutation { deleteCat(id: 1) }"},
            },
        )
        ep = parse_postman(collection(req)).endpoints[0]
        assert ep.key == "POST /graphql#mutation.deleteCat"

    def test_unparseable_graphql(self) -> None:
        req = request(
            url="https://h/graphql",
            method="POST",
            body={"mode": "graphql", "graphql": {"query": "query {"}},
        )
        surface = parse_postman(collection(req))
        assert surface.endpoints[0].graphql is None
        assert any("could not be parsed" in w for w in surface.warnings)


class TestRobustness:
    def test_v1_is_rejected(self) -> None:
        with pytest.raises(SpecError, match="v1"):
            parse_postman({"info": {}, "requests": []})

    def test_unknown_schema_is_rejected(self) -> None:
        with pytest.raises(SpecError):
            parse_postman(
                {
                    "info": {
                        "schema": "https://schema.getpostman.com/json/collection/v1.0.0/"
                    },
                    "item": [],
                }
            )

    def test_v20_is_accepted(self) -> None:
        doc = collection(request(url="https://h/x"))
        doc["info"]["schema"] = (
            "https://schema.getpostman.com/json/collection/v2.0.0/collection.json"
        )
        assert len(parse_postman(doc).endpoints) == 1

    @pytest.mark.parametrize("doc", [[], {"info": {}}, {"item": "x"}])
    def test_not_a_collection(self, doc: Any) -> None:
        with pytest.raises(SpecError):
            parse_postman(doc)

    def test_malformed_items_are_skipped(self) -> None:
        doc = collection(
            "garbage",
            {"name": "bad-request", "request": 5},
            {
                "name": "bad-method",
                "request": {"method": "G E T", "url": "https://h/x"},
            },
            {"name": "folder", "item": [request("ok", url="https://h/ok")]},
            {
                "name": "bad-headers",
                "request": {"method": "GET", "url": "https://h/y", "header": "nope"},
            },
        )
        surface = parse_postman(doc)
        assert [e.key for e in surface.endpoints] == ["GET /ok", "GET /y"]

    def test_duplicates_keep_the_first(self) -> None:
        doc = collection(
            request("a", url="https://h/x"), request("b", url="https://h/x")
        )
        surface = parse_postman(doc)
        assert [e.summary for e in surface.endpoints] == ["a"]
        assert any("duplicate" in w for w in surface.warnings)

    def test_deep_nesting_is_bounded(self) -> None:
        item: dict[str, Any] = request(url="https://h/deep")
        for i in range(100):
            item = {"name": f"f{i}", "item": [item]}
        surface = parse_postman(collection(item))
        assert surface.endpoints == []
        assert any("nested deeper" in w for w in surface.warnings)

    def test_empty_collection_warns(self) -> None:
        assert any("no requests" in w for w in parse_postman(collection()).warnings)

    def test_hostile_strings_are_bounded(self) -> None:
        doc = collection(request("x" * 10_000, url="https://h/" + "a" * 10_000))
        ep = parse_postman(doc).endpoints[0]
        assert ep.summary is not None and len(ep.summary) <= 200
        assert len(ep.path) <= 4_100

    def test_response_codes(self) -> None:
        item = request(url="https://h/x")
        item["response"] = [{"code": 200}, {"code": 404}, {"code": "x"}, "junk"]
        assert parse_postman(collection(item)).endpoints[0].response_codes == [
            "200",
            "404",
        ]


class TestHelpers:
    @pytest.mark.parametrize(
        "name",
        [
            "api_key",
            "X-Api-Key",
            "apiKey",
            "access_token",
            "X-Auth-Token",
            "password",
            "client_secret",
            "sessionId",
        ],
    )
    def test_secret_names(self, name: str) -> None:
        assert is_secret_name(name)

    @pytest.mark.parametrize(
        "name", ["name", "page", "keyword", "author", "X-Request-Id", None, ""]
    )
    def test_non_secret_names(self, name: str | None) -> None:
        assert not is_secret_name(name)

    @pytest.mark.parametrize(
        "value",
        [
            "Bearer abc.def",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "sk_live_1234567890abc",
            "a" * 40,
            "0123456789abcdef0123456789abcdef",
        ],
    )
    def test_secret_values(self, value: str) -> None:
        assert looks_secret(value)

    @pytest.mark.parametrize(
        "value", ["hello", "kitten@example.com", 42, None, "2024-01-15"]
    )
    def test_non_secret_values(self, value: Any) -> None:
        assert not looks_secret(value)

    def test_is_postman_collection(self) -> None:
        assert is_postman_collection(load_fixture("postman-collection.json"))
        assert is_postman_collection({"info": {"_postman_id": "x"}, "item": []})
        assert not is_postman_collection({"openapi": "3.0.0"})

    @pytest.mark.parametrize(
        ("schema", "expected"),
        [
            (
                "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
                True,
            ),
            ("https://getpostman.com/json/collection/v2.0.0/", True),
            ("https://example.test/getpostman.com/v2.1.0/", False),
            ("https://getpostman.com.example.test/v2.1.0/", False),
            ("not a url getpostman.com", False),
        ],
    )
    def test_schema_sniffing_matches_the_host(
        self, schema: str, expected: bool
    ) -> None:
        assert is_postman_collection({"info": {"schema": schema}}) is expected

    def test_iter_postman_requests(self) -> None:
        names = [
            i["name"]
            for i in iter_postman_requests(load_fixture("postman-collection.json"))
        ]
        assert names == [
            "GraphQL",
            "Login",
            "Get User",
            "Update User (apikey auth)",
            "Upload Avatar",
        ]


class TestVariableSyntaxPerformance:
    HUGE = 2 * 1024 * 1024

    def test_spaced_variable_names_resolve(self) -> None:
        doc = collection(
            request(url="{{ host }}/x?q={{  term }}"),
            variable=[
                {"key": "host", "value": "https://h.example"},
                {"key": "term", "value": "kittens"},
            ],
        )
        surface = parse_postman(doc)
        assert surface.servers == ["https://h.example"]
        assert [(p.name, p.example) for p in surface.endpoints[0].parameters] == [
            ("q", "kittens")
        ]

    def test_over_long_variable_name_is_not_a_variable(self) -> None:
        name = "v" * 600
        doc = collection(
            request(url="https://h.example/x?q={{" + name + "}}"),
            variable=[{"key": name, "value": "kittens"}],
        )
        surface = parse_postman(doc)
        assert len(surface.endpoints) == 1

    @pytest.mark.parametrize("filler", [" ", "{{ ", "{ ", "}}{{", "{{a", " }"])
    def test_hostile_text_is_linear(self, filler: str) -> None:
        import time

        from chaos_kitten.ingest.postman import _VAR

        text = "{{" + filler * (self.HUGE // len(filler))
        started = time.perf_counter()
        _VAR.search(text)
        _VAR.sub("", text)
        assert time.perf_counter() - started < 2.0

    def test_hostile_collection_parses_quickly(self) -> None:
        import time

        doc = collection(
            request(
                url="https://h.example/x?q={{" + " " * self.HUGE,
                header=[{"key": "X-A", "value": "{{" + " " * 100_000}],
            ),
        )
        started = time.perf_counter()
        parse_postman(doc)
        assert time.perf_counter() - started < 2.0
