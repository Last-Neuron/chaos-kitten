"""Tests for the security-aware surface diff."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from chaos_kitten.ingest import ChangeKind, SurfaceDiff, diff_surfaces, parse_openapi
from chaos_kitten.ingest.diff import match_key
from chaos_kitten.models import ApiSurface, Endpoint, Severity

SCHEMES = {
    "bearer": {"type": "http", "scheme": "bearer"},
    "basic": {"type": "http", "scheme": "basic"},
    "queryKey": {"type": "apiKey", "in": "query", "name": "k"},
    "headerKey": {"type": "apiKey", "in": "header", "name": "X-Key"},
    "oauth": {"type": "oauth2", "flows": {}},
}


def api(
    paths: dict[str, Any],
    *,
    security: Any = None,
    schemes: dict[str, Any] | None = None,
) -> ApiSurface:
    doc: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": paths,
        "components": {"securitySchemes": schemes if schemes is not None else SCHEMES},
    }
    if security is not None:
        doc["security"] = security
    return parse_openapi(doc)


def op(**fields: Any) -> dict[str, Any]:
    return {"responses": {"200": {"description": "ok"}}, **fields}


def kinds(diff: SurfaceDiff) -> list[ChangeKind]:
    return [c.kind for _, c in diff.all_changes]


def one_change(old: dict[str, Any], new: dict[str, Any], **kw: Any) -> SurfaceDiff:
    return diff_surfaces(
        api({"/x": {"get": old}}, **kw), api({"/x": {"get": new}}, **kw)
    )


class TestEndpoints:
    def test_empty(self) -> None:
        diff = diff_surfaces(ApiSurface(), ApiSurface())
        assert not diff.has_changes
        assert diff.summary() == {
            "added": 0,
            "removed": 0,
            "changed": 0,
            "unchanged": 0,
            "security_regressions": 0,
            "max_severity": "info",
        }

    def test_identical(self) -> None:
        surface = api({"/users": {"get": op()}})
        diff = diff_surfaces(surface, copy.deepcopy(surface))
        assert not diff.has_changes
        assert diff.unchanged_count == 1

    def test_added_and_removed(self) -> None:
        old = api({"/users": {"get": op()}, "/old-api": {"get": op()}})
        new = api({"/users": {"get": op(), "post": op()}, "/new-api": {"get": op()}})
        diff = diff_surfaces(old, new)
        assert sorted(e.key for e in diff.added) == ["GET /new-api", "POST /users"]
        assert [e.key for e in diff.removed] == ["GET /old-api"]
        assert diff.unchanged_count == 1
        assert sorted(e.key for e in diff.delta_endpoints) == [
            "GET /new-api",
            "POST /users",
        ]
        assert ChangeKind.ENDPOINT_REMOVED in kinds(diff)

    def test_new_public_endpoint_in_authenticated_api(self) -> None:
        old = api({"/a": {"get": op()}}, security=[{"bearer": []}])
        new = api(
            {"/a": {"get": op()}, "/b": {"get": op(security=[])}, "/c": {"get": op()}},
            security=[{"bearer": []}],
        )
        diff = diff_surfaces(old, new)
        by_key = {c.key: c.changes[0] for c in diff.added_changes}
        assert by_key["GET /b"].kind == ChangeKind.ENDPOINT_ADDED_PUBLIC
        assert by_key["GET /b"].severity == Severity.MEDIUM
        assert by_key["GET /c"].kind == ChangeKind.ENDPOINT_ADDED
        assert by_key["GET /c"].severity == Severity.INFO

    def test_new_endpoint_in_public_api_is_info(self) -> None:
        diff = diff_surfaces(
            api({}, schemes={}), api({"/b": {"get": op()}}, schemes={})
        )
        assert diff.added_changes[0].changes[0].kind == ChangeKind.ENDPOINT_ADDED

    def test_template_parameter_rename_matches(self) -> None:
        old = api({"/u/{id}": {"get": op()}})
        new = api({"/u/{userId}": {"get": op()}})
        diff = diff_surfaces(old, new)
        assert not diff.added and not diff.removed
        assert diff.unchanged_count == 1

    def test_match_key_includes_base_path_and_graphql(self) -> None:
        ep = Endpoint(method="get", path="/u/{id}/", base_path="/v1")
        assert match_key(ep) == "GET /v1/u/{}"

    def test_base_path_change_is_add_and_remove(self) -> None:
        old = parse_openapi(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "/v1"}],
                "paths": {"/x": {"get": op()}},
            }
        )
        new = parse_openapi(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "/v2"}],
                "paths": {"/x": {"get": op()}},
            }
        )
        diff = diff_surfaces(old, new)
        assert len(diff.added) == len(diff.removed) == 1


class TestSecurity:
    def test_auth_removed(self) -> None:
        diff = one_change(op(security=[{"bearer": []}]), op(security=[]))
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.AUTH_REMOVED
        assert change.severity == Severity.CRITICAL
        assert diff.max_severity == Severity.CRITICAL
        assert diff.security_regressions

    def test_auth_removed_by_dropping_global_security(self) -> None:
        old = api({"/x": {"get": op()}}, security=[{"bearer": []}])
        new = api({"/x": {"get": op()}})
        assert kinds(diff_surfaces(old, new)) == [ChangeKind.AUTH_REMOVED]

    def test_auth_made_optional(self) -> None:
        diff = one_change(
            op(security=[{"bearer": []}]), op(security=[{"bearer": []}, {}])
        )
        assert kinds(diff) == [ChangeKind.AUTH_MADE_OPTIONAL]
        assert diff.max_severity == Severity.CRITICAL

    def test_auth_added_is_info(self) -> None:
        diff = one_change(op(security=[]), op(security=[{"bearer": []}]))
        assert kinds(diff) == [ChangeKind.AUTH_ADDED]
        assert not diff.security_regressions

    def test_optional_to_required(self) -> None:
        diff = one_change(
            op(security=[{"bearer": []}, {}]), op(security=[{"bearer": []}])
        )
        assert kinds(diff) == [ChangeKind.AUTH_ADDED]

    def test_weaker_scheme(self) -> None:
        diff = one_change(
            op(security=[{"bearer": []}]), op(security=[{"queryKey": []}])
        )
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.AUTH_WEAKENED
        assert change.severity == Severity.HIGH
        assert "removed: bearer" in change.detail

    def test_weaker_alternative_added(self) -> None:
        diff = one_change(
            op(security=[{"oauth": []}]), op(security=[{"oauth": []}, {"basic": []}])
        )
        assert kinds(diff) == [ChangeKind.AUTH_WEAKENED]

    def test_and_factor_dropped(self) -> None:
        diff = one_change(
            op(security=[{"bearer": [], "headerKey": []}]),
            op(security=[{"bearer": []}]),
        )
        assert kinds(diff) == [ChangeKind.AUTH_WEAKENED]

    def test_equal_strength_swap_is_low(self) -> None:
        diff = one_change(
            op(security=[{"basic": []}]), op(security=[{"headerKey": []}])
        )
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.AUTH_CHANGED
        assert change.severity == Severity.LOW

    def test_stronger_scheme_is_low(self) -> None:
        assert kinds(
            one_change(op(security=[{"queryKey": []}]), op(security=[{"oauth": []}]))
        ) == [ChangeKind.AUTH_CHANGED]

    def test_scope_downgrade(self) -> None:
        diff = one_change(
            op(security=[{"oauth": ["admin", "read"]}]),
            op(security=[{"oauth": ["read"]}]),
        )
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.SCOPES_REDUCED
        assert change.severity == Severity.MEDIUM
        assert "admin" in change.detail
        assert diff.security_regressions

    def test_scope_replaced(self) -> None:
        diff = one_change(
            op(security=[{"oauth": ["pets:admin"]}]),
            op(security=[{"oauth": ["pets:read"]}]),
        )
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.SCOPES_REDUCED
        assert "now: pets:read" in change.detail

    def test_scope_added_is_info(self) -> None:
        assert kinds(
            one_change(
                op(security=[{"oauth": ["read"]}]),
                op(security=[{"oauth": ["read", "write"]}]),
            )
        ) == [ChangeKind.SCOPES_ADDED]

    def test_undeclared_to_public_is_no_change(self) -> None:
        assert not one_change(op(), op(security=[])).has_changes

    def test_scheme_changed_globally(self) -> None:
        old = api(
            {},
            schemes={
                "main": {"type": "http", "scheme": "bearer"},
                "gone": {"type": "http", "scheme": "basic"},
            },
        )
        new = api({}, schemes={"main": {"type": "apiKey", "in": "query", "name": "k"}})
        diff = diff_surfaces(old, new)
        by_kind = {c.kind: c for c in diff.global_changes}
        assert by_kind[ChangeKind.SCHEME_CHANGED].severity == Severity.HIGH
        assert by_kind[ChangeKind.SCHEME_REMOVED].severity == Severity.INFO
        assert ("*", by_kind[ChangeKind.SCHEME_CHANGED]) in diff.security_regressions


class TestParametersAndBodies:
    def test_param_added(self) -> None:
        diff = one_change(
            op(),
            op(
                parameters=[
                    {
                        "name": "include_deleted",
                        "in": "query",
                        "schema": {"type": "boolean"},
                    }
                ]
            ),
        )
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.PARAM_ADDED
        assert change.severity == Severity.LOW
        assert "include_deleted" in change.detail

    @pytest.mark.parametrize("name", ["debug", "is_admin", "role", "X-Tenant-Id"])
    def test_privileged_param_added_is_medium(self, name: str) -> None:
        diff = one_change(
            op(),
            op(
                parameters=[{"name": name, "in": "query", "schema": {"type": "string"}}]
            ),
        )
        assert diff.changed[0].changes[0].severity == Severity.MEDIUM
        assert diff.security_regressions

    def test_param_removed_and_changed(self) -> None:
        old = op(
            parameters=[
                {"name": "a", "in": "query", "schema": {"type": "string"}},
                {"name": "b", "in": "query", "schema": {"type": "string"}},
            ]
        )
        new = op(
            parameters=[
                {
                    "name": "a",
                    "in": "query",
                    "required": True,
                    "schema": {"type": "integer"},
                }
            ]
        )
        changes = {
            c.kind: c
            for c in diff_surfaces(api({"/x": {"get": old}}), api({"/x": {"get": new}}))
            .changed[0]
            .changes
        }
        assert changes[ChangeKind.PARAM_REMOVED].name == "b"
        assert "now required" in changes[ChangeKind.PARAM_CHANGED].detail
        assert "type string -> integer" in changes[ChangeKind.PARAM_CHANGED].detail

    def test_header_names_are_case_insensitive(self) -> None:
        old = op(
            parameters=[
                {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}
            ]
        )
        new = op(
            parameters=[
                {"name": "x-trace", "in": "header", "schema": {"type": "string"}}
            ]
        )
        assert not one_change(old, new).has_changes

    def test_path_param_rename_is_not_a_change(self) -> None:
        old = api(
            {
                "/u/{id}": {
                    "get": op(
                        parameters=[
                            {"name": "id", "in": "path", "schema": {"type": "integer"}}
                        ]
                    )
                }
            }
        )
        new = api(
            {
                "/u/{uid}": {
                    "get": op(
                        parameters=[
                            {"name": "uid", "in": "path", "schema": {"type": "integer"}}
                        ]
                    )
                }
            }
        )
        assert not diff_surfaces(old, new).has_changes

    def test_ref_param_removal_and_path_level_param(self) -> None:
        components = {
            "parameters": {
                "Page": {"name": "page", "in": "query", "schema": {"type": "integer"}}
            }
        }
        old = parse_openapi(
            {
                "openapi": "3.0.0",
                "components": components,
                "paths": {
                    "/x": {
                        "get": op(parameters=[{"$ref": "#/components/parameters/Page"}])
                    }
                },
            }
        )
        new = parse_openapi(
            {
                "openapi": "3.0.0",
                "paths": {
                    "/x": {
                        "parameters": [
                            {
                                "name": "admin",
                                "in": "query",
                                "schema": {"type": "boolean"},
                            }
                        ],
                        "get": op(),
                    }
                },
            }
        )
        changes = {c.kind: c for c in diff_surfaces(old, new).changed[0].changes}
        assert changes[ChangeKind.PARAM_REMOVED].name == "page"
        assert changes[ChangeKind.PARAM_ADDED].name == "admin"
        assert changes[ChangeKind.PARAM_ADDED].severity == Severity.MEDIUM

    def body(
        self,
        props: dict[str, Any],
        media: str = "application/json",
        required: list[str] | None = None,
    ) -> dict[str, Any]:
        schema: dict[str, Any] = {"type": "object", "properties": props}
        if required:
            schema["required"] = required
        return op(requestBody={"content": {media: {"schema": schema}}})

    def test_body_field_added(self) -> None:
        old = self.body({"name": {"type": "string"}})
        new = self.body(
            {
                "name": {"type": "string"},
                "role": {"type": "string"},
                "nickname": {"type": "string"},
                "id": {"type": "integer", "readOnly": True},
            },
            required=["role"],
        )
        changes = {
            c.name: c
            for c in diff_surfaces(
                api({"/x": {"post": old}}), api({"/x": {"post": new}})
            )
            .changed[0]
            .changes
        }
        assert set(changes) == {"role", "nickname"}
        assert changes["role"].severity == Severity.MEDIUM
        assert "(required)" in changes["role"].detail
        assert changes["nickname"].severity == Severity.LOW

    def test_body_added_removed_and_media_type(self) -> None:
        body = self.body({"a": {"type": "string"}})
        form = self.body(
            {"a": {"type": "string"}}, media="application/x-www-form-urlencoded"
        )
        assert ChangeKind.BODY_ADDED in kinds(
            diff_surfaces(api({"/x": {"post": op()}}), api({"/x": {"post": body}}))
        )
        assert ChangeKind.BODY_REMOVED in kinds(
            diff_surfaces(api({"/x": {"post": body}}), api({"/x": {"post": op()}}))
        )
        assert kinds(
            diff_surfaces(api({"/x": {"post": body}}), api({"/x": {"post": form}}))
        ) == [ChangeKind.BODY_MEDIA_TYPE_CHANGED]

    def test_body_field_removed(self) -> None:
        diff = diff_surfaces(
            api({"/x": {"post": self.body({"a": {"type": "string"}})}}),
            api({"/x": {"post": self.body({})}}),
        )
        assert kinds(diff) == [ChangeKind.BODY_FIELD_REMOVED]

    def test_response_codes_and_deprecation(self) -> None:
        new = {
            "responses": {"200": {"description": "ok"}, "500": {"description": "x"}},
            "deprecated": True,
        }
        changes = {c.kind: c for c in one_change(op(), new).changed[0].changes}
        assert "added: 500" in changes[ChangeKind.RESPONSES_CHANGED].detail
        assert ChangeKind.DEPRECATED in changes


class TestDiffProperties:
    def test_idempotent_and_pure(self) -> None:
        old = api({"/a": {"get": op(security=[{"bearer": []}])}, "/b": {"get": op()}})
        new = api({"/a": {"get": op(security=[])}, "/c": {"post": op()}})
        snapshot = (old.model_dump(), new.model_dump())
        first = diff_surfaces(old, new)
        second = diff_surfaces(old, new)
        assert first.model_dump() == second.model_dump()
        assert (old.model_dump(), new.model_dump()) == snapshot

    def test_changes_sorted_by_severity(self) -> None:
        old = api({"/a": {"get": op(security=[{"bearer": []}])}, "/b": {"get": op()}})
        new = api(
            {
                "/a": {"get": op(security=[])},
                "/b": {
                    "get": op(
                        parameters=[
                            {"name": "x", "in": "query", "schema": {"type": "string"}}
                        ]
                    )
                },
            }
        )
        diff = diff_surfaces(old, new)
        assert [c.key for c in diff.changed] == ["GET /a", "GET /b"]
        assert [e.key for e in diff.changed_endpoints] == ["GET /a", "GET /b"]

    def test_complex_scenario(self) -> None:
        """Ported from legacy test_spec_differ_complex_scenario."""
        old = api(
            {
                "/users": {"get": op()},
                "/admin": {"get": op(security=[{"bearer": []}])},
                "/deprecated": {"get": op()},
            }
        )
        new = api(
            {
                "/users": {
                    "get": op(
                        parameters=[
                            {"name": "q", "in": "query", "schema": {"type": "string"}}
                        ]
                    )
                },
                "/admin": {"get": op(security=[])},
                "/v2/payments": {"post": op(security=[{"bearer": []}])},
            }
        )
        diff = diff_surfaces(old, new)
        summary = diff.summary()
        assert (summary["added"], summary["removed"], summary["changed"]) == (1, 1, 2)
        critical = [
            (k, c) for k, c in diff.all_changes if c.severity == Severity.CRITICAL
        ]
        assert [k for k, _ in critical] == ["GET /admin"]
        assert summary["max_severity"] == "critical"

    def test_graphql_fields_are_matched_and_compared(self) -> None:
        from chaos_kitten.ingest import parse_graphql_sdl

        old = parse_graphql_sdl("type Query { user(id: ID!): String }")
        new = parse_graphql_sdl(
            "type Query { user(id: ID!, isAdmin: Boolean): String  extra: Int }"
        )
        diff = diff_surfaces(old, new)
        assert [e.key for e in diff.added] == ["POST /graphql#query.extra"]
        change = diff.changed[0].changes[0]
        assert change.kind == ChangeKind.BODY_FIELD_ADDED
        assert change.name == "isAdmin"
        assert change.severity == Severity.MEDIUM


class TestNestedBodies:
    """Changes inside nested objects, arrays, wrappers and variants are reported."""

    def body(self, schema: dict[str, Any]) -> dict[str, Any]:
        return op(requestBody={"content": {"application/json": {"schema": schema}}})

    def diff(self, old: dict[str, Any], new: dict[str, Any]) -> SurfaceDiff:
        return diff_surfaces(
            api({"/x": {"post": self.body(old)}}), api({"/x": {"post": self.body(new)}})
        )

    @staticmethod
    def wrapper(props: dict[str, Any]) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"user": {"type": "object", "properties": props}},
        }

    def test_graphql_input_object_field(self) -> None:
        from chaos_kitten.ingest import parse_graphql_sdl

        old_sdl = "type Query { me: Int } input UpdateInput { id: ID! name: String } type Mutation { update(input: UpdateInput!): Int }"
        new_sdl = old_sdl.replace(
            "name: String }", "name: String isAdmin: Boolean nickname: String }"
        )
        diff = diff_surfaces(parse_graphql_sdl(old_sdl), parse_graphql_sdl(new_sdl))
        assert [e.key for e in diff.delta_endpoints] == [
            "POST /graphql#mutation.update"
        ]
        changes = {c.name: c for c in diff.changed[0].changes}
        assert set(changes) == {"input.isAdmin", "input.nickname"}
        assert changes["input.isAdmin"].severity == Severity.MEDIUM
        assert changes["input.nickname"].severity == Severity.LOW
        assert diff.security_regressions

    def test_wrapped_rest_body(self) -> None:
        base = {"name": {"type": "string"}}
        diff = self.diff(
            self.wrapper(base), self.wrapper({**base, "role": {"type": "string"}})
        )
        [change] = diff.changed[0].changes
        assert (change.kind, change.name, change.severity) == (
            ChangeKind.BODY_FIELD_ADDED,
            "user.role",
            Severity.MEDIUM,
        )

    def test_array_items(self) -> None:
        def items(props: dict[str, Any]) -> dict[str, Any]:
            return {
                "type": "object",
                "properties": {
                    "members": {
                        "type": "array",
                        "items": {"type": "object", "properties": props},
                    }
                },
            }

        diff = self.diff(
            items({"id": {"type": "integer"}}),
            items({"id": {"type": "integer"}, "permissions": {"type": "array"}}),
        )
        [change] = diff.changed[0].changes
        assert change.name == "members[].permissions"
        assert change.severity == Severity.MEDIUM

    def test_one_of_branch(self) -> None:
        def accounts(extra: dict[str, Any]) -> dict[str, Any]:
            return {
                "oneOf": [
                    {
                        "type": "object",
                        "properties": {
                            "kind": {"enum": ["personal"]},
                            "name": {"type": "string"},
                            **extra,
                        },
                    },
                    {
                        "type": "object",
                        "properties": {
                            "kind": {"enum": ["business"]},
                            "vat": {"type": "string"},
                        },
                    },
                ]
            }

        diff = self.diff(accounts({}), accounts({"role": {"type": "string"}}))
        [change] = diff.changed[0].changes
        assert (change.name, change.severity) == ("role", Severity.MEDIUM)

    def test_added_subtree_reported_once_with_privileged_severity(self) -> None:
        base = {"name": {"type": "string"}}
        new = {
            **base,
            "settings": {
                "type": "object",
                "properties": {
                    "theme": {"type": "string"},
                    "isAdmin": {"type": "boolean"},
                },
            },
        }
        diff = self.diff(
            {"type": "object", "properties": base},
            {"type": "object", "properties": new},
        )
        [change] = diff.changed[0].changes
        assert change.name == "settings"
        assert change.severity == Severity.MEDIUM

    def test_nested_removal(self) -> None:
        base = {"name": {"type": "string"}}
        diff = self.diff(
            self.wrapper({**base, "email": {"type": "string"}}), self.wrapper(base)
        )
        [change] = diff.changed[0].changes
        assert (change.kind, change.name) == (
            ChangeKind.BODY_FIELD_REMOVED,
            "user.email",
        )

    def test_non_privileged_nested_field_is_low(self) -> None:
        base = {"name": {"type": "string"}}
        diff = self.diff(
            self.wrapper(base), self.wrapper({**base, "nickname": {"type": "string"}})
        )
        [change] = diff.changed[0].changes
        assert (change.name, change.severity) == ("user.nickname", Severity.LOW)

    def test_identical_nested_bodies_are_unchanged(self) -> None:
        schema = self.wrapper(
            {
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            }
        )
        diff = self.diff(schema, copy.deepcopy(schema))
        assert not diff.has_changes
        assert diff.unchanged_count == 1

    def test_deep_and_wide_bodies_are_bounded(self) -> None:
        deep: dict[str, Any] = {"type": "string"}
        for i in range(200):
            deep = {"type": "object", "properties": {f"f{i}": deep}}
        wide = {
            "type": "object",
            "properties": {f"p{i}": {"type": "string"} for i in range(20_000)},
        }
        import time

        started = time.perf_counter()
        self.diff(deep, wide)
        assert time.perf_counter() - started < 5.0
