"""Tests for server URL handling (``chaos_kitten.ingest.servers``)."""

from __future__ import annotations

from typing import Any

import pytest

from chaos_kitten.ingest import parse_openapi
from chaos_kitten.ingest.servers import (
    base_path_for,
    normalize_path,
    resolve_server_url,
    server_path,
)
from chaos_kitten.planning import build_baseline_request

TARGET = "http://localhost:8080"


def doc_with_server(url: str) -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": url}],
        "paths": {"/users": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }


class TestNormalizePath:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("", ""),
            ("/", ""),
            ("v1/", "/v1"),
            ("//api//v1//", "/api/v1"),
            (".", ""),
            ("./", ""),
            ("./api/v2", "/api/v2"),
            ("../v1", "/v1"),
            ("../../../v1", "/v1"),
            ("/api/./v1/", "/api/v1"),
            ("/api/v0/../v1", "/api/v1"),
            ("/api/%2e/v1", "/api/v1"),
            ("/api/%2E%2e/v1", "/v1"),
            ("/a/b/c/../../d", "/a/d"),
        ],
    )
    def test_dot_segments_are_removed(self, raw: str, expected: str) -> None:
        assert normalize_path(raw) == expected

    @pytest.mark.parametrize(
        "raw", ["/v1.0", "/.well-known", "/..data", "/a..b", "/files/...", "/%2e%2e%2f"]
    )
    def test_dotted_names_are_kept(self, raw: str) -> None:
        # Only whole "." / ".." segments are dot segments; names containing dots stay.
        assert normalize_path(raw) == raw

    def test_server_path(self) -> None:
        assert server_path("./api/v2") == "/api/v2"
        assert server_path("https://host/./v1/../v2/") == "/v2"


class TestRelativeServers:
    @pytest.mark.parametrize(
        ("server", "expected_target"),
        [
            (".", "/users"),
            ("./", "/users"),
            ("./api/v2", "/api/v2/users"),
            ("../v1", "/v1/users"),
            ("/", "/users"),
            ("api/v2", "/api/v2/users"),
        ],
    )
    @pytest.mark.parametrize("source_url", [None, f"{TARGET}/docs/openapi.json"])
    def test_wire_path_has_no_dot_segments(
        self, server: str, expected_target: str, source_url: str | None
    ) -> None:
        surface = parse_openapi(
            doc_with_server(server), base_url=TARGET, source_url=source_url
        )
        endpoint = surface.endpoints[0]
        request = build_baseline_request(endpoint)
        assert request.path == expected_target
        assert "/./" not in request.path and "/../" not in request.path
        assert all("/." not in s for s in surface.servers)

    def test_resolution_without_target(self) -> None:
        assert (
            resolve_server_url("./api/v2", base_url=None, source_url=None) == "/api/v2"
        )
        assert resolve_server_url(".", base_url=None, source_url=None) == "/"
        assert (
            resolve_server_url(
                "../v1", base_url=None, source_url="https://h/docs/spec.json"
            )
            == "https://h/v1"
        )

    def test_base_path_relative_to_target(self) -> None:
        assert base_path_for("./v1", "https://h/v1") == ""
        assert base_path_for("../api/v1", "https://h/api") == "/v1"
