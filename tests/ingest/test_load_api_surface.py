"""Tests for :func:`chaos_kitten.ingest.load_api_surface` (sources, sniffing, isolation)."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.ingest import (
    SpecError,
    SpecNotFoundError,
    SpecTooLargeError,
    load_api_surface,
)
from chaos_kitten.ingest.loader import DEFAULT_MAX_BYTES
from chaos_kitten.ingest.sniff import sniff_document
from tests.ingest.conftest import FakeFetch, fixture_path

MINIMAL = {
    "openapi": "3.0.0",
    "info": {"title": "m", "version": "1"},
    "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}},
}


class TestFormatDetection:
    @pytest.mark.parametrize(
        ("name", "spec_format"),
        [
            ("petstore-3.0.yaml", "openapi-3.0"),
            ("swagger-2.0.json", "openapi-2.0"),
            ("oas31.yaml", "openapi-3.1"),
            ("postman-collection.json", "postman-2.1"),
            ("schema.graphql", "graphql"),
            ("introspection.json", "graphql"),
        ],
    )
    async def test_auto_detects_fixtures(self, name: str, spec_format: str) -> None:
        surface = await load_api_surface(str(fixture_path(name)))
        assert surface.spec_format == spec_format
        assert surface.endpoints

    async def test_sdl_without_graphql_suffix(
        self, write_spec: Callable[..., Path]
    ) -> None:
        path = write_spec("type Query { hello: String }", "schema.txt")
        surface = await load_api_surface(str(path))
        assert [e.key for e in surface.endpoints] == ["POST /graphql#query.hello"]

    async def test_graphql_endpoint_path(self) -> None:
        surface = await load_api_surface(
            str(fixture_path("schema.graphql")), graphql_endpoint="/api/graphql"
        )
        assert all(e.path == "/api/graphql" for e in surface.endpoints)

    async def test_paths_only_document_is_openapi(
        self, write_spec: Callable[..., Path]
    ) -> None:
        path = write_spec({"paths": {"/x": {"get": {}}}}, "spec.json")
        surface = await load_api_surface(str(path))
        assert surface.spec_format == "openapi-3.0"

    async def test_fmt_override(self, write_spec: Callable[..., Path]) -> None:
        doc = {
            "info": {"name": "c"},
            "item": [{"name": "r", "request": {"method": "GET", "url": "https://h/x"}}],
        }
        path = write_spec(doc, "c.json")
        assert (
            await load_api_surface(str(path), fmt="postman")
        ).spec_format == "postman-2.1"
        with pytest.raises(SpecError):
            await load_api_surface(str(path), fmt="openapi")

    async def test_fmt_graphql_requires_introspection_json(
        self, write_spec: Callable[..., Path]
    ) -> None:
        path = write_spec(MINIMAL, "spec.json")
        with pytest.raises(SpecError, match="introspection"):
            await load_api_surface(str(path), fmt="graphql")

    @pytest.mark.parametrize(
        "content",
        [
            '{"hello": "world"}',
            "[1, 2, 3]",
            "just some text",
            "a: [unclosed",
            '{"openapi": "9.0.0", "paths": {}}',
        ],
    )
    async def test_unrecognized_or_invalid(
        self, write_spec: Callable[..., Path], content: str
    ) -> None:
        path = write_spec(content, "spec.yaml")
        with pytest.raises(SpecError):
            await load_api_surface(str(path))

    def test_sniff_document_returns_parsed_payload(self) -> None:
        kind, payload = sniff_document(json.dumps(MINIMAL))
        assert kind == "openapi"
        assert payload["paths"]


class TestLocalSources:
    async def test_local_paths_are_never_fetched(
        self, write_spec: Callable[..., Path]
    ) -> None:
        fetch = FakeFetch()
        path = write_spec(MINIMAL, "spec.json")
        surface = await load_api_surface(str(path), fetch=fetch)
        assert [e.key for e in surface.endpoints] == ["GET /ping"]
        assert fetch.calls == []

    async def test_relative_and_home_paths(
        self,
        write_spec: Callable[..., Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        write_spec(MINIMAL, "spec.json")
        monkeypatch.chdir(tmp_path)
        assert (await load_api_surface("spec.json")).endpoints
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))  # "~" on Windows
        assert (await load_api_surface("~/spec.json")).endpoints

    async def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(SpecNotFoundError):
            await load_api_surface(str(tmp_path / "nope.yaml"))

    @pytest.mark.parametrize("source", ["", "   "])
    async def test_empty_source(self, source: str) -> None:
        with pytest.raises(SpecError, match="no API spec"):
            await load_api_surface(source)

    async def test_oversized_file(self, write_spec: Callable[..., Path]) -> None:
        path = write_spec(b" " * (DEFAULT_MAX_BYTES + 1), "big.json")
        with pytest.raises(SpecTooLargeError):
            await load_api_surface(str(path))

    async def test_directory(self, tmp_path: Path) -> None:
        with pytest.raises(SpecError):
            await load_api_surface(str(tmp_path))

    async def test_base_url_is_propagated(self) -> None:
        surface = await load_api_surface(
            str(fixture_path("petstore-3.0.yaml")),
            base_url="https://api.kitten.example/v1",
        )
        assert all(e.base_path in ("", "/uploads") for e in surface.endpoints)

    async def test_local_file_refs_are_confined(self, tmp_path: Path) -> None:
        (tmp_path / "secret.json").write_text(
            json.dumps({"type": "string", "description": "TOPSECRET"})
        )
        spec_dir = tmp_path / "spec"
        (spec_dir / "schemas").mkdir(parents=True)
        (spec_dir / "schemas" / "ok.json").write_text(json.dumps({"type": "integer"}))
        doc = {
            "openapi": "3.0.0",
            "paths": {
                "/a": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "schemas/ok.json"}
                                }
                            }
                        },
                        "responses": {},
                    }
                },
                "/b": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "../secret.json"}
                                }
                            }
                        },
                        "responses": {},
                    }
                },
            },
        }
        (spec_dir / "api.json").write_text(json.dumps(doc))
        surface = await load_api_surface(str(spec_dir / "api.json"))
        assert surface.find("POST", "/a").request_body.json_schema == {
            "type": "integer"
        }  # type: ignore[union-attr]
        assert "TOPSECRET" not in surface.model_dump_json()


class TestRemoteSources:
    async def test_url_is_fetched_through_fetch_only(self) -> None:
        fetch = FakeFetch(
            {"https://specs.example/api/openapi.json": json.dumps(MINIMAL)}
        )
        surface = await load_api_surface(
            "https://specs.example/api/openapi.json", fetch=fetch
        )
        assert fetch.calls == ["https://specs.example/api/openapi.json"]
        assert [e.key for e in surface.endpoints] == ["GET /ping"]

    @pytest.mark.skipif(
        sys.platform == "win32", reason='"http:" is not a valid Windows file name'
    )
    async def test_url_is_never_read_from_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``Path("http://x/spec.json")`` is ``http:/x/spec.json``: plant a decoy there."""
        decoy = tmp_path / "http:" / "x"
        decoy.mkdir(parents=True)
        (decoy / "spec.json").write_text(
            json.dumps({**MINIMAL, "paths": {"/decoy": {"get": {}}}})
        )
        monkeypatch.chdir(tmp_path)
        fetch = FakeFetch({"http://x/spec.json": json.dumps(MINIMAL)})
        surface = await load_api_surface("http://x/spec.json", fetch=fetch)
        assert [e.key for e in surface.endpoints] == ["GET /ping"]
        with pytest.raises(SpecError, match="no fetcher"):
            await load_api_surface("http://x/spec.json")

    async def test_fetch_errors_become_spec_errors(self) -> None:
        with pytest.raises(SpecError, match="could not download spec"):
            await load_api_surface(
                "https://specs.example/missing.json", fetch=FakeFetch()
            )

    async def test_chaos_kitten_errors_from_fetch_propagate(self) -> None:
        class OutOfScope(ChaosKittenError):
            pass

        async def fetch(url: str) -> str:
            raise OutOfScope(f"{url} is out of scope")

        with pytest.raises(OutOfScope):
            await load_api_surface("https://elsewhere.example/spec.json", fetch=fetch)

    async def test_fetch_returning_non_text(self) -> None:
        async def fetch(url: str) -> Any:
            return b"bytes"

        with pytest.raises(SpecError, match="expected text"):
            await load_api_surface("https://specs.example/spec.json", fetch=fetch)

    async def test_oversized_remote_document(self) -> None:
        fetch = FakeFetch(
            {"https://specs.example/big.json": " " * (DEFAULT_MAX_BYTES + 1)}
        )
        with pytest.raises(SpecTooLargeError):
            await load_api_surface("https://specs.example/big.json", fetch=fetch)

    async def test_relative_server_resolved_against_spec_url(self) -> None:
        doc = {**MINIMAL, "servers": [{"url": "v2"}]}
        fetch = FakeFetch({"https://specs.example/api/openapi.json": json.dumps(doc)})
        surface = await load_api_surface(
            "https://specs.example/api/openapi.json", fetch=fetch
        )
        assert surface.servers == ["https://specs.example/api/v2"]


class TestRemoteRefs:
    DOC = {
        "openapi": "3.0.0",
        "paths": {
            "/x": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "https://schemas.example/pet.json#/Pet"
                                }
                            }
                        }
                    },
                    "responses": {},
                }
            }
        },
    }
    REMOTE = {
        "https://schemas.example/pet.json": json.dumps(
            {"Pet": {"type": "object", "properties": {"name": {"type": "string"}}}}
        )
    }

    async def test_refused_by_default(self, write_spec: Callable[..., Path]) -> None:
        fetch = FakeFetch(self.REMOTE)
        surface = await load_api_surface(
            str(write_spec(self.DOC, "api.json")), fetch=fetch
        )
        assert fetch.calls == []
        assert any("remote reference refused" in w for w in surface.warnings)

    async def test_allowed_with_fetch(self, write_spec: Callable[..., Path]) -> None:
        fetch = FakeFetch(self.REMOTE)
        surface = await load_api_surface(
            str(write_spec(self.DOC, "api.json")), fetch=fetch, allow_remote_refs=True
        )
        assert fetch.calls == ["https://schemas.example/pet.json"]
        body = surface.find("POST", "/x").request_body  # type: ignore[union-attr]
        assert body is not None
        assert body.json_schema["properties"] == {"name": {"type": "string"}}

    async def test_allowed_without_fetch_warns(
        self, write_spec: Callable[..., Path]
    ) -> None:
        surface = await load_api_surface(
            str(write_spec(self.DOC, "api.json")), allow_remote_refs=True
        )
        assert surface.warnings[0].startswith("allow_remote_refs is on but no fetcher")

    async def test_fetch_failure_is_a_warning(
        self, write_spec: Callable[..., Path]
    ) -> None:
        surface = await load_api_surface(
            str(write_spec(self.DOC, "api.json")),
            fetch=FakeFetch(),
            allow_remote_refs=True,
        )
        assert any("LookupError" in w for w in surface.warnings)


class TestPostmanEnvironment:
    async def test_environment_file_is_applied(self) -> None:
        surface = await load_api_surface(
            str(fixture_path("postman-collection.json")),
            postman_environment=str(fixture_path("postman-environment.json")),
        )
        assert "https://staging.kitten.example/v2" in surface.servers
        assert "STAGING-SECRET" not in surface.model_dump_json()

    async def test_remote_environment_uses_fetch(self) -> None:
        env_url = "https://cfg.example/env.json"
        fetch = FakeFetch(
            {env_url: fixture_path("postman-environment.json").read_text()}
        )
        surface = await load_api_surface(
            str(fixture_path("postman-collection.json")),
            postman_environment=env_url,
            fetch=fetch,
        )
        assert fetch.calls == [env_url]
        assert "https://staging.kitten.example/v2" in surface.servers

    async def test_environment_is_ignored_for_openapi(self) -> None:
        surface = await load_api_surface(
            str(fixture_path("oas31.yaml")), postman_environment="/does/not/exist.json"
        )
        assert surface.spec_format == "openapi-3.1"


async def test_hostile_yaml_is_rejected_quickly(
    write_spec: Callable[..., Path],
) -> None:
    import time

    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{chr(98 + i)}: &{chr(98 + i)} [*{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}]\n"
        for i in range(8)
    )
    path = write_spec(bomb, "bomb.yaml")
    started = time.perf_counter()
    with pytest.raises(SpecError):
        await load_api_surface(str(path))
    assert time.perf_counter() - started < 2.0


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
async def test_unreadable_file(write_spec: Callable[..., Path]) -> None:
    path = write_spec(MINIMAL, "locked.json")
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):  # running as root: permissions are not enforced
            pytest.skip("permissions not enforced for this user")
        with pytest.raises(SpecError):
            await load_api_surface(str(path))
    finally:
        path.chmod(0o600)
