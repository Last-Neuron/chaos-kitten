"""Tests for the in-house ``$ref`` resolver: correctness, confinement and bounds."""

from __future__ import annotations

import copy
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.ingest import parse_openapi
from chaos_kitten.ingest.refs import (
    CIRCULAR_KEY,
    TRUNCATED_KEY,
    UNRESOLVED_KEY,
    RefResolver,
    fetch_remote_documents,
    is_marker,
    iter_refs,
)
from tests.ingest.conftest import FakeFetch

SECRET = "TOP-SECRET-FILE-CONTENT"


def _doc(**schemas: Any) -> dict[str, Any]:
    return {"components": {"schemas": schemas}}


def _ref(name: str) -> dict[str, str]:
    return {"$ref": f"#/components/schemas/{name}"}


class TestLocalRefs:
    def test_resolve_follows_chains(self) -> None:
        doc = _doc(A=_ref("B"), B=_ref("C"), C={"type": "string"})
        assert RefResolver(doc).resolve(_ref("A")) == {"type": "string"}

    def test_resolve_overlays_siblings(self) -> None:
        doc = _doc(A={"type": "string", "description": "orig"})
        node = {"$ref": "#/components/schemas/A", "description": "override"}
        assert RefResolver(doc).resolve(node) == {
            "type": "string",
            "description": "override",
        }

    def test_resolve_cycle_returns_marker_and_warns(self) -> None:
        doc = _doc(A=_ref("B"), B=_ref("A"))
        resolver = RefResolver(doc)
        result = resolver.resolve(_ref("A"))
        assert CIRCULAR_KEY in result
        assert is_marker(result)
        assert any("cycle" in w for w in resolver.warnings)

    def test_missing_target(self) -> None:
        resolver = RefResolver(_doc())
        assert resolver.resolve(_ref("Nope")) == {
            UNRESOLVED_KEY: "#/components/schemas/Nope"
        }
        assert resolver.lookup("#/components/schemas/Nope") is None
        assert any("does not exist" in w for w in resolver.warnings)

    def test_non_pointer_fragment(self) -> None:
        resolver = RefResolver(_doc())
        assert UNRESOLVED_KEY in resolver.resolve({"$ref": "#anchor"})
        assert any("JSON-pointer" in w for w in resolver.warnings)

    def test_escaped_and_percent_encoded_pointer(self) -> None:
        doc = {"paths": {"/users/{id}": {"x": 1}}}
        resolver = RefResolver(doc)
        assert resolver.lookup("#/paths/~1users~1{id}") == {"x": 1}
        assert resolver.lookup("#/paths/~1users~1%7Bid%7D") == {"x": 1}

    def test_deref_inlines_nested_refs(self) -> None:
        doc = _doc(
            User={"type": "object", "properties": {"address": _ref("Address")}},
            Address={"type": "object", "properties": {"city": {"type": "string"}}},
        )
        result = RefResolver(doc).deref(_ref("User"))
        assert result == {
            "type": "object",
            "properties": {
                "address": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                }
            },
        }

    def test_deref_recursive_schema_terminates_with_marker(self) -> None:
        doc = _doc(
            Node={
                "type": "object",
                "properties": {"children": {"type": "array", "items": _ref("Node")}},
            }
        )
        result = RefResolver(doc).deref(_ref("Node"))
        assert result["properties"]["children"]["items"] == {
            CIRCULAR_KEY: "#/components/schemas/Node"
        }

    def test_deref_leaves_literal_data_alone(self) -> None:
        literal = {"$ref": "#/components/schemas/Secret"}
        doc = _doc(
            Secret={"type": "string"},
            Thing={
                "type": "object",
                "example": literal,
                "default": [literal],
                "enum": [literal],
                "x-extension": literal,
            },
        )
        result = RefResolver(doc).deref(_ref("Thing"))
        assert result["example"] == literal
        assert result["default"] == [literal]
        assert result["enum"] == [literal]
        assert result["x-extension"] == literal

    def test_property_named_like_keywords(self) -> None:
        doc = _doc(
            T={
                "type": "object",
                "properties": {"$ref": {"type": "string"}, "example": _ref("U")},
            },
            U={"type": "integer"},
        )
        result = RefResolver(doc).deref(_ref("T"))
        assert result["properties"] == {
            "$ref": {"type": "string"},
            "example": {"type": "integer"},
        }

    def test_root_document_is_never_mutated(self) -> None:
        doc = _doc(
            A={"type": "object", "properties": {"b": _ref("B")}}, B={"type": "string"}
        )
        snapshot = copy.deepcopy(doc)
        resolver = RefResolver(doc)
        resolver.deref(_ref("A"))
        resolver.resolve(_ref("A"))
        assert doc == snapshot

    def test_iter_refs(self) -> None:
        doc = {"a": _ref("A"), "b": [{"c": _ref("C")}], "example": _ref("Ignored")}
        assert sorted(iter_refs(doc)) == [
            "#/components/schemas/A",
            "#/components/schemas/C",
        ]


class TestBounds:
    def test_depth_limit(self) -> None:
        deep: dict[str, Any] = {"type": "string"}
        for _ in range(50):
            deep = {"type": "object", "properties": {"x": deep}}
        resolver = RefResolver({}, max_depth=20)
        result = resolver.deref(deep)
        assert TRUNCATED_KEY in json.dumps(result)
        assert any("deeper than 20" in w for w in resolver.warnings)

    def test_node_budget(self) -> None:
        wide = {
            "type": "object",
            "properties": {f"p{i}": {"type": "string"} for i in range(500)},
        }
        resolver = RefResolver({}, max_nodes=50)
        result = resolver.deref(wide)
        assert (
            sum(1 for v in result["properties"].values() if v == {TRUNCATED_KEY: True})
            > 400
        )
        assert any("too large" in w for w in resolver.warnings)

    def test_ref_nesting_limit(self) -> None:
        schemas = {
            f"S{i}": {"type": "object", "properties": {"next": _ref(f"S{i + 1}")}}
            for i in range(30)
        }
        schemas["S30"] = {"type": "string"}
        resolver = RefResolver(_doc(**schemas), max_ref_nesting=5)
        text = json.dumps(resolver.deref(_ref("S0")))
        assert text.count('"next"') == 5
        assert TRUNCATED_KEY in text
        assert any("nested references" in w for w in resolver.warnings)

    def test_long_ref_chain_in_resolve(self) -> None:
        schemas: dict[str, Any] = {f"S{i}": _ref(f"S{i + 1}") for i in range(200)}
        schemas["S200"] = {"type": "string"}
        assert RefResolver(_doc(**schemas)).resolve(_ref("S0")) == {TRUNCATED_KEY: True}

    def test_exponential_fan_out_is_bounded_and_shared(self) -> None:
        """Each schema refers to the previous one twice: 2**40 nodes if inlined naively."""
        schemas: dict[str, Any] = {"S0": {"type": "string"}}
        for i in range(1, 41):
            schemas[f"S{i}"] = {
                "type": "object",
                "properties": {"left": _ref(f"S{i - 1}"), "right": _ref(f"S{i - 1}")},
            }
        resolver = RefResolver(_doc(**schemas))
        started = time.perf_counter()
        first = resolver.deref(_ref("S40"))
        second = resolver.deref(_ref("S40"))
        assert time.perf_counter() - started < 2.0
        assert len(json.dumps(first)) < 2_000_000
        assert first["properties"]["left"]["type"] == "object"
        # Memoized sub-expansions are shared, not rebuilt.
        assert second["properties"]["left"] is first["properties"]["left"]

    def test_big_spec_keeps_every_endpoint_schema(self) -> None:
        """Regression: a lifetime node budget used to truncate later endpoints."""
        schemas: dict[str, Any] = {}
        for i in range(40):
            props: dict[str, Any] = {f"f{j}": {"type": "string"} for j in range(10)}
            if i:
                props["prev"] = _ref(f"S{i - 1}")
                props["items"] = {"type": "array", "items": _ref(f"S{max(i - 2, 0)}")}
            schemas[f"S{i}"] = {"type": "object", "properties": props}
        paths = {
            f"/r{k}": {
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": _ref(f"S{39 - k % 5}")}
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
            for k in range(400)
        }
        doc = {
            "openapi": "3.0.0",
            "info": {"title": "big", "version": "1"},
            "paths": paths,
            **_doc(**schemas),
        }
        surface = parse_openapi(doc)
        assert len(surface.endpoints) == 400
        for endpoint in surface.endpoints:
            assert endpoint.request_body is not None
            assert "f0" in endpoint.request_body.json_schema.get("properties", {})


class TestFileRefs:
    @pytest.fixture
    def layout(self, tmp_path: Path) -> Path:
        spec_dir = tmp_path / "spec"
        (spec_dir / "schemas").mkdir(parents=True)
        (tmp_path / "secret.json").write_text(
            json.dumps({"type": "string", "description": SECRET})
        )
        (spec_dir / "schemas" / "pet.yaml").write_text(
            "type: object\nproperties:\n  owner: {$ref: './owner.json'}\n  name: {type: string}\n"
        )
        (spec_dir / "schemas" / "owner.json").write_text(
            '{"type": "object", "properties": {"id": {"type": "integer"}}}'
        )
        (spec_dir / "schemas" / "escape.yaml").write_text("$ref: '../../secret.json'\n")
        (spec_dir / "notes.txt").write_text('{"type": "string"}')
        return spec_dir

    def _resolver(self, spec_dir: Path) -> RefResolver:
        return RefResolver(
            {}, source_dir=spec_dir, source_url=(spec_dir / "api.yaml").as_uri()
        )

    def test_relative_file_refs_inside_the_spec_dir(self, layout: Path) -> None:
        result = self._resolver(layout).deref({"$ref": "schemas/pet.yaml"})
        assert result["properties"]["owner"] == {
            "type": "object",
            "properties": {"id": {"type": "integer"}},
        }

    def test_file_ref_with_fragment(self, layout: Path) -> None:
        result = self._resolver(layout).deref(
            {"$ref": "schemas/pet.yaml#/properties/name"}
        )
        assert result == {"type": "string"}

    @pytest.mark.parametrize(
        "ref", ["../secret.json", "schemas/../../secret.json", "schemas/escape.yaml"]
    )
    def test_refs_escaping_the_spec_dir_are_refused(
        self, layout: Path, ref: str
    ) -> None:
        resolver = self._resolver(layout)
        result = resolver.deref({"$ref": ref})
        assert SECRET not in json.dumps(result)
        assert UNRESOLVED_KEY in json.dumps(result)
        assert any("outside the spec directory" in w for w in resolver.warnings)

    def test_absolute_file_uri_is_refused(self, layout: Path) -> None:
        secret_uri = (layout.parent / "secret.json").as_uri()
        result = self._resolver(layout).deref({"$ref": secret_uri})
        assert SECRET not in json.dumps(result)

    @pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
    def test_symlink_escape_is_refused(self, layout: Path) -> None:
        (layout / "link.json").symlink_to(layout.parent / "secret.json")
        resolver = self._resolver(layout)
        assert SECRET not in json.dumps(resolver.deref({"$ref": "link.json"}))

    @pytest.fixture
    def hidden(self, layout: Path) -> Path:
        """Secrets in hidden directories and files next to the spec."""
        secret = json.dumps({"type": "string", "example": SECRET})
        for rel in (".secrets/creds.json", ".github/workflows/x.yml", ".env.json"):
            path = layout / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(secret)
        return layout

    @pytest.mark.parametrize(
        "ref",
        [
            "./.secrets/creds.json",
            ".secrets/creds.json#/example",
            ".github/workflows/x.yml",
            ".env.json",
            "schemas/../.secrets/creds.json",
        ],
    )
    def test_hidden_files_and_directories_are_refused(
        self, hidden: Path, ref: str
    ) -> None:
        resolver = self._resolver(hidden)
        result = resolver.deref({"$ref": ref})
        assert SECRET not in json.dumps(result)
        assert UNRESOLVED_KEY in json.dumps(result)
        assert any("hidden file or directory" in w for w in resolver.warnings)

    def test_hidden_file_uri_is_refused(self, hidden: Path) -> None:
        uri = (hidden / ".secrets" / "creds.json").as_uri()
        resolver = self._resolver(hidden)
        assert SECRET not in json.dumps(resolver.deref({"$ref": uri}))

    @pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
    def test_symlinks_into_or_named_like_hidden_files_are_refused(
        self, hidden: Path
    ) -> None:
        (hidden / "creds.json").symlink_to(hidden / ".secrets" / "creds.json")
        (hidden / "workflows").symlink_to(hidden / ".github" / "workflows")
        (hidden / "schemas" / ".alias.json").symlink_to(
            hidden / "schemas" / "owner.json"
        )
        resolver = self._resolver(hidden)
        for ref in ("creds.json", "workflows/x.yml", "schemas/.alias.json"):
            result = resolver.deref({"$ref": ref})
            assert UNRESOLVED_KEY in json.dumps(result), ref
            assert SECRET not in json.dumps(result)

    def test_a_hidden_spec_directory_itself_is_fine(self, tmp_path: Path) -> None:
        """Only components below the spec directory count."""
        spec_dir = tmp_path / ".config" / "api"
        spec_dir.mkdir(parents=True)
        (spec_dir / "owner.json").write_text('{"type": "integer"}')
        assert self._resolver(spec_dir).deref({"$ref": "owner.json"}) == {
            "type": "integer"
        }

    async def test_spec_loaded_from_disk_never_reads_hidden_refs(
        self, hidden: Path
    ) -> None:
        from chaos_kitten.ingest import load_api_surface

        spec = {
            "openapi": "3.0.3",
            "info": {"title": "t", "version": "1"},
            "paths": {
                "/notes": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "./.secrets/creds.json"}
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        path = hidden / "api.json"
        path.write_text(json.dumps(spec))
        surface = await load_api_surface(str(path))
        assert SECRET not in surface.model_dump_json()
        assert any("hidden file or directory" in w for w in surface.warnings)

    def test_only_json_and_yaml_files(self, layout: Path) -> None:
        resolver = self._resolver(layout)
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "notes.txt"})
        assert any(".json, .yaml and .yml" in w for w in resolver.warnings)

    def test_file_hosts_are_refused(self, layout: Path) -> None:
        resolver = self._resolver(layout)
        assert UNRESOLVED_KEY in resolver.deref(
            {"$ref": "file://evil.example/etc/passwd"}
        )

    def test_file_refs_need_a_known_directory(self) -> None:
        resolver = RefResolver({})
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "schemas/pet.yaml"})
        assert any("location is unknown" in w for w in resolver.warnings)

    def test_missing_file(self, layout: Path) -> None:
        resolver = self._resolver(layout)
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "nope.json"})
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "nope.json"})  # cached failure
        assert len([w for w in resolver.warnings if "nope.json" in w]) == 1

    def test_oversized_referenced_file(self, layout: Path) -> None:
        (layout / "big.json").write_text(
            '{"type": "string", "description": "' + "x" * 5000 + '"}'
        )
        resolver = RefResolver(
            {},
            source_dir=layout,
            source_url=(layout / "api.yaml").as_uri(),
            max_bytes=1000,
        )
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "big.json"})


class TestRemoteRefs:
    def test_remote_refs_are_refused_by_default(self) -> None:
        resolver = RefResolver({})
        result = resolver.deref({"$ref": "http://169.254.169.254/latest/meta-data/"})
        assert UNRESOLVED_KEY in result
        assert any("remote reference refused" in w for w in resolver.warnings)

    def test_relative_ref_of_a_remote_spec_is_remote(self) -> None:
        resolver = RefResolver(
            {}, source_url="https://api.example.com/spec/openapi.yaml"
        )
        assert UNRESOLVED_KEY in resolver.deref({"$ref": "schemas.yaml#/Pet"})
        assert any("remote reference refused" in w for w in resolver.warnings)

    def test_prefetched_remote_documents_are_used(self) -> None:
        url = "https://schemas.example.com/pet.json"
        resolver = RefResolver({}, remote_documents={url: {"Pet": {"type": "object"}}})
        assert resolver.deref({"$ref": f"{url}#/Pet"}) == {"type": "object"}

    def test_remote_documents_cannot_reference_local_files(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "secret.json").write_text(json.dumps({"description": SECRET}))
        url = "https://schemas.example.com/pet.json"
        remote = {"Pet": {"$ref": (tmp_path / "secret.json").as_uri()}}
        resolver = RefResolver(
            {},
            source_dir=tmp_path,
            source_url=(tmp_path / "api.yaml").as_uri(),
            remote_documents={url: remote},
        )
        result = resolver.deref({"$ref": f"{url}#/Pet"})
        assert SECRET not in json.dumps(result)
        assert any("may not reference local files" in w for w in resolver.warnings)

    async def test_fetch_remote_documents_walks_chains(self) -> None:
        fetch = FakeFetch(
            {
                "https://a.example/one.json": json.dumps(
                    {"One": {"$ref": "two.json#/Two"}}
                ),
                "https://a.example/two.json": json.dumps({"Two": {"type": "integer"}}),
            }
        )
        doc = {"x": {"$ref": "https://a.example/one.json#/One"}, "y": _ref("Local")}
        documents, warnings = await fetch_remote_documents(doc, fetch=fetch)
        assert sorted(fetch.calls) == [
            "https://a.example/one.json",
            "https://a.example/two.json",
        ]
        assert warnings == []
        resolver = RefResolver(doc, remote_documents=documents)
        assert resolver.deref(doc["x"]) == {"type": "integer"}

    async def test_fetch_remote_documents_never_fetches_other_schemes(
        self, tmp_path: Path
    ) -> None:
        fetch = FakeFetch()
        doc = {
            "a": {"$ref": "file:///etc/passwd"},
            "b": {"$ref": "ftp://x.example/s.json"},
            "c": {"$ref": "local.json"},
        }
        documents, _ = await fetch_remote_documents(
            doc,
            fetch=fetch,
            source_dir=tmp_path,
            source_url=(tmp_path / "api.json").as_uri(),
        )
        assert fetch.calls == []
        assert documents == {}

    async def test_file_ref_on_another_drive_is_refused_not_raised(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Windows: os.path.commonpath raises ValueError for paths on different
        # drives (C:\\ vs D:\\); the containment check must refuse, not crash.
        def different_drives(paths: object) -> str:
            raise ValueError("Paths don't have the same drive")

        monkeypatch.setattr(
            "chaos_kitten.ingest.refs.os.path.commonpath", different_drives
        )
        doc = {"a": {"$ref": "other.json"}}
        (tmp_path / "other.json").write_text("{}")
        documents, _ = await fetch_remote_documents(
            doc,
            fetch=FakeFetch(),
            source_dir=tmp_path,
            source_url=(tmp_path / "api.json").as_uri(),
        )
        assert documents == {}

    async def test_fetch_failures_become_warnings(self) -> None:
        fetch = FakeFetch({"https://a.example/bad.json": "{not json"})
        doc = {
            "a": {"$ref": "https://a.example/missing.json"},
            "b": {"$ref": "https://a.example/bad.json"},
        }
        documents, warnings = await fetch_remote_documents(doc, fetch=fetch)
        assert documents == {}
        assert len(warnings) == 2
        assert any("LookupError" in w for w in warnings)
        assert any("invalid JSON" in w for w in warnings)

    async def test_fetch_count_is_capped(self) -> None:
        docs = {f"https://a.example/{i}.json": "{}" for i in range(10)}
        fetch = FakeFetch(docs)
        doc = {str(i): {"$ref": url} for i, url in enumerate(docs)}
        _, warnings = await fetch_remote_documents(doc, fetch=fetch, max_documents=3)
        assert len(fetch.calls) == 3
        assert any("more than 3 remote documents" in w for w in warnings)
