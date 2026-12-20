"""Tests for the hardened JSON/YAML loader (size caps, alias bombs, key/version coercion)."""

from __future__ import annotations

import codecs
import time
from pathlib import Path

import pytest

from chaos_kitten.exceptions import SpecError
from chaos_kitten.ingest import SpecNotFoundError, SpecTooLargeError, safe_load_document
from chaos_kitten.ingest.loader import (
    decode_document,
    load_document_any,
    read_file_bytes,
)

BILLION_LAUGHS = """
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
"""


class TestParsing:
    def test_json_object(self) -> None:
        assert safe_load_document('{"openapi": "3.0.0", "paths": {}}') == {
            "openapi": "3.0.0",
            "paths": {},
        }

    def test_yaml_object(self) -> None:
        doc = safe_load_document("openapi: 3.0.3\ninfo:\n  title: Kitten\n")
        assert doc == {"openapi": "3.0.3", "info": {"title": "Kitten"}}

    def test_bytes_input(self) -> None:
        assert safe_load_document(b"a: 1") == {"a": 1}

    def test_unquoted_int_keys_become_strings(self) -> None:
        doc = safe_load_document(
            "responses:\n  200: {description: ok}\n  404: {description: nope}\n"
        )
        assert list(doc["responses"]) == ["200", "404"]

    def test_keys_keep_their_source_text(self) -> None:
        doc = safe_load_document("0x1F: hex\n1.50: float\ntrue: bool\n")
        assert set(doc) == {"0x1F", "1.50", "true"}

    def test_non_scalar_keys_are_stringified(self) -> None:
        doc = safe_load_document("? [a, b]\n: value\n")
        assert doc == {'["a", "b"]': "value"}

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("openapi: 3.0\n", "3.0"),
            ("openapi: 3.10\n", "3.10"),
            ("swagger: 2.0\n", "2.0"),
            ("swagger: 2\n", "2"),
        ],
    )
    def test_spec_version_is_kept_verbatim(self, text: str, expected: str) -> None:
        key = text.split(":", 1)[0]
        assert safe_load_document(text)[key] == expected

    def test_info_version_is_kept_verbatim(self) -> None:
        doc = safe_load_document("info:\n  version: 1.10\n")
        assert doc["info"]["version"] == "1.10"

    def test_yaml_1_2_scalars(self) -> None:
        doc = safe_load_document(
            "a: yes\nb: on\nc: 12:30\nd: 01234\ne: true\nf: 0x10\ng: 1e3\nh: .inf\n"
        )
        assert doc["a"] == "yes"  # YAML 1.1 would give True
        assert doc["b"] == "on"
        assert doc["c"] == "12:30"  # not sexagesimal
        assert doc["d"] == "01234"  # not octal
        assert doc["e"] is True
        assert doc["f"] == 16
        assert doc["g"] == 1000.0
        assert doc["h"] == float("inf")

    def test_timestamps_stay_strings(self) -> None:
        doc = safe_load_document("when: 2024-01-15T12:00:00Z\nday: 2024-01-15\n")
        assert doc == {"when": "2024-01-15T12:00:00Z", "day": "2024-01-15"}

    def test_merge_keys_still_work(self) -> None:
        doc = safe_load_document("base: &b {x: 1}\nchild:\n  <<: *b\n  y: 2\n")
        assert doc["child"] == {"x": 1, "y": 2}

    def test_small_aliases_are_fine(self) -> None:
        doc = safe_load_document("a: &x {k: v}\nb: *x\n")
        assert doc["a"] == doc["b"] == {"k": "v"}

    @pytest.mark.parametrize(
        "data",
        [
            '﻿{"a": 1}',
            codecs.BOM_UTF8 + b'{"a": 1}',
            codecs.BOM_UTF16_LE + '{"a": 1}'.encode("utf-16-le"),
        ],
    )
    def test_byte_order_marks(self, data: str | bytes) -> None:
        assert safe_load_document(data) == {"a": 1}

    def test_latin1_fallback(self) -> None:
        assert safe_load_document(b"title: caf\xe9\n") == {"title": "café"}

    def test_load_document_any_returns_non_mappings(self) -> None:
        assert load_document_any("[1, 2]") == [1, 2]
        assert load_document_any("just text") == "just text"


class TestErrors:
    @pytest.mark.parametrize("text", ["", "   \n  "])
    def test_empty_document(self, text: str) -> None:
        with pytest.raises(SpecError, match="empty"):
            safe_load_document(text)

    def test_top_level_must_be_a_mapping(self) -> None:
        with pytest.raises(SpecError, match="top level"):
            safe_load_document("[1, 2, 3]")

    def test_invalid_json_reports_json_error(self) -> None:
        with pytest.raises(SpecError, match="invalid JSON"):
            safe_load_document("{ unclosed json ", source="bad.json")

    def test_invalid_yaml_reports_location(self) -> None:
        with pytest.raises(SpecError, match=r"invalid YAML in bad\.yaml \(line 2"):
            safe_load_document("a: 1\n b: [\n", source="bad.yaml")

    def test_errors_are_spec_errors_not_library_errors(self) -> None:
        with pytest.raises(SpecError) as info:
            safe_load_document("a: [unclosed")
        assert type(info.value).__module__.startswith("chaos_kitten")

    def test_deep_json_nesting(self) -> None:
        with pytest.raises(SpecError, match="nested too deeply"):
            load_document_any("[" * 200_000 + "]" * 200_000)

    def test_deep_yaml_nesting(self) -> None:
        with pytest.raises(SpecError, match="nested too deeply"):
            load_document_any("a: " + "[" * 50_000 + "]" * 50_000)


class TestHostileInput:
    def test_alias_bomb_is_rejected_quickly(self) -> None:
        started = time.perf_counter()
        with pytest.raises(SpecTooLargeError, match="alias bomb"):
            safe_load_document(BILLION_LAUGHS)
        assert time.perf_counter() - started < 1.0

    def test_alias_bomb_respects_custom_node_budget(self) -> None:
        doc = "a: &a [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\nb: [*a, *a, *a, *a, *a, *a, *a, *a]\n"
        assert len(safe_load_document(doc)["b"]) == 8
        with pytest.raises(SpecTooLargeError):
            safe_load_document(doc, max_nodes=50)

    def test_recursive_alias_is_rejected(self) -> None:
        with pytest.raises(SpecTooLargeError, match="recursive alias"):
            safe_load_document("a: &x\n  b: *x\n")

    def test_python_tags_are_not_executed(self) -> None:
        with pytest.raises(SpecError):
            safe_load_document("a: !!python/object/apply:os.system ['echo pwned']\n")

    def test_byte_cap_for_bytes(self) -> None:
        with pytest.raises(SpecTooLargeError, match="limit"):
            safe_load_document(b"a: " + b"x" * 2000, max_bytes=1000)

    def test_byte_cap_for_text_counts_encoded_size(self) -> None:
        # 600 characters but 1,800 UTF-8 bytes
        with pytest.raises(SpecTooLargeError):
            decode_document("€" * 600, max_bytes=1000)

    def test_byte_cap_is_checked_before_parsing(self) -> None:
        # Invalid content: the size error must win over the syntax error.
        with pytest.raises(SpecTooLargeError):
            safe_load_document("{" * 5000, max_bytes=100)

    def test_spec_too_large_is_a_spec_error(self) -> None:
        assert issubclass(SpecTooLargeError, SpecError)


class TestReadFileBytes:
    def test_reads_file(self, tmp_path: Path) -> None:
        path = tmp_path / "spec.yaml"
        path.write_bytes(b"a: 1")
        assert read_file_bytes(path) == b"a: 1"

    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(SpecNotFoundError) as info:
            read_file_bytes(tmp_path / "missing.json")
        # Both catch styles work.
        assert isinstance(info.value, FileNotFoundError)
        assert isinstance(info.value, SpecError)

    def test_directory_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(SpecError, match="not a regular file"):
            read_file_bytes(tmp_path)

    def test_oversized_file_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "big.json"
        path.write_bytes(b" " * 2048)
        with pytest.raises(SpecTooLargeError):
            read_file_bytes(path, max_bytes=1024)
