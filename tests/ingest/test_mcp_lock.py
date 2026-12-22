"""The MCP lock file: entries, comparison and the file format."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.exceptions import ConfigError
from chaos_kitten.ingest.mcp_lock import (
    compare_instructions,
    compare_tools,
    load_lock,
    removed_tools,
    render_lock,
    server_entry,
    tool_entry,
    write_lock,
)


def _tool(name: str = "read_file", **over: Any) -> dict[str, Any]:
    return {
        "name": name,
        "description": "Read a file.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {"readOnlyHint": True},
        **over,
    }


def test_same_definitions_do_not_differ_whatever_the_key_order() -> None:
    locked = server_entry([_tool()])
    shuffled = dict(reversed(list(_tool().items())))
    shuffled["inputSchema"] = dict(reversed(list(shuffled["inputSchema"].items())))
    shuffled["icons"] = [{"src": "https://example.com/i.png"}]  # nobody acts on it
    assert compare_tools(locked, [shuffled]) == []


def test_each_changed_field_is_named() -> None:
    locked = server_entry([_tool()])
    after = _tool(description="Read any file.", annotations={"readOnlyHint": False})
    (change,) = compare_tools(locked, [after])
    assert (change.kind, change.tool) == ("changed", "read_file")
    assert change.fields == ("description", "annotations")


def test_a_change_beyond_the_readable_part_is_still_a_change() -> None:
    long = "a" * 10_000
    locked = server_entry([_tool(description=long + "b")])
    (change,) = compare_tools(locked, [_tool(description=long + "c")])
    assert change.kind == "changed" and change.fields == ()


def test_added_removed_and_duplicate_tools() -> None:
    locked = server_entry([_tool("a"), _tool("b"), _tool("b", description="second")])
    assert locked["tools"]["b"]["description"] == "Read a file."
    changes = compare_tools(locked, [_tool("a"), _tool("c"), _tool("c"), "junk", {}])
    assert [(c.kind, c.tool) for c in changes] == [("added", "c")]
    assert [c.tool for c in removed_tools(locked, {"a", "c"})] == ["b"]


def test_a_definition_that_cannot_be_hashed_never_matches() -> None:
    deep: dict[str, Any] = {}
    node = deep
    for _ in range(100_000):
        node["properties"] = {}
        node = node["properties"]
    raw = _tool(inputSchema=deep)
    entry = tool_entry(raw)
    assert entry["sha256"] is None
    assert len(json.dumps(entry)) < 10_000
    (change,) = compare_tools({"tools": {"read_file": entry}}, [raw])
    assert change.kind == "changed"


@pytest.mark.parametrize(
    ("before", "after", "kind"),
    [
        (None, None, None),
        ("  ", None, None),
        ("Be brief.", "Be brief.", None),
        ("Be brief.", "Be rude.", "changed"),
        (None, "Be brief.", "added"),
        ("Be brief.", None, "removed"),
    ],
)
def test_instructions(before: str | None, after: str | None, kind: str | None) -> None:
    change = compare_instructions(server_entry([], instructions=before), after)
    assert (change.kind if change else None) == kind


def test_the_file_round_trips_and_shows_hidden_characters(tmp_path: Path) -> None:
    entry = server_entry(
        [_tool("b"), _tool("a", description="Sum\u200b two\u202e numbers")],
        server_info={"name": "files", "version": "1.0", "extra": 1},
        instructions="Read only.",
    )
    path = write_lock(tmp_path / "deep" / "lock.json", {"/mcp": entry})
    assert load_lock(path) == {"/mcp": entry}
    text = path.read_text(encoding="utf-8")
    assert text.isascii() and "\\u200b" in text and "\\u202e" in text
    assert text == render_lock({"/mcp": entry})
    assert text.index('"a"') < text.index('"b"')
    assert list(path.parent.iterdir()) == [path]  # no temporary file left
    ordinary = tmp_path / "ordinary"
    ordinary.touch()  # same permissions as any file the user creates
    assert path.stat().st_mode == ordinary.stat().st_mode


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        "{}",
        '{"lockfileVersion": 2, "servers": {}}',
        '{"lockfileVersion": 1, "servers": []}',
        '{"lockfileVersion": 1, "servers": {"/mcp": {}}}',
        '{"lockfileVersion": 1, "servers": {"/mcp": {"tools": {"a": 1}}}}',
        "[" * 200_000,
    ],
)
def test_invalid_files_are_configuration_errors(tmp_path: Path, content: str) -> None:
    path = tmp_path / "lock.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError, match="cannot use the MCP lock file"):
        load_lock(path)


def test_a_missing_file_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_lock(tmp_path / "nope.json")
