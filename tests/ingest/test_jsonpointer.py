"""Tests for the RFC 6901 JSON Pointer helpers."""

from __future__ import annotations

from typing import Any

import pytest

from chaos_kitten.ingest.jsonpointer import (
    escape_token,
    join_pointer,
    resolve_pointer,
    set_pointer,
    split_pointer,
    unescape_token,
)


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [("a", "a"), ("a/b", "a~1b"), ("m~n", "m~0n"), ("~/", "~0~1"), ("~1", "~01")],
)
def test_escape_roundtrip(raw: str, escaped: str) -> None:
    assert escape_token(raw) == escaped
    assert unescape_token(escaped) == raw


def test_split_and_join() -> None:
    assert split_pointer("") == []
    assert split_pointer("/") == [""]
    assert split_pointer("/a/b~1c/m~0n") == ["a", "b/c", "m~n"]
    assert join_pointer(["a", "b/c", "m~n"]) == "/a/b~1c/m~0n"
    assert join_pointer([]) == ""


def test_split_url_fragment_is_percent_decoded() -> None:
    assert split_pointer("/paths/~1users~1%7Bid%7D", url_fragment=True) == [
        "paths",
        "/users/{id}",
    ]


def test_split_rejects_relative_pointers() -> None:
    with pytest.raises(ValueError, match="must start with '/'"):
        split_pointer("a/b")


def test_resolve_rfc6901_examples() -> None:
    doc: dict[str, Any] = {
        "foo": ["bar", "baz"],
        "": 0,
        "a/b": 1,
        "m~n": 8,
    }
    assert resolve_pointer(doc, split_pointer("")) is doc
    assert resolve_pointer(doc, split_pointer("/foo/0")) == "bar"
    assert resolve_pointer(doc, split_pointer("/")) == 0
    assert resolve_pointer(doc, split_pointer("/a~1b")) == 1
    assert resolve_pointer(doc, split_pointer("/m~0n")) == 8


@pytest.mark.parametrize(
    "pointer",
    ["/missing", "/foo/2", "/foo/01", "/foo/-", "/foo/x", "/foo/0/deeper", "/foo/١"],
)
def test_resolve_missing(pointer: str) -> None:
    with pytest.raises(KeyError):
        resolve_pointer({"foo": ["bar", "baz"]}, split_pointer(pointer))


def test_set_pointer_in_place() -> None:
    doc: dict[str, Any] = {"user": {"email": "a@b.c"}, "items": [{"id": 1}]}
    root = set_pointer(doc, split_pointer("/user/email"), "x")
    assert root is doc
    assert doc["user"]["email"] == "x"
    set_pointer(doc, split_pointer("/items/0/id"), 2)
    assert doc["items"][0]["id"] == 2


def test_set_pointer_creates_members_and_appends() -> None:
    doc: dict[str, Any] = {"items": [1]}
    set_pointer(doc, split_pointer("/new/deep"), True)
    set_pointer(doc, split_pointer("/items/-"), 2)
    set_pointer(doc, split_pointer("/items/2"), 3)
    assert doc == {"items": [1, 2, 3], "new": {"deep": True}}


def test_set_pointer_root_replaces_document() -> None:
    assert set_pointer({"a": 1}, [], "whole") == "whole"


def test_set_pointer_escaped_keys() -> None:
    doc: dict[str, Any] = {}
    set_pointer(doc, split_pointer("/a~1b/m~0n"), 1)
    assert doc == {"a/b": {"m~n": 1}}


@pytest.mark.parametrize("pointer", ["/items/5", "/items/x", "/items/01"])
def test_set_pointer_bad_array_index(pointer: str) -> None:
    with pytest.raises(KeyError):
        set_pointer({"items": [1]}, split_pointer(pointer), 0)


def test_set_pointer_scalar_root() -> None:
    with pytest.raises(KeyError, match="scalar"):
        set_pointer("text", ["child"], 0)


def test_set_pointer_replaces_scalar_members_on_the_way() -> None:
    doc: dict[str, Any] = {"a": 7}
    set_pointer(doc, ["a", "b"], 1)
    assert doc == {"a": {"b": 1}}
