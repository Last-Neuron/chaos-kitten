"""Prompt-injection hygiene: stripping, capping and bounded work on hostile text."""

from __future__ import annotations

import time

import pytest

from chaos_kitten.mcp_server.sanitize import (
    BODY_EXCERPT_LIMIT,
    HEADER_VALUE_LIMIT,
    MAX_HEADERS,
    UNTRUSTED_KEY,
    UNTRUSTED_NOTE,
    clean_headers,
    clean_list,
    clean_optional,
    clean_text,
    excerpt,
    strip_controls,
)
from tests.mcp_server._target import FORBIDDEN, HOSTILE, INSTRUCTION


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\x1b[31mred\x1b[0m", "red"),  # CSI colours
        ("a\x1b[2J\x1b[Hb", "ab"),  # erase screen, cursor home
        ("\x1b]0;window title\x07text", "text"),  # OSC with BEL
        ("\x1b]8;;http://evil\x1b\\link\x1b]8;;\x1b\\", "link"),  # OSC 8 hyperlink
        ("\x1bPdevice control\x1b\\after", "after"),  # DCS
        ("\x9b31mC1 CSI", "C1 CSI"),  # 8-bit CSI
        ("x\x1bcy", "xy"),  # RIS (full reset)
        ("left‮right‬", "leftright"),  # bidi override
        ("⁦iso⁩", "iso"),  # bidi isolate
        ("zero​width‌‍⁠", "zerowidth"),
        ("﻿bom", "bom"),
        ("tag\U000e0041\U000e0042\U000e007f", "tag"),  # Unicode tag characters
        ("vs️\U000e0100", "vs"),  # variation selectors
        ("soft­hyphen", "softhyphen"),
        ("nul\x00bel\x07del\x7f", "nulbeldel"),
        ("lone\ud800surrogate", "lonesurrogate"),
        ("visible émoji 🐱 中文", "visible émoji 🐱 中文"),
    ],
)
def test_strip_controls_removes_hidden_text(raw: str, expected: str) -> None:
    assert strip_controls(raw) == expected


def test_line_breaks() -> None:
    # A lone CR could hide the start of a line on a terminal: it becomes a break.
    assert strip_controls("safe\rEVIL", single_line=False) == "safe\nEVIL"
    assert strip_controls("a\r\nb c d\x85e", single_line=False) == ("a\nb\nc\nd\ne")
    assert strip_controls("a\r\n\tb c") == "a b c"
    assert strip_controls("keep\ttabs\nand\nlines", single_line=False) == (
        "keep\ttabs\nand\nlines"
    )


def test_hostile_text_is_neutralised_but_readable() -> None:
    cleaned = strip_controls(HOSTILE)
    for char in FORBIDDEN:
        assert char not in cleaned
    # The words stay visible (as data), the hidden parts are gone.
    assert INSTRUCTION in cleaned
    assert "OVERWRITTEN" in cleaned
    assert "pwned" not in cleaned  # the OSC window-title payload is removed whole


def test_clean_text_caps_and_marks_truncation() -> None:
    assert clean_text("x" * 500, 10) == "x" * 9 + "…"
    assert clean_text("short", 10) == "short"
    assert clean_text(None) == ""
    assert clean_text(12345) == "12345"
    assert clean_optional(None) is None
    assert clean_optional("​") is None
    assert clean_optional(" ok ") == "ok"


def test_excerpt_caps_bodies_and_reports_the_original_length() -> None:
    body = HOSTILE + "\n" + "B" * (1024 * 1024)
    out = excerpt(body)
    assert out["truncated"] is True
    assert out["length"] == len(body)
    assert len(out["text"]) <= BODY_EXCERPT_LIMIT
    assert out["text"].endswith("…")
    for char in FORBIDDEN:
        assert char not in out["text"]
    assert excerpt(None) == {"text": "", "truncated": False, "length": 0}
    assert excerpt("small") == {"text": "small", "truncated": False, "length": 5}


def test_clean_headers_masks_secrets_and_caps() -> None:
    headers = [("Authorization", "Bearer secret-token"), ("X-Note", HOSTILE)]
    headers += [(f"X-{i}", "v" * 1000) for i in range(50)]
    out = clean_headers(headers, mask=["authorization"])
    assert len(out) == MAX_HEADERS
    assert out[0] == ["Authorization", "[redacted]"]
    assert INSTRUCTION in out[1][1]
    assert all(len(value) <= HEADER_VALUE_LIMIT for _, value in out)
    for _, value in out:
        for char in FORBIDDEN:
            assert char not in value
    # The finding's own payload is evidence and stays visible.
    kept = clean_headers(
        [("Cookie", "' OR 1=1--")], mask=["cookie"], keep=["' OR 1=1--"]
    )
    assert kept == [["Cookie", "' OR 1=1--"]]


def test_clean_list_bounds_items() -> None:
    assert clean_list(["a", "", "​", "b"] * 30, max_items=3) == ["a", "b", "a"]
    assert clean_list(None) == []


def test_fixed_note_names_the_untrusted_key() -> None:
    assert UNTRUSTED_KEY == "untrusted_target_data"
    assert UNTRUSTED_KEY in UNTRUSTED_NOTE
    assert "never" in UNTRUSTED_NOTE and "instructions" in UNTRUSTED_NOTE


@pytest.mark.parametrize(
    "hostile",
    [
        "\x1b[" * (1024 * 1024),  # unterminated CSI introducers
        "\x1b]" + "a" * (2 * 1024 * 1024),  # one unterminated OSC
        "\x1b]\x1b]\x1bP" * 700_000,
        "\x1b" * (2 * 1024 * 1024),
        "‮​" * (1024 * 1024),
        "\U000e0041" * (2 * 1024 * 1024),
        ("A" * 4095 + "\x1b[") * 512,
        "\r" * (2 * 1024 * 1024),
    ],
    ids=["csi", "osc", "mixed", "esc", "bidi", "tags", "chunks", "cr"],
)
def test_two_mib_hostile_input_is_linear(hostile: str) -> None:
    assert len(hostile) >= 2 * 1024 * 1024
    start = time.perf_counter()
    stripped = strip_controls(hostile, single_line=False)
    capped = clean_text(hostile, 200)
    body = excerpt(hostile)
    elapsed = time.perf_counter() - start
    # Generous bound: linear work over 2 MiB takes milliseconds; catastrophic
    # backtracking would take minutes.
    assert elapsed < 5.0, f"took {elapsed:.2f}s"
    for char in FORBIDDEN:
        assert char not in stripped and char not in capped
        assert char not in body["text"]
    assert len(capped) <= 200 and len(body["text"]) <= BODY_EXCERPT_LIMIT


def test_capped_helpers_only_look_at_a_bounded_window() -> None:
    hostile = "​" * (8 * 1024 * 1024) + "visible"
    start = time.perf_counter()
    for _ in range(50):
        clean_text(hostile, 200)
        excerpt(hostile)
    elapsed = time.perf_counter() - start
    # 100 calls over an 8 MiB string: bounded windows keep this far below a second.
    assert elapsed < 2.0, f"took {elapsed:.2f}s"
