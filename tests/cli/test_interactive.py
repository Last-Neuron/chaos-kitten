"""``scan --interactive``: the request interceptor (prompts are faked)."""

from __future__ import annotations

import asyncio
import io
import json
from collections.abc import Iterator

import pytest
from rich.console import Console

from chaos_kitten.cli.interactive import (
    InteractiveInterceptor,
    default_edit,
    describe_request,
    editor_command,
)
from chaos_kitten.models.http import JsonBody, RequestSpec


def _spec(**over: object) -> RequestSpec:
    data: dict[str, object] = {
        "method": "POST",
        "path": "/users/{id}",
        "path_params": {"id": "7"},
        "query": [("q", "x")],
        "headers": {"Authorization": "Bearer AKIAIOSFODNN7EXAMPLE", "X-Trace": "1"},
        "cookies": {"session": "abc"},
        "body": JsonBody(value={"role": "admin"}),
    }
    data.update(over)
    return RequestSpec.model_validate(data)


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=120, color_system=None), buffer


def _answers(*values: str) -> object:
    it: Iterator[str] = iter(values)

    def ask(prompt: str, choices: tuple[str, ...], default: str) -> str:
        return next(it)

    return ask


def _interceptor(
    *answers: str, edit: object = None
) -> tuple[InteractiveInterceptor, list[str], io.StringIO]:
    console, buffer = _console()
    quits: list[str] = []
    interceptor = InteractiveInterceptor(
        console,
        on_quit=lambda: quits.append("quit"),
        ask=_answers(*answers),  # type: ignore[arg-type]
        edit=edit,  # type: ignore[arg-type]
    )
    return interceptor, quits, buffer


def test_describe_request_redacts_and_sanitizes() -> None:
    spec = _spec(
        path="/a\x1b[31m/b",
        headers={"Authorization": "Bearer AKIAIOSFODNN7EXAMPLE", "X-Ok": "v\x07"},
    )
    text = describe_request(spec).plain
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "<redacted>" in text
    assert "\x1b" not in text and "\x07" not in text
    assert "cookie session=<redacted>" in text and "abc" not in text
    assert '"role": "admin"' in text
    assert "?q=x" in text and "id=7" in text


def test_yes_and_no() -> None:
    interceptor, _, _ = _interceptor("y", "n")
    spec = _spec()
    assert asyncio.run(interceptor(spec)) is spec
    assert asyncio.run(interceptor(spec)) is None
    assert interceptor.sent == 1 and interceptor.skipped == 1


def test_all_stops_asking() -> None:
    interceptor, _, buffer = _interceptor("a")
    spec = _spec()

    async def run() -> list[RequestSpec | None]:
        return [await interceptor(spec) for _ in range(3)]

    assert asyncio.run(run()) == [spec, spec, spec]
    assert interceptor.sent == 3
    assert "without asking" in buffer.getvalue()


def test_quit_cancels_and_skips_the_rest() -> None:
    interceptor, quits, _ = _interceptor("q")
    spec = _spec()

    async def run() -> list[RequestSpec | None]:
        return [await interceptor(spec) for _ in range(2)]

    assert asyncio.run(run()) == [None, None]
    assert quits == ["quit"]
    assert interceptor.skipped == 2


def test_invalid_answer_asks_again() -> None:
    interceptor, _, buffer = _interceptor("maybe", "y")
    assert asyncio.run(interceptor(_spec())) is not None
    assert "Please answer one of" in buffer.getvalue()


def test_edit_valid_change() -> None:
    def edit(text: str) -> str:
        data = json.loads(text)
        data["path"] = "/users/8"
        data["destructive"] = False
        return json.dumps(data)

    interceptor, _, _ = _interceptor("e", "y", edit=edit)
    result = asyncio.run(interceptor(_spec(destructive=True)))
    assert result is not None
    assert result.path == "/users/8"
    assert result.destructive is True  # editing cannot clear the destructive flag
    assert interceptor.edited == 1


def test_edit_invalid_keeps_original() -> None:
    interceptor, _, buffer = _interceptor("e", "y", edit=lambda text: "{not json")
    spec = _spec()
    assert asyncio.run(interceptor(spec)) == spec
    assert "invalid request" in buffer.getvalue()


def test_edit_unchanged_or_failed_editor() -> None:
    interceptor, _, buffer = _interceptor("e", "e", "y", edit=lambda text: text)
    assert asyncio.run(interceptor(_spec())) is not None
    assert "No changes." in buffer.getvalue()

    def broken(text: str) -> str:
        raise OSError("no editor")

    interceptor, _, buffer = _interceptor("e", "n", edit=broken)
    assert asyncio.run(interceptor(_spec())) is None
    assert "could not open an editor" in buffer.getvalue()


def test_concurrent_requests_are_serialized() -> None:
    interceptor, _, _ = _interceptor("y", "n", "y")
    spec = _spec()

    async def run() -> list[RequestSpec | None]:
        return list(await asyncio.gather(*(interceptor(spec) for _ in range(3))))

    results = asyncio.run(run())
    assert sorted(r is None for r in results) == [False, False, True]


def test_editor_command() -> None:
    assert editor_command({"VISUAL": "code --wait"}) == ["code", "--wait"]
    assert editor_command({"EDITOR": "nano"}) == ["nano"]
    assert editor_command({})[0] in ("vi", "notepad")


def test_default_edit_uses_editor_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, tmp_path: object
) -> None:
    import subprocess

    seen: list[str] = []

    def fake_run(argv: list[str], check: bool) -> subprocess.CompletedProcess[bytes]:
        path = argv[-1]
        seen.append(path)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(" ")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setenv("EDITOR", "fake-editor")
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert default_edit("{}") == "{} "
    import os

    assert seen and not os.path.exists(seen[0])

    monkeypatch.setattr(
        subprocess, "run", lambda argv, check: subprocess.CompletedProcess(argv, 1)
    )
    assert default_edit("{}") is None
