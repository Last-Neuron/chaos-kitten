"""Fixtures for the CLI tests.

Every test runs in its own temporary working directory with its own data
directory, without CI / LLM / Chaos Kitten environment variables, and with
the ``chaos_kitten`` logger restored afterwards (the CLI reconfigures it).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from chaos_kitten.cli import app
from chaos_kitten.cli import runner as runner_module
from chaos_kitten.models.scan import ScanResult
from tests.cli._support import FakeEngineRecorder, fake_factory, make_result

_PREFIXES = ("CHAOS_KITTEN_", "GITHUB_", "RUNNER_")
_EXACT = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_API_KEY",
    "OLLAMA_BASE_URL",
    "API_TOKEN",
    "API_BASE_URL",
    "NO_COLOR",
    "FORCE_COLOR",
    "VISUAL",
    "EDITOR",
    "CI",
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    for name in list(os.environ):
        if name.startswith(_PREFIXES) or name in _EXACT:
            monkeypatch.delenv(name, raising=False)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("CHAOS_KITTEN_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("TERM", "dumb")
    logger = logging.getLogger("chaos_kitten")
    saved = (logger.level, list(logger.handlers), logger.propagate)
    try:
        yield work
    finally:
        logger.setLevel(saved[0])
        logger.handlers[:] = saved[1]
        logger.propagate = saved[2]


@pytest.fixture()
def home(tmp_path: Path) -> Path:
    return tmp_path / "home"


@pytest.fixture()
def cli() -> Callable[..., Result]:
    """``cli("scan", "--target", ...)`` → typer Result (stdout/stderr separate)."""
    runner = CliRunner()

    def invoke(
        *args: str, input: str | None = None, env: dict[str, str] | None = None
    ) -> Result:
        return runner.invoke(
            app, list(args), input=input, env=env, catch_exceptions=False
        )

    return invoke


@pytest.fixture()
def fake_engine(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeEngineRecorder]:
    """Install a fake engine returning ``result``; returns the recorder."""

    def install(
        result: ScanResult | None = None, **engine_kwargs: Any
    ) -> FakeEngineRecorder:
        recorder = FakeEngineRecorder()
        monkeypatch.setattr(
            runner_module,
            "ENGINE_FACTORY",
            fake_factory(recorder, result or make_result(), **engine_kwargs),
        )
        return recorder

    return install
