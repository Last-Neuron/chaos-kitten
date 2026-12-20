"""Fixtures for the CLI tests.

On top of the suite-wide isolation in ``tests/conftest.py`` (no LLM keys,
``CHAOS_KITTEN_*``, GitHub Actions or colour variables), every CLI test runs in
its own temporary working directory with its data directory at
``tmp_path / "home"``, a wide plain terminal, no editor or CI variables and no
``${API_*}`` values that example configs reference, and with the
``chaos_kitten`` logger restored afterwards (the CLI reconfigures it).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from chaos_kitten.cli import app
from chaos_kitten.cli import runner as runner_module
from chaos_kitten.models.scan import ScanResult
from tests.cli._support import FakeEngineRecorder, fake_factory, make_result

#: CLI-specific variables, removed on top of the suite-wide list.
_EXACT = ("API_TOKEN", "API_BASE_URL", "VISUAL", "EDITOR", "CI")


@pytest.fixture(autouse=True)
def _isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _hermetic_env: Path
) -> Iterator[Path]:
    # Depends on the suite-wide ``_hermetic_env`` so this runs after it.
    for name in _EXACT:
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
