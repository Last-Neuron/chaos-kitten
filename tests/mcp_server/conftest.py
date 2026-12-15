"""Fixtures for the ``chaos-kitten mcp`` tests.

No network except ``127.0.0.1`` ephemeral ports: host names are resolved by a
fake resolver (:class:`FakeResolver`), and the only real server is the hostile
test target from :mod:`tests.mcp_server._target`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.mcp_server.settings import McpServerSettings
from chaos_kitten.mcp_server.tools import ChaosKittenTools
from tests.mcp_server._support import FAST_SCAN_DEFAULTS, FakeResolver
from tests.mcp_server._target import SPEC, RunningTarget, serve


@pytest.fixture
def resolver() -> FakeResolver:
    return FakeResolver(
        {
            "api.internal": ["10.1.2.3"],
            "evil.example": ["93.184.216.34"],
            "mixed.example": ["10.0.0.5", "93.184.216.34"],
            "api.dev.example": ["127.0.0.1"],
            "staging.example": ["93.184.216.40"],
            "rebind.example": ["127.0.0.1"],
            "meta.example": ["169.254.169.254"],
        }
    )


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """A project directory holding the target's spec as ``openapi.json``."""
    root = tmp_path / "project"
    root.mkdir()
    (root / "openapi.json").write_text(json.dumps(SPEC), encoding="utf-8")
    return root


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture
def make_settings(workspace: Path, data_dir: Path) -> Callable[..., McpServerSettings]:
    def make(**over: Any) -> McpServerSettings:
        options: dict[str, Any] = {
            "data_dir": data_dir,
            "workspace": workspace,
            "scan_defaults": FAST_SCAN_DEFAULTS,
            "default_wait": 60.0,
        }
        options.update(over)
        return McpServerSettings(**options)

    return make


@pytest.fixture
def make_tools(
    make_settings: Callable[..., McpServerSettings], resolver: FakeResolver
) -> Callable[..., ChaosKittenTools]:
    """Tools whose guard uses the fake resolver (``guard=``/``service=`` override)."""

    def make(**over: Any) -> ChaosKittenTools:
        tool_options = {
            k: over.pop(k) for k in ("service", "store", "profile_loader") if k in over
        }
        settings = make_settings(**over)
        guard = settings.make_guard(resolver=resolver)
        return ChaosKittenTools(settings, guard=guard, **tool_options)

    return make


@pytest.fixture(scope="module")
def target() -> Iterator[RunningTarget]:
    with serve() as running:
        yield running


@pytest.fixture
def live_target(target: RunningTarget) -> RunningTarget:
    target.state.reset()
    return target
