"""Fixtures for the ingest tests.

Every test here runs with outbound networking disabled: the ingest layer must
never touch the network except through an injected ``fetch`` callable.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "specs"
REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail loudly if any code under test opens a network connection."""

    def blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network access attempted during an ingest test")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


def fixture_path(name: str) -> Path:
    return FIXTURES / name


def load_fixture(name: str) -> Any:
    """Parse a fixture with the plain loaders (independent of the code under test)."""
    text = fixture_path(name).read_text(encoding="utf-8")
    if name.endswith(".json"):
        return json.loads(text)
    return yaml.safe_load(text)


class FakeFetch:
    """Async ``fetch`` stand-in that serves canned documents and records calls."""

    def __init__(self, documents: dict[str, str] | None = None) -> None:
        self.documents = dict(documents or {})
        self.calls: list[str] = []

    async def __call__(self, url: str) -> str:
        self.calls.append(url)
        if url not in self.documents:
            raise LookupError(f"404 for {url}")
        return self.documents[url]


@pytest.fixture
def fake_fetch() -> Callable[..., FakeFetch]:
    return FakeFetch


@pytest.fixture
def write_spec(tmp_path: Path) -> Callable[..., Path]:
    """Write a dict (as JSON/YAML) or raw text into ``tmp_path`` and return the path."""

    def _write(content: Any, name: str = "spec.json") -> Path:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (bytes, bytearray)):
            path.write_bytes(bytes(content))
        elif isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        elif name.endswith(".json"):
            path.write_text(json.dumps(content), encoding="utf-8")
        else:
            path.write_text(yaml.safe_dump(content, sort_keys=False), encoding="utf-8")
        return path

    return _write
