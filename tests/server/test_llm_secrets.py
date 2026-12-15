"""The server hands the scan's secrets to the LLM assistant, so prompts mask them."""

from __future__ import annotations

from typing import Any

import pytest

import chaos_kitten.llm as llm_module
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.server.manager import default_llm_factory

ALICE = "alice-placeholder-token-0001"
BOB_PASSWORD = "bob-placeholder-password"
HEADER_KEY = "header-placeholder-key-42"


def _config() -> ChaosKittenConfig:
    return ChaosKittenConfig.model_validate(
        {
            "version": 1,
            "target": {
                "base_url": "http://127.0.0.1:5001",
                "headers": {"X-Api-Key": HEADER_KEY, "Accept": "application/json"},
            },
            "auth": {
                "identities": {
                    "default": {"type": "bearer", "token": ALICE},
                    "user_b": {
                        "type": "basic",
                        "username": "bob",
                        "password": BOB_PASSWORD,
                    },
                }
            },
        }
    )


def test_default_llm_factory_passes_the_configured_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_create_assistant(config: Any, **kwargs: Any) -> None:
        calls.append(kwargs)
        return None

    monkeypatch.setattr(llm_module, "create_assistant", fake_create_assistant)
    assert default_llm_factory(_config()) is None
    (kwargs,) = calls
    secrets = list(kwargs["secrets"])
    assert ALICE in secrets and BOB_PASSWORD in secrets and HEADER_KEY in secrets
    assert "application/json" not in secrets
    assert kwargs["allowed_hosts"] == ["127.0.0.1"]


def test_default_llm_factory_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(config: Any, **kwargs: Any) -> None:
        raise RuntimeError("provider exploded")

    monkeypatch.setattr(llm_module, "create_assistant", broken)
    assert default_llm_factory(_config()) is None
