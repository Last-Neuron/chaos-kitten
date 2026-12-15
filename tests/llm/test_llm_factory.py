"""Provider selection, status reporting and graceful absence of the LLM extra."""

from __future__ import annotations

import logging
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.llm import (
    Assistant,
    create_assistant,
    describe_llm_status,
    resolve_llm,
)
from chaos_kitten.llm.factory import DEFAULT_MODELS

from .conftest import FakeProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
BOTH = {"anthropic", "openai"}


ANTHROPIC_KEY = {"ANTHROPIC_API_KEY": "sk-ant-test"}
OPENAI_KEY = {"OPENAI_API_KEY": "sk-test"}


@pytest.mark.parametrize(
    ("env", "modules", "expected_provider", "reason_fragment"),
    [
        ({}, BOTH, None, "no LLM API key"),
        (ANTHROPIC_KEY, BOTH, "anthropic", None),
        ({"ANTHROPIC_AUTH_TOKEN": "tok"}, BOTH, "anthropic", None),
        (OPENAI_KEY, BOTH, "openai", None),
        ({**ANTHROPIC_KEY, **OPENAI_KEY}, BOTH, "anthropic", None),
        ({**ANTHROPIC_KEY, **OPENAI_KEY}, {"openai"}, "openai", None),  # falls through
        (ANTHROPIC_KEY, {"openai"}, None, "'anthropic' package is not installed"),
        (OPENAI_KEY, set(), None, "'openai' package is not installed"),
        ({"ANTHROPIC_API_KEY": "  "}, BOTH, None, "no LLM API key"),  # blank = unset
    ],
)
def test_auto_selection_matrix(
    env, modules, expected_provider, reason_fragment
) -> None:
    res = resolve_llm(
        LLMConfig(provider="auto"), env=env, module_available=lambda m: m in modules
    )
    assert res.provider == expected_provider
    if expected_provider is None:
        assert res.model is None and reason_fragment in (res.reason or "")
    else:
        assert res.reason is None
        assert res.model == DEFAULT_MODELS[expected_provider]


def test_auto_never_picks_ollama() -> None:
    res = resolve_llm(
        LLMConfig(provider="auto"), env={}, module_available=lambda m: True
    )
    assert res.provider is None


@pytest.mark.parametrize(
    ("provider", "env", "modules", "expected", "reason_fragment"),
    [
        ("none", ANTHROPIC_KEY, BOTH, None, "disabled"),
        ("anthropic", {}, BOTH, None, "ANTHROPIC_API_KEY is not set"),
        ("anthropic", ANTHROPIC_KEY, {"openai"}, None, "not installed"),
        ("anthropic", ANTHROPIC_KEY, BOTH, "anthropic", None),
        ("openai", ANTHROPIC_KEY, BOTH, None, "OPENAI_API_KEY is not set"),
        ("openai", OPENAI_KEY, BOTH, "openai", None),
        ("ollama", {}, {"openai"}, "ollama", None),  # no key needed
        ("ollama", {}, {"anthropic"}, None, "'openai' package is not installed"),
    ],
)
def test_explicit_providers(provider, env, modules, expected, reason_fragment) -> None:
    res = resolve_llm(
        LLMConfig(provider=provider), env=env, module_available=lambda m: m in modules
    )
    assert res.provider == expected
    if reason_fragment:
        assert reason_fragment in (res.reason or "")


def test_model_override_and_zero_budget() -> None:
    res = resolve_llm(
        LLMConfig(provider="anthropic", model="claude-haiku-5-5"),
        env=ANTHROPIC_KEY,
        module_available=lambda m: True,
    )
    assert res.model == "claude-haiku-5-5"
    res = resolve_llm(LLMConfig(provider="anthropic", max_calls=0), env=ANTHROPIC_KEY)
    assert res.provider is None and "max_calls" in (res.reason or "")


def test_default_models() -> None:
    assert DEFAULT_MODELS == {
        "anthropic": "claude-opus-5-5",
        "openai": "gpt-5.4-mini",
        "ollama": "llama3.1",
    }


def test_describe_llm_status_shape(monkeypatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    status = describe_llm_status(LLMConfig())
    assert status == {
        "available": False,
        "provider": None,
        "model": None,
        "reason": status["reason"],
    }
    assert status["reason"]
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    status = describe_llm_status(LLMConfig(), module_available=lambda m: True)
    assert status == {
        "available": True,
        "provider": "openai",
        "model": "gpt-5.4-mini",
        "reason": None,
    }


def test_create_assistant_returns_none_with_logged_reason(monkeypatch, caplog) -> None:
    caplog.set_level(logging.INFO, logger="chaos_kitten.llm")
    assert create_assistant(LLMConfig(provider="auto"), env={}) is None
    assert "no LLM API key" in caplog.text
    assert create_assistant(LLMConfig(provider="none"), env=ANTHROPIC_KEY) is None


def test_create_assistant_handles_unimportable_sdk(monkeypatch, caplog) -> None:
    import chaos_kitten.llm.factory as factory

    def broken(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise ImportError("No module named 'anthropic'")

    monkeypatch.setattr(factory, "build_provider", broken)
    monkeypatch.setattr(factory, "is_module_available", lambda name: True)
    caplog.set_level(logging.INFO, logger="chaos_kitten.llm")
    assert create_assistant(LLMConfig(provider="anthropic"), env=ANTHROPIC_KEY) is None
    assert "could not be imported" in caplog.text


def test_create_assistant_with_injected_provider() -> None:
    provider = FakeProvider()
    assistant = create_assistant(
        LLMConfig(max_calls=7), provider=provider, allowed_hosts=["api.local"]
    )
    assert isinstance(assistant, Assistant)
    assert assistant.max_calls == 7 and assistant.allowed_hosts == ("api.local",)
    assert create_assistant(LLMConfig(max_calls=0), provider=provider) is None


@pytest.mark.parametrize(
    ("provider", "env", "expected_name", "expected_model"),
    [
        ("anthropic", ANTHROPIC_KEY, "anthropic", "claude-opus-5-5"),
        ("openai", OPENAI_KEY, "openai", "gpt-5.4-mini"),
        ("ollama", {}, "ollama", "llama3.1"),
    ],
)
async def test_create_assistant_builds_real_clients_without_network(
    provider, env, expected_name, expected_model
) -> None:
    sdk = "openai" if provider != "anthropic" else "anthropic"
    pytest.importorskip(sdk)
    assistant = create_assistant(LLMConfig(provider=provider, timeout=3.0), env=env)
    assert isinstance(assistant, Assistant)
    assert assistant.provider_name == expected_name
    assert assistant.model == expected_model
    await assistant.aclose()


def test_llm_package_imports_without_vendor_sdks() -> None:
    """chaos_kitten.llm must import (and degrade) with no anthropic/openai."""
    script = textwrap.dedent(
        """
        import importlib.abc, sys

        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name.split(".")[0] in ("anthropic", "openai"):
                    raise ModuleNotFoundError(f"No module named {name!r}")
                return None

        sys.meta_path.insert(0, Block())
        import chaos_kitten.llm as llm
        from chaos_kitten.config.schema import LLMConfig

        assert "anthropic" not in sys.modules and "openai" not in sys.modules
        env = {"ANTHROPIC_API_KEY": "x", "OPENAI_API_KEY": "y"}
        assert llm.create_assistant(LLMConfig(provider="auto"), env=env) is None
        assert llm.create_assistant(LLMConfig(provider="ollama"), env=env) is None
        status = llm.describe_llm_status(LLMConfig(provider="anthropic"), env=env)
        assert status["available"] is False and "not installed" in status["reason"], status
        print("OK")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"
