"""Choose and build the LLM assistant from configuration.

``create_assistant`` never raises because an LLM is unavailable: it returns
``None`` and logs why (provider ``none``, no API key, SDK extra missing,
``max_calls`` of 0). ``describe_llm_status`` reports the same decision without
building anything, for ``chaos-kitten doctor`` and ``GET /api/v1/info``.

Provider selection:

* ``auto``: Anthropic when ``ANTHROPIC_API_KEY`` (or ``ANTHROPIC_AUTH_TOKEN``)
  is set and the ``anthropic`` package is installed; otherwise OpenAI when
  ``OPENAI_API_KEY`` is set and ``openai`` is installed; otherwise none.
  Ollama is never chosen automatically.
* ``anthropic`` / ``openai``: that provider, if its key and SDK are present.
* ``ollama``: a local Ollama server through the ``openai`` SDK (no key), at
  ``llm.base_url``, else ``$OLLAMA_BASE_URL``, else ``http://localhost:11434``.
* ``none``: disabled.
"""

from __future__ import annotations

import importlib.util
import logging
import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, TypedDict

from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.llm.anthropic import DEFAULT_ANTHROPIC_MODEL
from chaos_kitten.llm.base import LLMAssistant, LLMProvider
from chaos_kitten.llm.openai import DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL

__all__ = [
    "DEFAULT_MODELS",
    "OLLAMA_BASE_URL_VAR",
    "LLMResolution",
    "LLMStatus",
    "create_assistant",
    "describe_llm_status",
    "is_module_available",
    "resolve_llm",
]

logger = logging.getLogger(__name__)

ProviderName = Literal["anthropic", "openai", "ollama"]

DEFAULT_MODELS: dict[ProviderName, str] = {
    "anthropic": DEFAULT_ANTHROPIC_MODEL,
    "openai": DEFAULT_OPENAI_MODEL,
    "ollama": DEFAULT_OLLAMA_MODEL,
}
_SDK: dict[ProviderName, str] = {
    "anthropic": "anthropic",
    "openai": "openai",
    "ollama": "openai",
}
_KEY_VARS: dict[ProviderName, tuple[str, ...]] = {
    "anthropic": ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"),
    "openai": ("OPENAI_API_KEY",),
    "ollama": (),
}
_INSTALL_HINT = "install it with: pip install 'chaos-kitten[ai]'"
#: Read when ``llm.provider`` is ``ollama`` and ``llm.base_url`` is unset.
OLLAMA_BASE_URL_VAR = "OLLAMA_BASE_URL"


class LLMStatus(TypedDict):
    """Shape used by ``chaos-kitten doctor`` and ``/api/v1/info``."""

    available: bool
    provider: str | None
    model: str | None
    reason: str | None


@dataclass(frozen=True)
class LLMResolution:
    """Outcome of provider selection (no client is built)."""

    provider: ProviderName | None
    model: str | None
    reason: str | None
    api_key: str | None = None
    #: Endpoint to use (``llm.base_url``, or ``$OLLAMA_BASE_URL`` for Ollama).
    base_url: str | None = None

    @property
    def available(self) -> bool:
        return self.provider is not None


def is_module_available(name: str) -> bool:
    """True if ``name`` can be imported (without importing it)."""
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _key(env: Mapping[str, str], provider: ProviderName) -> str | None:
    for var in _KEY_VARS[provider]:
        value = env.get(var, "").strip()
        if value:
            return value
    return None


def resolve_llm(
    config: LLMConfig,
    *,
    env: Mapping[str, str] | None = None,
    module_available: Callable[[str], bool] | None = None,
) -> LLMResolution:
    """Decide which provider/model to use, or why none can be used."""
    env = os.environ if env is None else env
    available = module_available or is_module_available

    if config.provider == "none":
        return LLMResolution(None, None, "LLM disabled (llm.provider is 'none')")
    if config.max_calls <= 0:
        return LLMResolution(None, None, "LLM disabled (llm.max_calls is 0)")

    def chosen(provider: ProviderName, key: str | None) -> LLMResolution:
        base_url = config.base_url
        if provider == "ollama" and not base_url:
            base_url = env.get(OLLAMA_BASE_URL_VAR, "").strip() or None
        return LLMResolution(
            provider, config.model or DEFAULT_MODELS[provider], None, key, base_url
        )

    if config.provider == "auto":
        notes: list[str] = []
        for provider in ("anthropic", "openai"):
            key = _key(env, provider)
            if key is None:
                continue
            if available(_SDK[provider]):
                return chosen(provider, key)
            notes.append(
                f"{_KEY_VARS[provider][0]} is set but the '{_SDK[provider]}' package "
                f"is not installed ({_INSTALL_HINT})"
            )
        if notes:
            return LLMResolution(None, None, "; ".join(notes))
        return LLMResolution(
            None,
            None,
            "no LLM API key found (set ANTHROPIC_API_KEY or OPENAI_API_KEY, or use "
            "llm.provider 'ollama'); scanning without AI assistance",
        )

    provider = config.provider
    if not available(_SDK[provider]):
        return LLMResolution(
            None,
            None,
            f"llm.provider is '{provider}' but the '{_SDK[provider]}' package is not "
            f"installed ({_INSTALL_HINT})",
        )
    key = _key(env, provider)
    if _KEY_VARS[provider] and key is None:
        return LLMResolution(
            None,
            None,
            f"llm.provider is '{provider}' but {_KEY_VARS[provider][0]} is not set",
        )
    return chosen(provider, key)


def describe_llm_status(
    config: LLMConfig,
    *,
    env: Mapping[str, str] | None = None,
    module_available: Callable[[str], bool] | None = None,
) -> LLMStatus:
    """``{available, provider, model, reason}`` without building a client.

    For Ollama, ``available`` means "configured"; the server is not contacted.
    """
    resolution = resolve_llm(config, env=env, module_available=module_available)
    return LLMStatus(
        available=resolution.available,
        provider=resolution.provider,
        model=resolution.model,
        reason=resolution.reason,
    )


def build_provider(
    resolution: LLMResolution,
    config: LLMConfig,
    *,
    effort: Literal["low", "medium", "high"] = "low",
    max_retries: int = 2,
) -> LLMProvider:
    """Instantiate the provider client for a successful resolution.

    ``effort`` is how long a model that can think may do so. The short tasks of a scan
    need little. ``max_retries`` is how often the client itself repeats a request that
    failed.
    """
    if resolution.provider is None or resolution.model is None:
        raise ValueError("cannot build a provider for an unavailable resolution")
    if resolution.provider == "anthropic":
        from chaos_kitten.llm.anthropic import AnthropicProvider

        return AnthropicProvider(
            model=resolution.model,
            timeout=config.timeout,
            api_key=resolution.api_key,
            base_url=resolution.base_url or config.base_url,
            effort=effort,
            max_retries=max_retries,
        )
    from chaos_kitten.llm.openai import OpenAIProvider

    return OpenAIProvider(
        model=resolution.model,
        timeout=config.timeout,
        temperature=config.temperature,
        api_key=resolution.api_key,
        base_url=resolution.base_url or config.base_url,
        flavor="ollama" if resolution.provider == "ollama" else "openai",
        reasoning_effort=effort,
        max_retries=max_retries,
    )


def create_assistant(
    config: LLMConfig,
    *,
    env: Mapping[str, str] | None = None,
    allowed_hosts: Sequence[str] = (),
    max_payloads_per_point: int = 5,
    provider: LLMProvider | None = None,
    secrets: Iterable[str | None] = (),
) -> LLMAssistant | None:
    """Build the assistant, or return ``None`` (with a logged reason).

    ``allowed_hosts`` (e.g. the scan target's host) may additionally appear in
    suggested payloads. ``secrets`` are the scan's credentials (pass
    ``chaos_kitten.http.redaction.config_secrets(config)``): they are masked in
    every prompt, even where the target reflected them into evidence.
    ``provider`` injects a ready provider (tests, custom integrations) and
    skips key/SDK resolution.
    """
    from chaos_kitten.llm.assistant import Assistant

    if provider is None:
        resolution = resolve_llm(config, env=env)
        if resolution.provider is None:
            logger.info("AI assistant off: %s", resolution.reason)
            return None
        try:
            provider = build_provider(resolution, config)
        except ImportError as exc:
            logger.warning(
                "AI assistant off: the %s SDK could not be imported (%s; %s)",
                resolution.provider,
                exc,
                _INSTALL_HINT,
            )
            return None
        except Exception as exc:  # never fail a scan because of the LLM
            logger.warning(
                "AI assistant off: could not create the %s client (%s)",
                resolution.provider,
                type(exc).__name__,
            )
            return None
    elif config.provider == "none" or config.max_calls <= 0:
        logger.info("AI assistant off (llm.provider none or llm.max_calls 0)")
        return None

    assistant = Assistant(
        provider,
        config,
        max_payloads_per_point=max_payloads_per_point,
        allowed_hosts=allowed_hosts,
        secrets=secrets,
    )
    logger.info(
        "AI assistant on: %s %s (budget %d calls)",
        provider.name,
        provider.model,
        config.max_calls,
    )
    return assistant
