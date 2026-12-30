"""OpenAI provider (and Ollama, through its OpenAI-compatible endpoint).

Built on the official ``openai`` SDK (``pip install 'chaos-kitten[ai]'``),
imported lazily. Uses Chat Completions because it is the API that Ollama's
compatibility layer implements as well:

* OpenAI: strict JSON-schema structured outputs; reasoning models get
  ``reasoning_effort="low"`` and no ``temperature`` (they only accept the
  default), other models get ``llm.temperature``.
* Ollama: ``http://localhost:11434/v1`` with the placeholder key ``"ollama"``,
  JSON mode (``json_object``) plus the schema spelled out in the system prompt,
  which works with any local model.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from chaos_kitten.llm.base import (
    OutputSchema,
    ProviderError,
    Usage,
    parse_json_object,
)

if TYPE_CHECKING:  # pragma: no cover
    from openai import AsyncOpenAI

__all__ = [
    "DEFAULT_OLLAMA_BASE_URL",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OPENAI_MODEL",
    "OpenAIProvider",
]

logger = logging.getLogger(__name__)

DEFAULT_OPENAI_MODEL = "gpt-5.4-mini"
DEFAULT_OLLAMA_MODEL = "llama3.1"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MAX_TOKENS = 16_000

_REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5", "gpt-6")


def is_reasoning_model(model: str) -> bool:
    """OpenAI reasoning models reject non-default sampling parameters."""
    name = model.rsplit("/", 1)[-1].lower()
    return name.startswith(_REASONING_PREFIXES) and "chat" not in name


def normalize_ollama_base_url(base_url: str | None) -> str:
    """``http://host:11434`` → ``http://host:11434/v1`` (the compat endpoint)."""
    if not base_url:
        return DEFAULT_OLLAMA_BASE_URL
    url = base_url.rstrip("/")
    return url if urlsplit(url).path not in ("", "/") else f"{url}/v1"


class OpenAIProvider:
    """``complete_json`` over ``AsyncOpenAI().chat.completions``."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_OPENAI_MODEL,
        timeout: float = 60.0,
        temperature: float = 0.2,
        api_key: str | None = None,
        base_url: str | None = None,
        client: AsyncOpenAI | None = None,
        flavor: Literal["openai", "ollama"] = "openai",
        reasoning_effort: Literal["low", "medium", "high"] = "low",
        max_tokens: int = DEFAULT_MAX_TOKENS,
        max_retries: int = 2,
    ) -> None:
        self.name: str = flavor
        self.flavor = flavor
        self.model = model
        self.temperature = temperature
        self.reasoning_effort = reasoning_effort
        self.max_tokens = max_tokens
        self.usage = Usage()
        if flavor == "ollama":
            base_url = normalize_ollama_base_url(base_url)
            api_key = api_key or "ollama"
        if client is None:
            import openai  # lazy: optional extra

            kwargs: dict[str, Any] = {"timeout": timeout, "max_retries": max_retries}
            if api_key:
                kwargs["api_key"] = api_key
            if base_url:
                kwargs["base_url"] = base_url
            client = openai.AsyncOpenAI(**kwargs)
        self._client = client

    async def aclose(self) -> None:
        await self._client.close()

    def _request_options(self, schema: OutputSchema) -> dict[str, Any]:
        options: dict[str, Any] = {}
        if self.flavor == "ollama":
            options["response_format"] = {"type": "json_object"}
            options["temperature"] = self.temperature
            options["max_tokens"] = self.max_tokens
            return options
        options["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": schema.name,
                "description": schema.description,
                "schema": schema.schema,
                "strict": True,
            },
        }
        options["max_completion_tokens"] = self.max_tokens
        if is_reasoning_model(self.model):
            options["reasoning_effort"] = self.reasoning_effort
        else:
            options["temperature"] = self.temperature
        return options

    def _system_prompt(self, system: str, schema: OutputSchema) -> str:
        if self.flavor != "ollama":
            return system
        # JSON mode does not enforce a schema: spell it out for local models.
        return (
            f"{system}\n\nRespond with one JSON object (no prose, no Markdown) that "
            f"matches this JSON schema:\n{json.dumps(schema.schema, sort_keys=True)}"
        )

    async def complete_json(
        self, system: str, user: str, schema: OutputSchema
    ) -> dict[str, Any]:
        import openai

        label = "Ollama" if self.flavor == "ollama" else "OpenAI"
        options = self._request_options(schema)
        try:
            response: Any = await self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": self._system_prompt(system, schema)},
                    {"role": "user", "content": user},
                ],
                **options,
            )
        except (openai.AuthenticationError, openai.PermissionDeniedError) as exc:
            raise ProviderError(
                f"{label} rejected the credentials (HTTP {exc.status_code})", fatal=True
            ) from exc
        except openai.NotFoundError as exc:
            raise ProviderError(
                f"{label} model {self.model!r} not found", fatal=True
            ) from exc
        except openai.RateLimitError as exc:
            raise ProviderError(f"{label} rate limit reached") from exc
        except openai.APIStatusError as exc:
            raise ProviderError(f"{label} API error (HTTP {exc.status_code})") from exc
        except openai.APITimeoutError as exc:
            raise ProviderError(f"{label} request timed out") from exc
        except openai.APIConnectionError as exc:
            raise ProviderError(
                f"could not connect to {label}",
                fatal=self.flavor == "ollama",  # no local server: stop trying
            ) from exc
        except openai.OpenAIError as exc:
            raise ProviderError(f"{label} error ({type(exc).__name__})") from exc
        used = getattr(response, "usage", None)
        self.usage.add(
            getattr(used, "prompt_tokens", 0), getattr(used, "completion_tokens", 0)
        )
        return _extract_json(response)


def _extract_json(response: Any) -> dict[str, Any]:
    choices = getattr(response, "choices", None) or []
    if not choices:
        raise ProviderError("the model returned no choices")
    choice = choices[0]
    message = getattr(choice, "message", None)
    refusal = getattr(message, "refusal", None)
    if refusal:
        raise ProviderError("the model declined the request", refusal=True)
    finish_reason = getattr(choice, "finish_reason", None)
    if finish_reason in ("length", "content_filter"):
        raise ProviderError(f"the answer was cut off ({finish_reason})")
    content = getattr(message, "content", None)
    if not isinstance(content, str) or not content.strip():
        raise ProviderError("the model returned no text")
    return parse_json_object(content)
