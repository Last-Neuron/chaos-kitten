"""Anthropic (Claude) provider, built on the official ``anthropic`` SDK.

Requires ``pip install 'chaos-kitten[ai]'`` (``anthropic>=2``). The SDK is
imported lazily so that ``chaos_kitten.llm`` imports without it.

Request shape (Messages API):

* structured outputs (``output_config.format`` with a JSON schema) so the
  answer is a single JSON text block;
* ``effort: "low"`` — these are short classification/generation tasks and the
  scanner should stay fast; adaptive thinking is left at the model default;
* the constant system prompt carries a ``cache_control`` breakpoint (only
  effective once the prompt reaches the model's minimum cacheable size);
* server-side refusal fallback (``fallbacks: "default"``) on the first-party
  API, because security-testing requests can trip safety classifiers;
* no ``temperature``: the API version used by ``anthropic>=2`` accepts only
  the default sampling parameters, so ``llm.temperature`` does not apply here.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from chaos_kitten.llm.base import (
    OutputSchema,
    ProviderError,
    Usage,
    parse_json_object,
)

if TYPE_CHECKING:  # pragma: no cover
    from anthropic import AsyncAnthropic

__all__ = ["DEFAULT_ANTHROPIC_MODEL", "AnthropicProvider"]

logger = logging.getLogger(__name__)

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
DEFAULT_MAX_TOKENS = 16_000

# Older models reject ``output_config.effort``.
_NO_EFFORT_PREFIXES = (
    "claude-3",
    "claude-haiku-4",
    "claude-sonnet-4-0",
    "claude-sonnet-4-2",
    "claude-sonnet-4-5",
    "claude-opus-4-0",
    "claude-opus-4-1",
    "claude-opus-4-2",
)


def _supports_effort(model: str) -> bool:
    return not model.startswith(_NO_EFFORT_PREFIXES)


class AnthropicProvider:
    """``complete_json`` over ``AsyncAnthropic().messages``."""

    name = "anthropic"

    def __init__(
        self,
        *,
        model: str = DEFAULT_ANTHROPIC_MODEL,
        timeout: float = 60.0,
        api_key: str | None = None,
        base_url: str | None = None,
        client: AsyncAnthropic | None = None,
        effort: str = "low",
        max_tokens: int = DEFAULT_MAX_TOKENS,
        use_fallbacks: bool | None = None,
        max_retries: int = 2,
    ) -> None:
        self.model = model
        self.effort = effort
        self.usage = Usage()
        self.max_tokens = max_tokens
        # Fallbacks are a first-party API feature; gateways may reject them.
        self.use_fallbacks = (
            (base_url is None) if use_fallbacks is None else use_fallbacks
        )
        if client is None:
            import anthropic  # lazy: optional extra

            kwargs: dict[str, Any] = {"timeout": timeout, "max_retries": max_retries}
            if api_key:
                kwargs["api_key"] = api_key
            if base_url:
                kwargs["base_url"] = base_url
            client = anthropic.AsyncAnthropic(**kwargs)
        self._client = client

    async def aclose(self) -> None:
        await self._client.close()

    def _output_config(self, schema: OutputSchema) -> dict[str, Any]:
        config: dict[str, Any] = {
            "format": {"type": "json_schema", "schema": schema.schema}
        }
        if _supports_effort(self.model):
            config["effort"] = self.effort
        return config

    async def complete_json(
        self, system: str, user: str, schema: OutputSchema
    ) -> dict[str, Any]:
        import anthropic

        output_config: Any = self._output_config(schema)
        try:
            if self.use_fallbacks:
                response: Any = await self._client.beta.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens,
                    system=[
                        {
                            "type": "text",
                            "text": system,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                    messages=[{"role": "user", "content": user}],
                    output_config=output_config,
                    betas=[FALLBACK_BETA],
                    fallbacks="default",
                )
            else:
                response = await self._client.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens,
                    system=[
                        {
                            "type": "text",
                            "text": system,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                    messages=[{"role": "user", "content": user}],
                    output_config=output_config,
                )
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            raise ProviderError(
                f"Anthropic rejected the credentials (HTTP {exc.status_code})",
                fatal=True,
            ) from exc
        except anthropic.NotFoundError as exc:
            raise ProviderError(
                f"Anthropic model {self.model!r} not found", fatal=True
            ) from exc
        except anthropic.RateLimitError as exc:
            raise ProviderError("Anthropic rate limit reached") from exc
        except anthropic.APIStatusError as exc:
            raise ProviderError(
                f"Anthropic API error (HTTP {exc.status_code})"
            ) from exc
        except anthropic.APITimeoutError as exc:
            raise ProviderError("Anthropic request timed out") from exc
        except anthropic.APIConnectionError as exc:
            raise ProviderError("could not connect to the Anthropic API") from exc
        except anthropic.APIError as exc:
            raise ProviderError(f"Anthropic API error ({type(exc).__name__})") from exc
        self._count_usage(response)
        return _extract_json(response)

    def _count_usage(self, response: Any) -> None:
        usage = getattr(response, "usage", None)
        # The three counts of the input do not overlap.
        for name in (
            "input_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        ):
            self.usage.add(getattr(usage, name, 0), 0)
        self.usage.add(0, getattr(usage, "output_tokens", 0))


def _extract_json(response: Any) -> dict[str, Any]:
    stop_reason = getattr(response, "stop_reason", None)
    if stop_reason == "refusal":
        details = getattr(response, "stop_details", None)
        category = getattr(details, "category", None) if details is not None else None
        raise ProviderError(
            f"the model declined the request (category: {category})", refusal=True
        )
    if stop_reason in ("max_tokens", "model_context_window_exceeded"):
        raise ProviderError(f"the answer was cut off ({stop_reason})")
    text = "".join(
        block.text
        for block in getattr(response, "content", [])
        if getattr(block, "type", "") == "text"
    )
    if not text.strip():
        raise ProviderError("the model returned no text")
    return parse_json_object(text)
