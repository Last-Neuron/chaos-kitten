"""Anthropic / OpenAI / Ollama providers against fake SDK clients (no network)."""

from __future__ import annotations

import importlib.util
import json
from types import SimpleNamespace
from typing import Any

import pytest

from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.llm.anthropic import FALLBACK_BETA, AnthropicProvider
from chaos_kitten.llm.assistant import Assistant
from chaos_kitten.llm.base import ProviderError, parse_json_object
from chaos_kitten.llm.openai import (
    OpenAIProvider,
    is_reasoning_model,
    normalize_ollama_base_url,
)
from chaos_kitten.llm.prompts import TRIAGE_SCHEMA
from chaos_kitten.models.common import Confidence

needs_anthropic = pytest.mark.skipif(
    importlib.util.find_spec("anthropic") is None,
    reason="needs the 'ai' extra (anthropic)",
)
needs_openai = pytest.mark.skipif(
    importlib.util.find_spec("openai") is None, reason="needs the 'ai' extra (openai)"
)

TRIAGE_JSON = json.dumps(
    {
        "verdict": "uncertain",
        "confidence": "tentative",
        "reason": "Generic error page.",
        "description": "",
        "remediation": "",
    }
)


class _Recorder:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.kwargs: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.kwargs.append(kwargs)
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


class FakeAnthropicClient:
    def __init__(self, result: Any) -> None:
        self.messages = _Recorder(result)
        self.beta = SimpleNamespace(messages=self.messages)
        self.closed = False

    async def close(self) -> None:
        self.closed = True


class FakeOpenAIClient:
    def __init__(self, result: Any) -> None:
        self.completions = _Recorder(result)
        self.chat = SimpleNamespace(completions=self.completions)
        self.closed = False

    async def close(self) -> None:
        self.closed = True


def claude_message(
    text: str, stop_reason: str = "end_turn", **extra: Any
) -> SimpleNamespace:
    return SimpleNamespace(
        stop_reason=stop_reason,
        content=[
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text=text),
        ],
        **extra,
    )


def chat_completion(
    content: str | None, finish_reason: str = "stop", refusal: str | None = None
) -> SimpleNamespace:
    message = SimpleNamespace(content=content, refusal=refusal)
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message, finish_reason=finish_reason)]
    )


# ---------------------------------------------------------------- parsing


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1}',
        '```json\n{"a": 1}\n```',
        'Sure! Here it is: {"a": 1} Hope that helps.',
    ],
)
def test_parse_json_object_tolerates_wrapping(text: str) -> None:
    assert parse_json_object(text) == {"a": 1}


@pytest.mark.parametrize("text", ["", "not json", "[1, 2]", '{"a": '])
def test_parse_json_object_rejects_non_objects(text: str) -> None:
    with pytest.raises(ProviderError):
        parse_json_object(text)


# --------------------------------------------------------------- anthropic


@needs_anthropic
async def test_anthropic_request_shape() -> None:
    client = FakeAnthropicClient(claude_message(TRIAGE_JSON))
    provider = AnthropicProvider(client=client)  # type: ignore[arg-type]
    result = await provider.complete_json("SYSTEM", "USER", TRIAGE_SCHEMA)
    assert result["verdict"] == "uncertain"
    (kwargs,) = client.messages.kwargs
    assert kwargs["model"] == "claude-opus-5-5"
    assert kwargs["system"] == [
        {"type": "text", "text": "SYSTEM", "cache_control": {"type": "ephemeral"}}
    ]
    assert kwargs["messages"] == [{"role": "user", "content": "USER"}]
    assert kwargs["output_config"] == {
        "format": {"type": "json_schema", "schema": TRIAGE_SCHEMA.schema},
        "effort": "low",
    }
    assert kwargs["betas"] == [FALLBACK_BETA] and kwargs["fallbacks"] == "default"
    # The API version used by anthropic>=2 rejects sampling parameters.
    for banned in ("temperature", "top_p", "top_k", "thinking"):
        assert banned not in kwargs


@needs_anthropic
async def test_anthropic_without_fallbacks_uses_plain_messages() -> None:
    client = FakeAnthropicClient(claude_message('{"ok": true}'))
    client.beta = SimpleNamespace(messages=None)  # must not be used
    provider = AnthropicProvider(
        client=client, use_fallbacks=False, model="claude-haiku-4-5"
    )  # type: ignore[arg-type]
    assert await provider.complete_json("s", "u", TRIAGE_SCHEMA) == {"ok": True}
    (kwargs,) = client.messages.kwargs
    assert "betas" not in kwargs and "fallbacks" not in kwargs
    assert "effort" not in kwargs["output_config"]  # older model: no effort


@needs_anthropic
@pytest.mark.parametrize(
    ("message", "fragment"),
    [
        (
            claude_message(
                "",
                stop_reason="refusal",
                stop_details=SimpleNamespace(category="cyber"),
            ),
            "declined",
        ),
        (claude_message('{"a":', stop_reason="max_tokens"), "cut off"),
        (claude_message("   "), "no text"),
        (claude_message("no json here"), "not a JSON object"),
    ],
)
async def test_anthropic_bad_answers_raise(message: Any, fragment: str) -> None:
    provider = AnthropicProvider(client=FakeAnthropicClient(message))  # type: ignore[arg-type]
    with pytest.raises(ProviderError, match=fragment) as info:
        await provider.complete_json("s", "u", TRIAGE_SCHEMA)
    assert info.value.refusal is (fragment == "declined")
    assert info.value.fatal is False


def _anthropic_errors() -> list[tuple[BaseException, bool]]:
    anthropic = pytest.importorskip("anthropic")
    httpx2 = pytest.importorskip("httpx2")
    request = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")

    def status(cls: type, code: int) -> BaseException:
        return cls("err", response=httpx2.Response(code, request=request), body=None)

    return [
        (status(anthropic.AuthenticationError, 401), True),
        (status(anthropic.PermissionDeniedError, 403), True),
        (status(anthropic.NotFoundError, 404), True),
        (status(anthropic.RateLimitError, 429), False),
        (status(anthropic.InternalServerError, 529), False),
        (anthropic.APITimeoutError(request=request), False),
        (anthropic.APIConnectionError(request=request), False),
    ]


async def test_anthropic_error_mapping() -> None:
    for error, fatal in _anthropic_errors():
        provider = AnthropicProvider(client=FakeAnthropicClient(error))  # type: ignore[arg-type]
        with pytest.raises(ProviderError) as info:
            await provider.complete_json("s", "u", TRIAGE_SCHEMA)
        assert info.value.fatal is fatal, type(error).__name__
        assert "sk-" not in str(info.value)


@needs_anthropic
async def test_assistant_over_anthropic_provider_end_to_end(finding) -> None:
    client = FakeAnthropicClient(claude_message(TRIAGE_JSON))
    assistant = Assistant(AnthropicProvider(client=client), LLMConfig(max_calls=5))  # type: ignore[arg-type]
    result = await assistant.triage(finding)
    assert result.confidence == Confidence.TENTATIVE
    assert result.severity == finding.severity
    assert "<untrusted_data" in client.messages.kwargs[0]["messages"][0]["content"]
    await assistant.aclose()
    assert client.closed


# ------------------------------------------------------------------ openai


@needs_openai
async def test_openai_reasoning_model_request_shape() -> None:
    client = FakeOpenAIClient(chat_completion(TRIAGE_JSON))
    provider = OpenAIProvider(client=client, temperature=0.7)  # type: ignore[arg-type]
    assert provider.name == "openai" and provider.model == "gpt-5.4-mini"
    assert (await provider.complete_json("SYS", "USER", TRIAGE_SCHEMA))[
        "verdict"
    ] == "uncertain"
    (kwargs,) = client.completions.kwargs
    assert kwargs["messages"] == [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "USER"},
    ]
    assert kwargs["response_format"] == {
        "type": "json_schema",
        "json_schema": {
            "name": "finding_triage",
            "description": TRIAGE_SCHEMA.description,
            "schema": TRIAGE_SCHEMA.schema,
            "strict": True,
        },
    }
    assert kwargs["reasoning_effort"] == "low"
    assert "temperature" not in kwargs  # reasoning models only accept the default
    assert kwargs["max_completion_tokens"] > 0


@needs_openai
async def test_openai_classic_model_gets_temperature() -> None:
    client = FakeOpenAIClient(chat_completion('{"x": 1}'))
    provider = OpenAIProvider(client=client, model="gpt-4.1", temperature=0.3)  # type: ignore[arg-type]
    await provider.complete_json("s", "u", TRIAGE_SCHEMA)
    (kwargs,) = client.completions.kwargs
    assert kwargs["temperature"] == 0.3 and "reasoning_effort" not in kwargs


@needs_openai
async def test_ollama_flavor_uses_json_mode_and_schema_in_prompt() -> None:
    client = FakeOpenAIClient(chat_completion('```json\n{"x": 1}\n```'))
    provider = OpenAIProvider(
        client=client, flavor="ollama", model="llama3.1", temperature=0.2
    )  # type: ignore[arg-type]
    assert provider.name == "ollama"
    assert await provider.complete_json("SYS", "u", TRIAGE_SCHEMA) == {"x": 1}
    (kwargs,) = client.completions.kwargs
    assert kwargs["response_format"] == {"type": "json_object"}
    assert kwargs["temperature"] == 0.2
    system = kwargs["messages"][0]["content"]
    assert system.startswith("SYS") and '"verdict"' in system


def test_ollama_real_client_configuration() -> None:
    pytest.importorskip("openai")
    provider = OpenAIProvider(flavor="ollama", model="llama3.1", timeout=2.0)
    client = provider._client
    assert str(client.base_url).rstrip("/") == "http://localhost:11434/v1"
    assert client.api_key == "ollama"


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (None, "http://localhost:11434/v1"),
        ("http://gpu-box:11434", "http://gpu-box:11434/v1"),
        ("http://gpu-box:11434/", "http://gpu-box:11434/v1"),
        ("http://gpu-box:11434/v1", "http://gpu-box:11434/v1"),
    ],
)
def test_normalize_ollama_base_url(given: str | None, expected: str) -> None:
    assert normalize_ollama_base_url(given) == expected


@pytest.mark.parametrize(
    ("model", "reasoning"),
    [
        ("gpt-5.4-mini", True),
        ("o4-mini", True),
        ("gpt-6-luna", True),
        ("gpt-4.1", False),
        ("llama3.1", False),
    ],
)
def test_is_reasoning_model(model: str, reasoning: bool) -> None:
    assert is_reasoning_model(model) is reasoning


@needs_openai
@pytest.mark.parametrize(
    ("completion", "fragment"),
    [
        (chat_completion(None, refusal="I can't help with that"), "declined"),
        (chat_completion('{"a":', finish_reason="length"), "cut off"),
        (chat_completion(""), "no text"),
        (SimpleNamespace(choices=[]), "no choices"),
    ],
)
async def test_openai_bad_answers_raise(completion: Any, fragment: str) -> None:
    provider = OpenAIProvider(client=FakeOpenAIClient(completion))  # type: ignore[arg-type]
    with pytest.raises(ProviderError, match=fragment):
        await provider.complete_json("s", "u", TRIAGE_SCHEMA)


async def test_openai_error_mapping() -> None:
    openai = pytest.importorskip("openai")
    httpx2 = pytest.importorskip("httpx2")
    request = httpx2.Request("POST", "https://api.openai.com/v1/chat/completions")
    cases = [
        (
            openai.AuthenticationError(
                "e", response=httpx2.Response(401, request=request), body=None
            ),
            "openai",
            True,
        ),
        (
            openai.RateLimitError(
                "e", response=httpx2.Response(429, request=request), body=None
            ),
            "openai",
            False,
        ),
        (openai.APIConnectionError(request=request), "openai", False),
        (openai.APIConnectionError(request=request), "ollama", True),  # no local server
    ]
    for error, flavor, fatal in cases:
        provider = OpenAIProvider(client=FakeOpenAIClient(error), flavor=flavor)  # type: ignore[arg-type]
        with pytest.raises(ProviderError) as info:
            await provider.complete_json("s", "u", TRIAGE_SCHEMA)
        assert info.value.fatal is fatal
