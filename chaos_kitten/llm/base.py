"""Contracts for the optional LLM assistant.

The scan engine depends only on :class:`LLMAssistant` and treats ``None`` as
"no assistant". Concrete providers (Anthropic, OpenAI, Ollama) implement the
much smaller :class:`LLMProvider` interface — one structured JSON completion —
and :class:`chaos_kitten.llm.assistant.Assistant` builds every feature on top
of it, so feature logic, budgets and safety filters are shared by all
providers.

Nothing in this module imports a vendor SDK.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from chaos_kitten.exceptions import LLMError
from chaos_kitten.models.attack import InjectionPoint, Payload
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import ApiSurface, Endpoint

__all__ = [
    "LLMAssistant",
    "LLMProvider",
    "NullAssistant",
    "OutputSchema",
    "ProviderError",
    "Usage",
    "parse_json_object",
]


@runtime_checkable
class LLMAssistant(Protocol):
    """What the engine may ask of an LLM. Every method is passthrough-safe.

    Implementations must never raise for LLM problems (missing key, network,
    timeouts, malformed output, exhausted budget): they log and return the
    passthrough result documented on each method instead.
    """

    #: Number of provider calls attempted so far (successful or not).
    calls_made: int

    async def focus_endpoints(self, goal: str, surface: ApiSurface) -> list[str]:
        """Endpoint keys (``"GET /users/{id}"``) relevant to ``goal``, best first.

        Every returned key exists in ``surface``. Passthrough (empty goal,
        budget exhausted, failure, or no valid key in the model's answer):
        all endpoint keys in surface order, i.e. "no focusing".
        """
        ...

    async def suggest_payloads(
        self, endpoint: Endpoint, profile: AttackProfile, point: InjectionPoint
    ) -> list[Payload]:
        """Extra, validated, non-destructive payloads for one injection point.

        Never duplicates the profile's own payloads. Passthrough: ``[]``.
        """
        ...

    async def triage(self, finding: Finding) -> Finding:
        """A reviewed copy of ``finding``.

        May improve description/remediation text and may *lower* confidence
        (tagged with the reason); never raises severity or confidence and
        never drops evidence. Passthrough: ``finding`` unchanged.
        """
        ...


class NullAssistant:
    """An assistant that never calls a model (handy default for tests)."""

    calls_made: int = 0

    def __init__(self) -> None:
        self.calls_made = 0

    async def focus_endpoints(self, goal: str, surface: ApiSurface) -> list[str]:
        return [ep.key for ep in surface.endpoints]

    async def suggest_payloads(
        self, endpoint: Endpoint, profile: AttackProfile, point: InjectionPoint
    ) -> list[Payload]:
        return []

    async def triage(self, finding: Finding) -> Finding:
        return finding


@dataclass(frozen=True)
class OutputSchema:
    """A named JSON schema that a provider must make the model follow.

    Schemas are hand-written to stay inside the JSON-schema subset that both
    Anthropic structured outputs and OpenAI strict mode accept (objects with
    ``additionalProperties: false``, every property required, basic types and
    ``enum``). Length limits are enforced afterwards with pydantic.
    """

    name: str
    schema: dict[str, Any] = field(hash=False)
    description: str = ""


class ProviderError(LLMError):
    """A provider call failed.

    ``fatal`` marks failures that will not go away by retrying within this
    scan (bad credentials, unknown model, missing permission); the assistant
    disables itself on the first fatal error. ``refusal`` marks a model that
    declined one request; that says nothing about the next request, so it does
    not count towards the consecutive-failure circuit breaker.
    """

    def __init__(
        self, message: str, *, fatal: bool = False, refusal: bool = False
    ) -> None:
        super().__init__(message)
        self.fatal = fatal
        self.refusal = refusal


@dataclass
class Usage:
    """What the requests of one provider object used, as the provider counts it."""

    input_tokens: int = 0
    output_tokens: int = 0
    #: In US dollars, when the provider names a cost (Claude Code does).
    cost_usd: float | None = None

    def add(
        self, input_tokens: object, output_tokens: object, cost_usd: object = None
    ) -> None:
        """Add one answer. Anything that is not a number counts as nothing."""
        self.input_tokens += _count(input_tokens)
        self.output_tokens += _count(output_tokens)
        if isinstance(cost_usd, (int, float)) and not isinstance(cost_usd, bool):
            self.cost_usd = (self.cost_usd or 0.0) + max(0.0, float(cost_usd))


def _count(value: object) -> int:
    return max(0, value) if type(value) is int else 0


class LLMProvider(Protocol):
    """The one primitive every provider implements."""

    #: ``"anthropic"``, ``"openai"`` or ``"ollama"``.
    name: str
    #: Model id actually requested.
    model: str

    async def complete_json(
        self, system: str, user: str, schema: OutputSchema
    ) -> dict[str, Any]:
        """Return the model's answer parsed as a JSON object.

        Raises :class:`ProviderError` on any failure (network, refusal,
        truncation, non-JSON output). The caller validates the object.
        """
        ...

    async def aclose(self) -> None:
        """Release network resources (idempotent)."""
        ...


_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def parse_json_object(text: str) -> dict[str, Any]:
    """Parse a model answer into a JSON object.

    Accepts plain JSON and, for providers without schema enforcement, JSON
    wrapped in a Markdown fence or surrounded by prose. Raises
    :class:`ProviderError` when no JSON object can be recovered.
    """
    candidates = [text.strip()]
    candidates += [m.strip() for m in _FENCE_RE.findall(text)]
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        candidates.append(text[start : end + 1])
    for candidate in candidates:
        if not candidate:
            continue
        try:
            value = json.loads(candidate)
        except (ValueError, RecursionError):
            continue
        if isinstance(value, dict):
            return value
    raise ProviderError("model output is not a JSON object")
