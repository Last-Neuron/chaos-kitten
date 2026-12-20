"""Optional LLM assistant (``pip install 'chaos-kitten[ai]'``).

The scanner works fully without it. When an API key is available the
assistant can focus a scan on a natural-language goal, suggest extra
(validated, non-destructive) payloads and triage findings — always within a
hard call budget, and always falling back to the deterministic result on any
problem.

Importing this package never imports a vendor SDK.
"""

from chaos_kitten.llm.assistant import Assistant
from chaos_kitten.llm.base import (
    LLMAssistant,
    LLMProvider,
    NullAssistant,
    OutputSchema,
    ProviderError,
)
from chaos_kitten.llm.factory import (
    DEFAULT_MODELS,
    LLMResolution,
    LLMStatus,
    create_assistant,
    describe_llm_status,
    resolve_llm,
)

__all__ = [
    "DEFAULT_MODELS",
    "Assistant",
    "LLMAssistant",
    "LLMProvider",
    "LLMResolution",
    "LLMStatus",
    "NullAssistant",
    "OutputSchema",
    "ProviderError",
    "create_assistant",
    "describe_llm_status",
    "resolve_llm",
]
