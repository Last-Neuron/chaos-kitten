"""Feature logic of the LLM assistant, shared by every provider.

:class:`Assistant` implements :class:`~chaos_kitten.llm.base.LLMAssistant` on
top of a provider's single ``complete_json`` primitive and adds what makes an
LLM safe to put inside a security scanner:

* a hard call budget (``max_calls``) shared by all features, a per-call
  timeout and a concurrency cap;
* strict pydantic validation of every answer; anything unexpected is dropped;
* passthrough on every failure, so an LLM problem never fails a scan;
* a circuit breaker: fatal errors (bad key, unknown model) or repeated
  failures disable the assistant for the rest of the scan;
* payload filters (length, duplicates, destructive denylist, a shell-verb
  allowlist for command injection, external hosts);
* prompt redaction: the scan's configured secrets (``secrets=``) and
  secret-shaped tokens never reach the provider;
* triage that can only keep or lower confidence and never touches severity or
  evidence.

Model output is data: it is never executed, evaluated or written to disk.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterable, Sequence
from typing import Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.http.redaction import Redactor
from chaos_kitten.llm import prompts
from chaos_kitten.llm.base import LLMProvider, OutputSchema, ProviderError
from chaos_kitten.llm.guards import (
    MAX_PAYLOAD_CHARS,
    destructive_reason,
    external_host_reason,
    has_forbidden_control_chars,
    shell_verb_reason,
)
from chaos_kitten.models.attack import InjectionPoint, Payload
from chaos_kitten.models.common import Confidence, ParamLocation
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import ApiSurface, Endpoint

__all__ = ["Assistant", "FocusAnswer", "PayloadAnswer", "TriageAnswer"]

logger = logging.getLogger(__name__)

#: Endpoints listed per focus call; larger surfaces are split into chunks.
FOCUS_CHUNK_SIZE = 200
#: Consecutive failures after which the assistant disables itself.
MAX_CONSECUTIVE_FAILURES = 3
MAX_DESCRIPTION_CHARS = 4_000
MAX_REMEDIATION_CHARS = 2_000
MAX_REASON_CHARS = 500

#: Profile checks whose suggestions must pass the shell-verb allowlist.
SHELL_CHECKS = frozenset({"command_injection"})

TAG_TRIAGED = "ai-triaged"
TAG_LOWERED = "ai-confidence-lowered"
TAG_EDITED = "ai-edited"


# ------------------------------------------------------------ answer models


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class FocusAnswer(_Answer):
    endpoints: list[str] = Field(max_length=5_000)
    rationale: str = Field(max_length=10_000)


class PayloadSuggestion(_Answer):
    value: str = Field(max_length=10_000)
    as_json: bool
    rationale: str = Field(max_length=10_000)


class PayloadAnswer(_Answer):
    payloads: list[PayloadSuggestion] = Field(max_length=100)


class TriageAnswer(_Answer):
    verdict: Literal["confirmed", "uncertain", "likely_false_positive"]
    confidence: Literal["tentative", "firm", "certain"]
    reason: str = Field(max_length=10_000)
    description: str = Field(max_length=20_000)
    remediation: str = Field(max_length=20_000)


AnswerT = TypeVar("AnswerT", bound=_Answer)


# ------------------------------------------------------------------ helpers


def _payload_key(value: Any) -> str:
    """Comparison key used to de-duplicate payloads."""
    if isinstance(value, str):
        return "s:" + " ".join(value.split()).casefold()
    return "j:" + json.dumps(value, sort_keys=True, default=str)


def _min_confidence(a: Confidence, b: Confidence) -> Confidence:
    return a if a.rank <= b.rank else b


def _clean_model_text(text: str, limit: int) -> str:
    return prompts.truncate(prompts.clean_text(text).strip(), limit)


class Assistant:
    """Budgeted, validated, failure-tolerant LLM assistant."""

    def __init__(
        self,
        provider: LLMProvider,
        config: LLMConfig,
        *,
        max_payloads_per_point: int = 5,
        allowed_hosts: Sequence[str] = (),
        max_concurrency: int = 4,
        secrets: Iterable[str | None] = (),
    ) -> None:
        self.provider = provider
        self.config = config
        self.max_calls = config.max_calls
        self.max_payloads_per_point = max(0, max_payloads_per_point)
        self.allowed_hosts = tuple(allowed_hosts)
        self.calls_made = 0
        self.failures = 0
        self.disabled_reason: str | None = None
        self._consecutive_failures = 0
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self._payload_cache: dict[tuple[str, str, str], list[Payload]] = {}
        self._warned_budget = False
        #: The scan's own secrets: never sent to the provider, wherever they
        #: appear (a target may reflect them in evidence).
        self._redactor = Redactor(secrets)

    def add_secret(self, value: str | None) -> None:
        """Register a secret obtained during the scan (e.g. a login token)."""
        self._redactor.add_secret(value)

    def redact_prompt(self, text: str) -> str:
        """Mask known secret values and secret-shaped tokens in a prompt."""
        return self._redactor.redact_text(text)

    # ------------------------------------------------------------ introspection

    @property
    def provider_name(self) -> str:
        return self.provider.name

    @property
    def model(self) -> str:
        return self.provider.model

    @property
    def calls_remaining(self) -> int:
        return max(0, self.max_calls - self.calls_made)

    @property
    def enabled(self) -> bool:
        return self.disabled_reason is None and self.calls_remaining > 0

    def describe(self) -> dict[str, Any]:
        """Usage summary for logs, reports and the API."""
        return {
            "provider": self.provider_name,
            "model": self.model,
            "calls_made": self.calls_made,
            "max_calls": self.max_calls,
            "failures": self.failures,
            "disabled_reason": self.disabled_reason,
        }

    async def aclose(self) -> None:
        try:
            await self.provider.aclose()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("LLM provider close failed: %s", exc)

    # ------------------------------------------------------------------ calls

    def _reserve_call(self, feature: str) -> bool:
        """Atomically (no await) take one unit of the call budget."""
        if self.disabled_reason is not None:
            return False
        if self.calls_made >= self.max_calls:
            if not self._warned_budget:
                self._warned_budget = True
                logger.info(
                    "LLM call budget exhausted (%d calls); %s and later AI features "
                    "fall back to the deterministic engine",
                    self.max_calls,
                    feature,
                )
            return False
        self.calls_made += 1
        return True

    def _record_failure(self, feature: str, exc: BaseException) -> None:
        self.failures += 1
        fatal = isinstance(exc, ProviderError) and exc.fatal
        if not (isinstance(exc, ProviderError) and exc.refusal):
            self._consecutive_failures += 1
        message = str(exc) or type(exc).__name__
        logger.warning("LLM %s failed (%s); continuing without it", feature, message)
        if fatal:
            self.disabled_reason = f"{self.provider_name}: {message}"
        elif self._consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
            self.disabled_reason = (
                f"{self._consecutive_failures} consecutive failures (last: {message})"
            )
        if self.disabled_reason is not None:
            logger.warning(
                "LLM assistant disabled for the rest of the scan: %s",
                self.disabled_reason,
            )

    async def _ask(
        self,
        feature: str,
        system: str,
        user: str,
        schema: OutputSchema,
        answer_type: type[AnswerT],
    ) -> AnswerT | None:
        """One budgeted, timed, validated provider call. ``None`` = passthrough."""
        if not self._reserve_call(feature):
            return None
        user = self.redact_prompt(user)
        try:
            async with self._semaphore:
                raw = await asyncio.wait_for(
                    self.provider.complete_json(system, user, schema),
                    timeout=self.config.timeout,
                )
            answer = answer_type.model_validate(raw)
        except asyncio.TimeoutError:
            self._record_failure(
                feature, ProviderError(f"timed out after {self.config.timeout:g}s")
            )
            return None
        except ValidationError as exc:
            self._record_failure(
                feature,
                ProviderError(
                    f"answer did not match the schema ({exc.error_count()} errors)"
                ),
            )
            return None
        except Exception as exc:
            self._record_failure(feature, exc)
            return None
        self._consecutive_failures = 0
        return answer

    # ------------------------------------------------------------------ focus

    async def focus_endpoints(self, goal: str, surface: ApiSurface) -> list[str]:
        all_keys = [ep.key for ep in surface.endpoints]
        if not goal or not goal.strip() or not all_keys:
            return all_keys
        selected: list[str] = []
        try:
            for start in range(0, len(surface.endpoints), FOCUS_CHUNK_SIZE):
                chunk = surface.endpoints[start : start + FOCUS_CHUNK_SIZE]
                selected += await self._focus_chunk(goal, chunk)
        except Exception as exc:  # pragma: no cover - defensive, never fail a scan
            logger.warning("LLM endpoint focusing failed unexpectedly: %s", exc)
            return all_keys
        if not selected:
            logger.info("LLM focus selected no known endpoint; scanning all endpoints")
            return all_keys
        unique = list(dict.fromkeys(selected))
        logger.info("LLM focus selected %d of %d endpoints", len(unique), len(all_keys))
        return unique

    async def _focus_chunk(self, goal: str, chunk: Sequence[Endpoint]) -> list[str]:
        """Selected keys for one chunk; the whole chunk on passthrough."""
        lookup: dict[str, str] = {}
        for ep in chunk:
            for variant in (ep.key, prompts.sanitize_untrusted(ep.key, 300)):
                lookup.setdefault(" ".join(variant.split()).casefold(), ep.key)
        answer = await self._ask(
            "endpoint focus",
            prompts.FOCUS_SYSTEM,
            prompts.build_focus_prompt(goal, chunk),
            prompts.FOCUS_SCHEMA,
            FocusAnswer,
        )
        if answer is None:
            return [ep.key for ep in chunk]
        keys: list[str] = []
        dropped = 0
        for raw in answer.endpoints:
            key = lookup.get(" ".join(raw.split()).casefold())
            if key is None:
                dropped += 1
            else:
                keys.append(key)
        if dropped:
            logger.debug("LLM focus: dropped %d unknown endpoint key(s)", dropped)
        return keys

    # --------------------------------------------------------------- payloads

    async def suggest_payloads(
        self, endpoint: Endpoint, profile: AttackProfile, point: InjectionPoint
    ) -> list[Payload]:
        if not self.config.augment_planning or self.max_payloads_per_point == 0:
            return []
        cache_key = (endpoint.key, profile.id, point.label)
        if cache_key in self._payload_cache:
            return list(self._payload_cache[cache_key])
        try:
            prompt = prompts.build_payload_prompt(
                endpoint, profile, point, max_payloads=self.max_payloads_per_point
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not build the payload prompt: %s", exc)
            return []
        answer = await self._ask(
            "payload suggestion",
            prompts.PAYLOAD_SYSTEM,
            prompt,
            prompts.PAYLOAD_SCHEMA,
            PayloadAnswer,
        )
        if answer is None:
            return []
        try:
            payloads = self._filter_payloads(answer, profile, point)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("LLM payload filtering failed unexpectedly: %s", exc)
            return []
        self._payload_cache[cache_key] = payloads
        return list(payloads)

    def _filter_payloads(
        self, answer: PayloadAnswer, profile: AttackProfile, point: InjectionPoint
    ) -> list[Payload]:
        seen = {_payload_key(p.value) for p in profile.payloads}
        accepted: list[Payload] = []
        for suggestion in answer.payloads:
            if len(accepted) >= self.max_payloads_per_point:
                break
            reason = self._reject_reason(suggestion.value)
            if reason is None and profile.check in SHELL_CHECKS:
                reason = shell_verb_reason(suggestion.value)
            value: Any = suggestion.value
            if reason is None and suggestion.as_json:
                value, reason = self._json_value(suggestion.value, point)
            if reason is None:
                key = _payload_key(value)
                if key in seen:
                    reason = "duplicate"
                else:
                    seen.add(key)
            if reason is not None:
                logger.debug(
                    "LLM payload dropped (%s) for profile %s", reason, profile.id
                )
                continue
            rationale = _clean_model_text(suggestion.rationale, 200)
            accepted.append(
                Payload(
                    value=value,
                    destructive=False,
                    description=f"AI-suggested: {rationale}"
                    if rationale
                    else "AI-suggested",
                )
            )
        return accepted

    def _reject_reason(self, value: str) -> str | None:
        if not value.strip():
            return "empty"
        if len(value) > MAX_PAYLOAD_CHARS:
            return f"longer than {MAX_PAYLOAD_CHARS} chars"
        if has_forbidden_control_chars(value):
            return "control characters"
        destructive = destructive_reason(value)
        if destructive is not None:
            return f"destructive ({destructive})"
        return external_host_reason(value, self.allowed_hosts)

    @staticmethod
    def _json_value(text: str, point: InjectionPoint) -> tuple[Any, str | None]:
        """Structured JSON payloads only make sense inside JSON bodies.

        Elsewhere (query, path, headers) the text itself is the test input.
        """
        if point.location != ParamLocation.BODY:
            return text, None
        try:
            return json.loads(text), None
        except (ValueError, RecursionError):
            return None, "as_json value is not valid JSON"

    # ----------------------------------------------------------------- triage

    async def triage(self, finding: Finding) -> Finding:
        if not self.config.triage_findings:
            return finding
        try:
            prompt = prompts.build_triage_prompt(finding)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not build the triage prompt: %s", exc)
            return finding
        answer = await self._ask(
            "finding triage",
            prompts.TRIAGE_SYSTEM,
            prompt,
            prompts.TRIAGE_SCHEMA,
            TriageAnswer,
        )
        if answer is None:
            return finding
        try:
            return self._apply_triage(finding, answer)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Applying LLM triage failed: %s", exc)
            return finding

    def _apply_triage(self, finding: Finding, answer: TriageAnswer) -> Finding:
        model_confidence = Confidence(answer.confidence)
        if answer.verdict == "likely_false_positive":
            model_confidence = Confidence.TENTATIVE
        confidence = _min_confidence(finding.confidence, model_confidence)

        tags = list(finding.tags)
        tags.append(TAG_TRIAGED)
        description = finding.description
        remediation = finding.remediation
        reason = _clean_model_text(answer.reason, MAX_REASON_CHARS)

        new_description = _clean_model_text(answer.description, MAX_DESCRIPTION_CHARS)
        new_remediation = _clean_model_text(answer.remediation, MAX_REMEDIATION_CHARS)
        if new_description and new_description != description:
            description = new_description
            tags.append(TAG_EDITED)
        if new_remediation and new_remediation != remediation:
            remediation = new_remediation
            if TAG_EDITED not in tags:
                tags.append(TAG_EDITED)
        if confidence.rank < finding.confidence.rank:
            tags += [TAG_LOWERED, f"ai-verdict:{answer.verdict}"]
            note = (
                f"AI triage lowered confidence from {finding.confidence.value} to "
                f"{confidence.value}"
            )
            description = (
                f"{description}\n\n{note}: {reason}"
                if reason
                else f"{description}\n\n{note}."
            )
            description = description.strip()

        updated = finding.model_copy(
            update={
                "confidence": confidence,
                "description": description,
                "remediation": remediation,
                "tags": list(dict.fromkeys(tags)),
            }
        )
        return updated if _triage_is_safe(finding, updated) else finding


_IMMUTABLE_FIELDS = (
    "id",
    "rule_id",
    "title",
    "category",
    "severity",
    "method",
    "path",
    "parameter",
    "location",
    "payload",
    "references",
    "cwe",
    "owasp",
    "profile_id",
    "poc",
    "detected_at",
)


def _triage_is_safe(original: Finding, updated: Finding) -> bool:
    """Final invariant check: triage may never escalate or lose evidence."""
    if (
        updated.evidence is not original.evidence
        and updated.evidence != original.evidence
    ):
        return False
    if updated.confidence.rank > original.confidence.rank:
        return False
    if any(getattr(updated, f) != getattr(original, f) for f in _IMMUTABLE_FIELDS):
        return False
    return set(original.tags) <= set(updated.tags)
