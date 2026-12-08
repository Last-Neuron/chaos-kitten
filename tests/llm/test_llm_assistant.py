"""Feature logic of the shared Assistant (budget, validation, filters, triage)."""

from __future__ import annotations

import asyncio
import logging

import pytest

from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.llm import LLMAssistant, NullAssistant
from chaos_kitten.llm.assistant import TAG_LOWERED, TAG_TRIAGED, Assistant
from chaos_kitten.llm.base import ProviderError
from chaos_kitten.models.attack import InjectionPoint, Payload
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.surface import ApiSurface, Endpoint

from .conftest import FakeProvider


def triage_reply(**overrides: object) -> dict[str, object]:
    reply: dict[str, object] = {
        "verdict": "confirmed",
        "confidence": "firm",
        "reason": "The SQL error only appears with the quote payload.",
        "description": "",
        "remediation": "",
    }
    reply.update(overrides)
    return reply


# ----------------------------------------------------------------- protocol


def test_assistant_and_null_assistant_satisfy_protocol(make_assistant) -> None:
    assistant, _ = make_assistant()
    assert isinstance(assistant, LLMAssistant)
    assert isinstance(NullAssistant(), LLMAssistant)
    assert assistant.calls_made == 0


async def test_null_assistant_is_passthrough(
    surface, endpoint, profile, point, finding
) -> None:
    null = NullAssistant()
    assert await null.focus_endpoints("auth", surface) == [
        ep.key for ep in surface.endpoints
    ]
    assert await null.suggest_payloads(endpoint, profile, point) == []
    assert await null.triage(finding) is finding
    assert null.calls_made == 0


# -------------------------------------------------------------------- budget


async def test_budget_is_shared_and_exhaustion_returns_passthrough(
    make_assistant, surface, endpoint, profile, point, finding, caplog
) -> None:
    config = LLMConfig(provider="anthropic", max_calls=2)
    assistant, provider = make_assistant(
        {"endpoints": ["POST /login"], "rationale": "auth"},
        {
            "payloads": [
                {"value": "1' AND '1'='2", "as_json": False, "rationale": "bool"}
            ]
        },
        triage_reply(confidence="tentative"),
        config=config,
    )
    assert await assistant.focus_endpoints("auth", surface) == ["POST /login"]
    assert len(await assistant.suggest_payloads(endpoint, profile, point)) == 1
    caplog.set_level(logging.INFO, logger="chaos_kitten.llm")
    # Budget exhausted: triage is passthrough and no provider call happens.
    assert await assistant.triage(finding) is finding
    assert await assistant.focus_endpoints("auth", surface) == [
        ep.key for ep in surface.endpoints
    ]
    assert assistant.calls_made == 2
    assert len(provider.calls) == 2
    assert assistant.calls_remaining == 0
    assert not assistant.enabled
    assert "budget exhausted" in caplog.text


async def test_failed_calls_count_against_budget(make_assistant, finding) -> None:
    config = LLMConfig(provider="anthropic", max_calls=1)
    assistant, provider = make_assistant(ProviderError("boom"), config=config)
    assert await assistant.triage(finding) is finding
    assert await assistant.triage(finding) is finding
    assert assistant.calls_made == 1 and len(provider.calls) == 1


async def test_concurrent_calls_never_exceed_budget(make_assistant, finding) -> None:
    config = LLMConfig(provider="anthropic", max_calls=3)
    assistant, provider = make_assistant(
        *[triage_reply() for _ in range(10)], config=config
    )
    provider.delay = 0.01
    await asyncio.gather(*(assistant.triage(finding) for _ in range(10)))
    assert assistant.calls_made == 3
    assert len(provider.calls) == 3


# ------------------------------------------------------- failures/passthrough


@pytest.mark.parametrize(
    "bad_reply",
    [
        ProviderError("model output is not a JSON object"),  # malformed JSON
        {"endpoints": "GET /products", "rationale": "x"},  # wrong type
        {"endpoints": [1, 2], "rationale": "x"},  # strict: no coercion
        {"endpoints": ["GET /products"]},  # missing field
        {
            "endpoints": ["GET /products"],
            "rationale": "x",
            "extra": True,
        },  # extra field
        RuntimeError("unexpected SDK bug"),
    ],
)
async def test_invalid_focus_output_is_passthrough(
    make_assistant, surface, bad_reply
) -> None:
    assistant, _ = make_assistant(bad_reply)
    keys = await assistant.focus_endpoints("authentication", surface)
    assert keys == [ep.key for ep in surface.endpoints]
    assert assistant.failures == 1


@pytest.mark.parametrize(
    "bad_reply",
    [
        {"payloads": [{"value": 123, "as_json": False, "rationale": ""}]},
        {"payloads": [{"value": "x"}]},
        {"suggestions": []},
        ProviderError("model output is not a JSON object"),
    ],
)
async def test_invalid_payload_output_is_passthrough(
    make_assistant, endpoint, profile, point, bad_reply
) -> None:
    assistant, _ = make_assistant(bad_reply)
    assert await assistant.suggest_payloads(endpoint, profile, point) == []


@pytest.mark.parametrize(
    "bad_reply",
    [
        triage_reply(confidence="very-high"),
        triage_reply(verdict="escalate"),
        {"verdict": "confirmed"},
        ProviderError("the model declined the request"),
    ],
)
async def test_invalid_triage_output_is_passthrough(
    make_assistant, finding, bad_reply
) -> None:
    assistant, _ = make_assistant(bad_reply)
    assert await assistant.triage(finding) is finding


async def test_timeout_is_passthrough(llm_config, finding) -> None:
    config = llm_config.model_copy(update={"timeout": 0.01})
    provider = FakeProvider(triage_reply())
    provider.delay = 1.0
    assistant = Assistant(provider, config)
    assert await assistant.triage(finding) is finding
    assert assistant.failures == 1


async def test_fatal_error_disables_assistant(make_assistant, finding, surface) -> None:
    assistant, provider = make_assistant(
        ProviderError("bad key", fatal=True), triage_reply()
    )
    assert await assistant.triage(finding) is finding
    assert assistant.disabled_reason and "bad key" in assistant.disabled_reason
    assert await assistant.triage(finding) is finding
    assert await assistant.focus_endpoints("x", surface) == [
        ep.key for ep in surface.endpoints
    ]
    assert len(provider.calls) == 1
    assert assistant.describe()["disabled_reason"] == assistant.disabled_reason


async def test_consecutive_failures_trip_circuit_breaker(
    make_assistant, finding
) -> None:
    assistant, provider = make_assistant(*[ProviderError("503") for _ in range(5)])
    for _ in range(5):
        assert await assistant.triage(finding) is finding
    assert len(provider.calls) == 3
    assert assistant.disabled_reason is not None


async def test_refusals_do_not_trip_circuit_breaker(make_assistant, finding) -> None:
    refusals = [ProviderError("declined", refusal=True) for _ in range(5)]
    assistant, provider = make_assistant(*refusals, triage_reply())
    for _ in range(6):
        await assistant.triage(finding)
    assert assistant.disabled_reason is None
    assert len(provider.calls) == 6
    assert assistant.failures == 5


async def test_success_resets_failure_streak(make_assistant, finding) -> None:
    replies = [
        ProviderError("x"),
        ProviderError("x"),
        triage_reply(),
        ProviderError("x"),
        ProviderError("x"),
    ]
    assistant, provider = make_assistant(*replies)
    for _ in range(5):
        await assistant.triage(finding)
    assert assistant.disabled_reason is None
    assert len(provider.calls) == 5


# --------------------------------------------------------------------- focus


async def test_focus_drops_hallucinated_keys(make_assistant, surface) -> None:
    assistant, _ = make_assistant(
        {
            "endpoints": [
                "POST /login",
                "DELETE /admin/everything",  # hallucinated
                "get   /users/{id}",  # sloppy formatting is normalised
                "POST /login",  # duplicate
                "GET /users/{userId}",  # wrong template
            ],
            "rationale": "auth endpoints",
        }
    )
    keys = await assistant.focus_endpoints("test authentication", surface)
    assert keys == ["POST /login", "GET /users/{id}"]
    assert all(surface.find(*k.split(" ", 1)) for k in keys)


async def test_focus_with_only_unknown_keys_scans_everything(
    make_assistant, surface
) -> None:
    assistant, _ = make_assistant({"endpoints": ["GET /nope"], "rationale": ""})
    assert await assistant.focus_endpoints("x", surface) == [
        ep.key for ep in surface.endpoints
    ]


async def test_focus_empty_goal_makes_no_call(make_assistant, surface) -> None:
    assistant, provider = make_assistant()
    assert await assistant.focus_endpoints("   ", surface) == [
        ep.key for ep in surface.endpoints
    ]
    assert provider.calls == []
    assert await assistant.focus_endpoints("x", ApiSurface()) == []


async def test_focus_chunks_large_surfaces_and_keeps_failed_chunks(
    make_assistant,
) -> None:
    endpoints = [Endpoint(method="GET", path=f"/items/{i}") for i in range(450)]
    big = ApiSurface(endpoints=endpoints)
    assistant, provider = make_assistant(
        {"endpoints": ["GET /items/3"], "rationale": ""},
        ProviderError("network"),  # second chunk fails → passed through whole
        {"endpoints": ["GET /items/449"], "rationale": ""},
    )
    keys = await assistant.focus_endpoints("items", big)
    assert len(provider.calls) == 3
    assert keys[0] == "GET /items/3"
    assert keys[1:201] == [f"GET /items/{i}" for i in range(200, 400)]
    assert keys[-1] == "GET /items/449"


# ------------------------------------------------------------------ payloads


async def test_payload_filters(make_assistant, endpoint, profile, point) -> None:
    suggestions = [
        ("1' AND '1'='2", "boolean pair"),  # ok
        ("'", "duplicate of profile payload"),
        (" ' or '1'='1 ", "duplicate modulo case/whitespace"),
        ("'; DROP TABLE users;--", "destructive"),
        ("1; UPDATE users SET role='admin'", "destructive"),
        ("1;shutdown --", "destructive"),
        ("$(rm -rf /)", "destructive"),
        (":(){ :|:& };:", "fork bomb"),
        ("format c:", "destructive"),
        ("mkfs /dev/sda", "destructive"),
        ("' UNION SELECT load_file('http://attacker.com/x')--", "external host"),
        ("http://10.0.0.5/admin", "private address"),
        ("x" * 513, "too long"),
        ("a\x00b", "control char"),
        ("", "empty"),
        ("1' AND '1'='2", "duplicate within answer"),
        ("http://169.254.169.254/latest/meta-data/", "metadata ok"),
        ("http://canary.invalid/x", "invalid ok"),
        ("http://example.com/", "example ok"),
    ]
    assistant, _ = make_assistant(
        {
            "payloads": [
                {"value": v, "as_json": False, "rationale": r} for v, r in suggestions
            ]
        },
        max_payloads_per_point=10,
    )
    payloads = await assistant.suggest_payloads(endpoint, profile, point)
    values = [p.value for p in payloads]
    assert values == [
        "1' AND '1'='2",
        "http://169.254.169.254/latest/meta-data/",
        "http://canary.invalid/x",
        "http://example.com/",
    ]
    assert all(isinstance(p, Payload) and not p.destructive for p in payloads)
    assert all(len(p.text) <= 512 for p in payloads)
    assert payloads[0].description == "AI-suggested: boolean pair"


async def test_payloads_capped_at_n(make_assistant, endpoint, profile, point) -> None:
    assistant, provider = make_assistant(
        {
            "payloads": [
                {"value": f"'{i}", "as_json": False, "rationale": ""} for i in range(20)
            ]
        },
        max_payloads_per_point=3,
    )
    payloads = await assistant.suggest_payloads(endpoint, profile, point)
    assert [p.value for p in payloads] == ["'0", "'1", "'2"]
    assert "at most 3" in provider.calls[0]["user"]


async def test_target_host_can_be_allowed(
    make_assistant, endpoint, profile, point
) -> None:
    reply = {
        "payloads": [
            {"value": "http://api.shop.local/x", "as_json": False, "rationale": ""}
        ]
    }
    blocked, _ = make_assistant(reply)
    assert await blocked.suggest_payloads(endpoint, profile, point) == []
    allowed, _ = make_assistant(reply, allowed_hosts=["api.shop.local"])
    assert [
        p.value for p in await allowed.suggest_payloads(endpoint, profile, point)
    ] == ["http://api.shop.local/x"]


async def test_json_payloads_only_structured_in_body(
    make_assistant, endpoint, profile
) -> None:
    reply = {
        "payloads": [
            {"value": '{"$ne": null}', "as_json": True, "rationale": "operator"},
            {"value": "{not json", "as_json": True, "rationale": "broken"},
        ]
    }
    body_point = InjectionPoint(location=ParamLocation.BODY, name="/username")
    assistant, _ = make_assistant(reply)
    payloads = await assistant.suggest_payloads(endpoint, profile, body_point)
    assert [p.value for p in payloads] == [{"$ne": None}]

    query_point = InjectionPoint(location=ParamLocation.QUERY, name="q")
    assistant, _ = make_assistant(reply)
    payloads = await assistant.suggest_payloads(endpoint, profile, query_point)
    assert [p.value for p in payloads] == ['{"$ne": null}', "{not json"]


async def test_payload_suggestions_are_cached(
    make_assistant, endpoint, profile, point
) -> None:
    assistant, provider = make_assistant(
        {"payloads": [{"value": "1' AND '1'='2", "as_json": False, "rationale": ""}]}
    )
    first = await assistant.suggest_payloads(endpoint, profile, point)
    second = await assistant.suggest_payloads(endpoint, profile, point)
    assert first == second and len(provider.calls) == 1


async def test_augment_planning_off_makes_no_call(endpoint, profile, point) -> None:
    provider = FakeProvider()
    assistant = Assistant(provider, LLMConfig(augment_planning=False))
    assert await assistant.suggest_payloads(endpoint, profile, point) == []
    assert provider.calls == []


# -------------------------------------------------------------------- triage


async def test_triage_cannot_escalate_severity_or_confidence(
    make_assistant, finding
) -> None:
    assistant, _ = make_assistant(
        triage_reply(confidence="certain", verdict="confirmed")
    )
    result = await assistant.triage(finding)
    assert result.severity == Severity.HIGH
    assert (
        result.confidence == Confidence.FIRM
    )  # detector said firm; model said certain
    assert TAG_TRIAGED in result.tags and TAG_LOWERED not in result.tags


async def test_triage_never_changes_severity_even_if_answer_tries(
    make_assistant, finding
) -> None:
    # A schema-violating attempt to set severity is rejected outright.
    assistant, _ = make_assistant(triage_reply(severity="critical"))
    assert await assistant.triage(finding) is finding


async def test_triage_lowers_confidence_with_reason_tag(
    make_assistant, finding
) -> None:
    assistant, _ = make_assistant(
        triage_reply(
            verdict="likely_false_positive",
            confidence="firm",
            reason="The error text is part of a static help page.",
        )
    )
    result = await assistant.triage(finding)
    assert result.confidence == Confidence.TENTATIVE
    assert TAG_LOWERED in result.tags
    assert "ai-verdict:likely_false_positive" in result.tags
    assert "detector" in result.tags  # original tags kept
    assert "static help page" in result.description
    assert result.severity == finding.severity
    assert result.id == finding.id


async def test_triage_preserves_evidence_and_identity(make_assistant, finding) -> None:
    assistant, _ = make_assistant(
        triage_reply(
            confidence="tentative",
            description="Error-based SQL injection in the q parameter.",
            remediation="Use bound parameters in the search query.",
        )
    )
    result = await assistant.triage(finding)
    assert result is not finding
    assert result.evidence == finding.evidence
    assert len(result.evidence.exchanges) == 1 and result.evidence.baseline is not None
    for field in (
        "id",
        "rule_id",
        "title",
        "severity",
        "method",
        "path",
        "parameter",
        "payload",
        "cwe",
    ):
        assert getattr(result, field) == getattr(finding, field)
    assert result.description.startswith(
        "Error-based SQL injection in the q parameter."
    )
    assert result.remediation == "Use bound parameters in the search query."
    assert result.confidence == Confidence.TENTATIVE
    # The original finding is untouched.
    assert finding.confidence == Confidence.FIRM and "ai-triaged" not in finding.tags


async def test_triage_text_is_cleaned_and_capped(make_assistant, finding) -> None:
    assistant, _ = make_assistant(
        triage_reply(description="Real\x00 issue‮.", remediation="r" * 5_000)
    )
    result = await assistant.triage(finding)
    assert result.description == "Real issue."
    assert len(result.remediation) < 2_100 and "truncated" in result.remediation


async def test_triage_disabled_by_config(finding) -> None:
    provider = FakeProvider(triage_reply())
    assistant = Assistant(provider, LLMConfig(triage_findings=False))
    assert await assistant.triage(finding) is finding
    assert provider.calls == []


async def test_aclose_closes_provider(make_assistant) -> None:
    assistant, provider = make_assistant()
    await assistant.aclose()
    assert provider.closed
