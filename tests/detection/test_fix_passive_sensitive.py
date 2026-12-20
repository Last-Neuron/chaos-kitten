"""Regression tests for the passive sensitive-data check (review finding #7).

Validation errors keyed by a sensitive field name, masked/placeholder values
and boolean capability flags are not exposures; real values in a 2xx JSON
body still are, and the evidence never republishes them.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.detection.passive.sensitive import SensitiveDataCheck
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord
from chaos_kitten.models.surface import ApiSurface

HASH = hashlib.sha256(b"not-a-real-password").hexdigest()


def _inspect(body: Any, status: int = 200) -> list[Finding]:
    async def never(spec: RequestSpec) -> Any:
        raise AssertionError("passive checks never send")

    ctx = CheckContext(
        config=ChaosKittenConfig.model_validate(
            {"target": {"base_url": "http://api.test"}}
        ),
        surface=ApiSurface(),
        send=never,
    )
    exchange = Exchange(
        spec=RequestSpec(method="GET", path="/api/users/2"),
        response=ResponseRecord(
            status=status,
            body=body if isinstance(body, str) else json.dumps(body),
            headers=[("content-type", "application/json")],
        ),
    )
    return SensitiveDataCheck().inspect(exchange, ctx)


class TestNotExposures:
    def test_drf_validation_error(self) -> None:
        assert _inspect({"password": ["This field is required."]}, status=400) == []

    def test_laravel_validation_error(self) -> None:
        body = {
            "message": "The given data was invalid.",
            "errors": {"password": ["The password must be 8 characters."]},
        }
        assert _inspect(body, status=422) == []

    def test_error_subtree_in_a_200_body(self) -> None:
        body = {
            "ok": False,
            "errors": {"password": "too short", "card_number": "4111111111111111"},
        }
        assert _inspect(body) == []

    @pytest.mark.parametrize(
        "body",
        [
            {"ssn": "***-**-6789"},
            {"card_number": "**** **** **** 4242"},
            {"card_number": "XXXXXXXXXXXX4242"},
            {"password": "[REDACTED]"},
            {"password": "********"},
            {"cvv": "***"},
        ],
    )
    def test_masked_values(self, body: dict[str, Any]) -> None:
        assert _inspect(body) == []

    @pytest.mark.parametrize(
        "body",
        [
            {"password": True},
            {"user": {"password": False, "mfa": True}},
            {"password": None},
            {"password": 0},
            {"password": {"min_length": 12, "requires_symbol": True}},
        ],
    )
    def test_flags_and_policies(self, body: dict[str, Any]) -> None:
        assert _inspect(body) == []

    def test_values_that_cannot_be_the_datum(self) -> None:
        assert _inspect({"card_number": "1234567812345678"}) == []  # fails Luhn
        assert _inspect({"ssn": "not provided"}) == []

    def test_hostile_nesting_is_bounded(self) -> None:
        deep = '{"a":' * 400 + '{"password": "hunter2-real"}' + "}" * 400
        assert _inspect(deep) == []  # too deep to be serializer output; never a crash


class TestRealExposures:
    def test_password_hash_is_reported_and_redacted(self) -> None:
        findings = _inspect({"id": 2, "username": "alice", "password_hash": HASH})
        assert [(f.rule_id, f.severity, f.confidence) for f in findings] == [
            ("sensitive_data.exposure", Severity.MEDIUM, Confidence.TENTATIVE)
        ]
        dumped = findings[0].model_dump_json()
        assert HASH not in dumped
        assert "alice" in dumped  # non-sensitive evidence is kept

    def test_valid_card_and_ssn_are_reported(self) -> None:
        findings = _inspect(
            {
                "customers": [
                    {"card_number": "4111 1111 1111 1111", "ssn": "123-45-6789"}
                ]
            }
        )
        assert len(findings) == 1
        assert set(findings[0].evidence.matched) == {"card_number", "ssn"}
        dumped = findings[0].model_dump_json()
        assert "4111 1111 1111 1111" not in dumped
        assert "123-45-6789" not in dumped
