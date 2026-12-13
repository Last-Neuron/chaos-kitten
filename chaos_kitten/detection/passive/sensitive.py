"""Passive sensitive-data check: sensitive fields in JSON response bodies.

Only *parsed JSON data* is inspected (not prose), and only well-known sensitive
field names with a non-empty value are flagged — so the word "password" in a
schema description or an error message is never a finding. Attributed
per-endpoint.
"""

from __future__ import annotations

import json
from typing import Any

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.detection.signatures import is_sensitive_field, sensitive_label
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

_MAX_WALK = 2000


class SensitiveDataCheck(PassiveCheck):
    id = "sensitive_data"
    name = "Sensitive Data Exposure"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.is_json or not response.body:
            return []
        try:
            data = json.loads(response.body)
        except (ValueError, TypeError):
            return []
        fields = _sensitive_fields(data)
        if not fields:
            return []
        labels = sorted({sensitive_label(f) for f in fields})
        return [
            make_finding(
                rule_id="sensitive_data.exposure",
                title="Sensitive data exposed in a response",
                category="data-exposure",
                severity=Severity.MEDIUM,
                confidence=Confidence.TENTATIVE,
                description=(
                    f"The JSON response exposes sensitive field(s) ({', '.join(sorted(set(fields)))}). "
                    "Such data should never be returned to clients: omit it from the serializer."
                ),
                evidence=Evidence(
                    summary=f"Sensitive field(s) in the response: {', '.join(labels)}.",
                    matched=sorted(set(fields)),
                    exchanges=[exchange],
                ),
                method=exchange.spec.method,
                path=exchange.spec.path,
                cwe=["CWE-200"],
                owasp=["API3:2023 Broken Object Property Level Authorization", "A01:2021 Broken Access Control"],
                remediation=(
                    "Return only the fields a client needs. Bind responses to an explicit output "
                    "schema/DTO and keep secrets (password hashes, card data, SSNs) out of it entirely."
                ),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
                ],
                tags=["sensitive-data", "disclosure"],
            )
        ]


def _sensitive_fields(data: Any, _budget: list[int] | None = None) -> list[str]:
    budget = _budget if _budget is not None else [_MAX_WALK]
    found: list[str] = []
    if budget[0] <= 0:
        return found
    if isinstance(data, dict):
        for key, value in data.items():
            budget[0] -= 1
            if budget[0] <= 0:
                break
            if is_sensitive_field(str(key)) and _non_empty(value):
                found.append(str(key))
            found.extend(_sensitive_fields(value, budget))
    elif isinstance(data, list):
        for item in data:
            if budget[0] <= 0:
                break
            found.extend(_sensitive_fields(item, budget))
    return found


def _non_empty(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return bool(value)
    return True


__all__ = ["SensitiveDataCheck"]
