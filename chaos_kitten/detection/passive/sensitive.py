"""Passive sensitive-data check: sensitive fields in JSON response bodies.

Only *parsed JSON data* of a **successful (2xx)** response is inspected (not
prose), and only well-known sensitive field names whose value is plausibly the
real thing are flagged — so the word "password" in a schema description or an
error message is never a finding:

* validation errors keyed by field name (Django REST Framework
  ``{"password": ["too short"]}``, Rails/Laravel ``{"errors": {"password": …}}``)
  are ignored — error-ish parents and lists of messages are skipped;
* masked or placeholder values (``"***-**-1234"``, ``"**** 4242"``,
  ``"[REDACTED]"``) and capability flags (``"password": true``) are ignored;
* card numbers must pass the Luhn check, SSNs must look like ``123-45-6789``,
  CVVs must be 3–4 digits.

Attributed per-endpoint. The attached evidence exchange has the flagged values
redacted so reports never republish them.
"""

from __future__ import annotations

import json
import re
from typing import Any, Final

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.detection.passive.redact import redact_exchange
from chaos_kitten.detection.signatures import (
    is_sensitive_field,
    redact_secret,
    sensitive_label,
)
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

_MAX_WALK: Final = 2000
#: Deepest JSON nesting walked (hostile bodies must not exhaust the stack).
_MAX_DEPTH: Final = 32

#: Parent keys under which values are messages about fields, not field data.
_ERROR_PARENTS: Final = frozenset(
    {
        "error",
        "errors",
        "detail",
        "details",
        "message",
        "messages",
        "violations",
        "validation",
        "validation_errors",
        "validationerrors",
        "field_errors",
        "fielderrors",
        "invalid",
        "invalid_params",
        "invalidparams",
        "problems",
        "issues",
        "failures",
        "rejected",
        "constraints",
        "warnings",
    }
)

#: Characters used to mask a value (``***``, ``xxxx``, ``••••``).
_MASK_CHARS: Final = frozenset("*xX•●·#")
_SEPARATORS: Final = frozenset(" -_./")
_PLACEHOLDERS: Final = frozenset(
    {
        "redacted",
        "[redacted]",
        "<redacted>",
        "hidden",
        "masked",
        "null",
        "none",
        "n/a",
        "na",
        "-",
        "set",
        "unset",
    }
)
_SSN: Final = re.compile(r"^\d{3}-?\d{2}-?\d{4}$")
_CVV: Final = re.compile(r"^\d{3,4}$")


def _is_masked(text: str) -> bool:
    value = text.strip()
    if not value or value.lower() in _PLACEHOLDERS:
        return True
    significant = [c for c in value if c not in _SEPARATORS]
    if not significant:
        return True
    masked = sum(1 for c in significant if c in _MASK_CHARS)
    return masked * 2 >= len(significant)


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _plausible(label: str, value: Any) -> bool:
    """Whether ``value`` can be the sensitive datum named by ``label``."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        text = str(value)
        if label == "credit card number":
            return 13 <= len(text) <= 19 and text.isdigit() and _luhn(text)
        if label == "social security number":
            return len(text) == 9 and text.isdigit()
        if label == "card verification value":
            return bool(_CVV.match(text))
        return False  # a numeric "password" is a policy/flag, not a credential
    if not isinstance(value, str) or _is_masked(value):
        return False
    text = value.strip()
    if label == "credit card number":
        digits = re.sub(r"[ \-]", "", text)
        return digits.isdigit() and 13 <= len(digits) <= 19 and _luhn(digits)
    if label == "social security number":
        return bool(_SSN.match(text))
    if label == "card verification value":
        return bool(_CVV.match(text))
    if label in ("private key", "secret key", "password hash"):
        return len(text) >= 8
    return True


def _is_error_parent(key: str) -> bool:
    joined = "_".join(name_tokens(key)) or key.lower()
    return joined in _ERROR_PARENTS or joined.replace("_", "") in _ERROR_PARENTS


class SensitiveDataCheck(PassiveCheck):
    id = "sensitive_data"
    name = "Sensitive Data Exposure"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.is_json or not response.body:
            return []
        if not 200 <= response.status < 300:
            return []  # error bodies describe fields (validation), they do not expose data
        try:
            data = json.loads(response.body)
        except (ValueError, TypeError, RecursionError):
            return []
        found = _sensitive_fields(data)
        if not found:
            return []
        fields = sorted({key for key, _ in found})
        labels = sorted({sensitive_label(f) for f in fields})
        values = {str(v): redact_secret(str(v)) for _, v in found}
        return [
            make_finding(
                rule_id="sensitive_data.exposure",
                title="Sensitive data exposed in a response",
                category="data-exposure",
                severity=Severity.MEDIUM,
                confidence=Confidence.TENTATIVE,
                description=(
                    f"The JSON response exposes sensitive field(s) ({', '.join(fields)}). "
                    "Such data should never be returned to clients: omit it from the serializer."
                ),
                evidence=Evidence(
                    summary=f"Sensitive field(s) in the response: {', '.join(labels)} (values redacted).",
                    matched=fields,
                    exchanges=[redact_exchange(exchange, values)],
                ),
                method=exchange.spec.method,
                path=exchange.spec.path,
                cwe=["CWE-200"],
                owasp=[
                    "API3:2023 Broken Object Property Level Authorization",
                    "A01:2021 Broken Access Control",
                ],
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


def _sensitive_fields(
    data: Any, _budget: list[int] | None = None, _depth: int = 0
) -> list[tuple[str, Any]]:
    """``(key, value)`` pairs of plausible sensitive data (error subtrees skipped)."""
    budget = _budget if _budget is not None else [_MAX_WALK]
    found: list[tuple[str, Any]] = []
    if budget[0] <= 0 or _depth > _MAX_DEPTH:
        return found
    if isinstance(data, dict):
        for key, value in data.items():
            budget[0] -= 1
            if budget[0] <= 0:
                break
            name = str(key)
            if _is_error_parent(name):
                continue
            if is_sensitive_field(name):
                if _plausible(sensitive_label(name), value):
                    found.append((name, value))
                continue  # never descend into a sensitive key (messages, flags maps)
            found.extend(_sensitive_fields(value, budget, _depth + 1))
    elif isinstance(data, list):
        for item in data:
            budget[0] -= 1
            if budget[0] <= 0:
                break
            found.extend(_sensitive_fields(item, budget, _depth + 1))
    return found


__all__ = ["SensitiveDataCheck"]
