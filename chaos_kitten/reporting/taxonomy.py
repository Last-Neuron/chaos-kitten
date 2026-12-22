"""Security taxonomies used by reports: CWE and OWASP identifiers, category labels.

Finding classifications (``Finding.cwe`` / ``Finding.owasp``) are plain
strings written by detectors and — for custom attack profiles — by users, so
they are treated as untrusted. This module only ever turns *recognised*
identifiers into links; anything else is shown as plain text.

Recognised OWASP lists: the API Security Top 10 (2023, ``API1:2023``), the
Top 10 (2021, ``A03:2021``) and the Top 10 for LLM Applications (2025,
``LLM01:2025``), which the LLM / agent and MCP checks use.
:func:`category_label` turns finding category slugs into display labels
(``mcp`` → ``MCP``, ``llm`` → ``LLM``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "TaxonomyRef",
    "category_label",
    "cwe_number",
    "cwe_ref",
    "owasp_ref",
]

_CWE_RE = re.compile(r"^\s*CWE[-_ ]?(\d{1,5})\s*$", re.IGNORECASE)
_API_RE = re.compile(r"^\s*API(10|[1-9])\s*:\s*2023\b", re.IGNORECASE)
_TOP10_RE = re.compile(r"^\s*A(10|0[1-9])\s*:\s*2021\b", re.IGNORECASE)
_LLM_RE = re.compile(r"^\s*LLM(10|0?[1-9])\s*:\s*2025\b", re.IGNORECASE)

# OWASP API Security Top 10 (2023): id -> (name, page slug).
_API_TOP10_2023: dict[int, tuple[str, str]] = {
    1: ("Broken Object Level Authorization", "0xa1-broken-object-level-authorization"),
    2: ("Broken Authentication", "0xa2-broken-authentication"),
    3: (
        "Broken Object Property Level Authorization",
        "0xa3-broken-object-property-level-authorization",
    ),
    4: ("Unrestricted Resource Consumption", "0xa4-unrestricted-resource-consumption"),
    5: (
        "Broken Function Level Authorization",
        "0xa5-broken-function-level-authorization",
    ),
    6: (
        "Unrestricted Access to Sensitive Business Flows",
        "0xa6-unrestricted-access-to-sensitive-business-flows",
    ),
    7: ("Server Side Request Forgery", "0xa7-server-side-request-forgery"),
    8: ("Security Misconfiguration", "0xa8-security-misconfiguration"),
    9: ("Improper Inventory Management", "0xa9-improper-inventory-management"),
    10: ("Unsafe Consumption of APIs", "0xaa-unsafe-consumption-of-apis"),
}

# OWASP Top 10 (2021): id -> (name, page slug).
_TOP10_2021: dict[int, tuple[str, str]] = {
    1: ("Broken Access Control", "A01_2021-Broken_Access_Control"),
    2: ("Cryptographic Failures", "A02_2021-Cryptographic_Failures"),
    3: ("Injection", "A03_2021-Injection"),
    4: ("Insecure Design", "A04_2021-Insecure_Design"),
    5: ("Security Misconfiguration", "A05_2021-Security_Misconfiguration"),
    6: (
        "Vulnerable and Outdated Components",
        "A06_2021-Vulnerable_and_Outdated_Components",
    ),
    7: (
        "Identification and Authentication Failures",
        "A07_2021-Identification_and_Authentication_Failures",
    ),
    8: (
        "Software and Data Integrity Failures",
        "A08_2021-Software_and_Data_Integrity_Failures",
    ),
    9: (
        "Security Logging and Monitoring Failures",
        "A09_2021-Security_Logging_and_Monitoring_Failures",
    ),
    10: (
        "Server-Side Request Forgery",
        "A10_2021-Server-Side_Request_Forgery_%28SSRF%29",
    ),
}


# OWASP Top 10 for LLM Applications (2025): id -> (name, page slug under
# https://genai.owasp.org/llmrisk/). LLM01 kept its 2023 slug.
_LLM_TOP10_2025: dict[int, tuple[str, str]] = {
    1: ("Prompt Injection", "llm01-prompt-injection"),
    2: (
        "Sensitive Information Disclosure",
        "llm022025-sensitive-information-disclosure",
    ),
    3: ("Supply Chain", "llm032025-supply-chain"),
    4: ("Data and Model Poisoning", "llm042025-data-and-model-poisoning"),
    5: ("Improper Output Handling", "llm052025-improper-output-handling"),
    6: ("Excessive Agency", "llm062025-excessive-agency"),
    7: ("System Prompt Leakage", "llm072025-system-prompt-leakage"),
    8: ("Vector and Embedding Weaknesses", "llm082025-vector-and-embedding-weaknesses"),
    9: ("Misinformation", "llm092025-misinformation"),
    10: ("Unbounded Consumption", "llm102025-unbounded-consumption"),
}

# Finding category slugs whose display label is not the slug itself.
_CATEGORY_LABELS: dict[str, str] = {
    "mcp": "MCP",
    "llm": "LLM",
    "agent": "Agent files",
}


@dataclass(frozen=True)
class TaxonomyRef:
    """A classification label with an optional trusted link and long name."""

    label: str
    url: str | None = None
    title: str | None = None


def cwe_number(value: str) -> int | None:
    """Return the CWE number of ``"CWE-89"``-like strings, else ``None``."""
    match = _CWE_RE.match(value or "")
    return int(match.group(1)) if match else None


def cwe_ref(value: str) -> TaxonomyRef:
    """Describe a CWE id; recognised ids link to cwe.mitre.org."""
    number = cwe_number(value)
    if number is None:
        return TaxonomyRef(label=value.strip())
    return TaxonomyRef(
        label=f"CWE-{number}",
        url=f"https://cwe.mitre.org/data/definitions/{number}.html",
    )


def owasp_ref(value: str) -> TaxonomyRef:
    """Describe an OWASP id (API Top 10 2023, Top 10 2021 or LLM Top 10 2025)."""
    text = (value or "").strip()
    match = _API_RE.match(text)
    if match:
        number = int(match.group(1))
        name, slug = _API_TOP10_2023[number]
        return TaxonomyRef(
            label=f"API{number}:2023",
            url=f"https://owasp.org/API-Security/editions/2023/en/{slug}/",
            title=f"OWASP API Security Top 10 (2023): {name}",
        )
    match = _TOP10_RE.match(text)
    if match:
        number = int(match.group(1))
        name, slug = _TOP10_2021[number]
        return TaxonomyRef(
            label=f"A{number:02d}:2021",
            url=f"https://owasp.org/Top10/{slug}/",
            title=f"OWASP Top 10 (2021): {name}",
        )
    match = _LLM_RE.match(text)
    if match:
        number = int(match.group(1))
        name, slug = _LLM_TOP10_2025[number]
        return TaxonomyRef(
            label=f"LLM{number:02d}:2025",
            url=f"https://genai.owasp.org/llmrisk/{slug}/",
            title=f"OWASP Top 10 for LLM Applications (2025): {name}",
        )
    return TaxonomyRef(label=text)


def category_label(category: str | None) -> str:
    """Display label of a finding category slug.

    ``mcp`` → ``MCP``, ``llm`` → ``LLM`` and ``agent`` → ``Agent files`` (any
    case, surrounding spaces ignored); every other category is returned stripped and otherwise
    unchanged, and an empty one becomes ``uncategorized``.
    """
    text = (category or "").strip()
    if not text:
        return "uncategorized"
    return _CATEGORY_LABELS.get(text.lower(), text)
