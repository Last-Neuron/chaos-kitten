"""Passive verbose-error / stack-trace check.

Flags responses that disclose a language stack trace or framework debug page.
Only *strong* signatures count (a full traceback, a framework exception with a
file/line) — a response that merely contains the word "error" is not flagged.
Attributed per-endpoint so each leaking route is reported once.
"""

from __future__ import annotations

import re
from typing import Final

from chaos_kitten.detection.base import CheckContext, PassiveCheck, make_finding
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

#: Strong, unambiguous stack-trace / debug-page signatures (label, pattern).
_STRONG: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Python traceback", re.compile(r"File \"[^\"]+\", line \d+, in ")),
    ("Java stack trace", re.compile(r"\bat [\w.$]+\([\w.$]+\.java:\d+\)")),
    ("PHP error", re.compile(r"(?:Fatal error|Parse error|Warning):.{0,80}? in .{0,120}?\.php on line \d+")),
    ("PHP stack trace", re.compile(r"Stack trace:\s*#0 ")),
    ("Node.js stack trace", re.compile(r"\n\s+at [\w.$<> ]+\([^)]*:\d+:\d+\)")),
    (".NET stack trace", re.compile(r"\bat [\w.<>]+\(.*?\) in .+?:line \d+")),
    ("Ruby stack trace", re.compile(r"\.rb:\d+:in `")),
    ("Go panic", re.compile(r"^panic: .+\n\s*goroutine \d+", re.MULTILINE)),
    ("Werkzeug debugger", re.compile(r"Werkzeug Debugger|werkzeug\.debug")),
)


class VerboseErrorsCheck(PassiveCheck):
    id = "verbose_errors"
    name = "Verbose Errors / Stack Traces"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.body:
            return []
        body = response.body
        for label, pattern in _STRONG:
            match = pattern.search(body)
            if match is None:
                continue
            return [
                make_finding(
                    rule_id="errors.stack_trace",
                    title="Stack trace disclosed in a response",
                    category="data-exposure",
                    severity=Severity.LOW,
                    confidence=Confidence.TENTATIVE,
                    description=(
                        f"The response discloses a {label}, which leaks source paths, library "
                        "versions and internal logic to an attacker. Disable debug output and return "
                        "a generic error to clients."
                    ),
                    evidence=Evidence(
                        summary=f"{label} in the response body.",
                        matched=[match.group(0)[:160]],
                        exchanges=[exchange],
                    ),
                    method=exchange.spec.method,
                    path=exchange.spec.path,
                    cwe=["CWE-209"],
                    owasp=["API8:2023 Security Misconfiguration", "A05:2021 Security Misconfiguration"],
                    remediation=(
                        "Disable debug mode in production, catch unhandled exceptions, and return a "
                        "generic error body; log the detail server-side only."
                    ),
                    references=[
                        "https://cwe.mitre.org/data/definitions/209.html",
                        "https://owasp.org/www-community/Improper_Error_Handling",
                    ],
                    tags=["errors", "disclosure"],
                )
            ]
        return []


__all__ = ["VerboseErrorsCheck"]
