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
from chaos_kitten.detection.signatures import (
    DOTNET_FRAME,
    NODE_FRAME,
    PHP_ERROR,
    Searcher,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

#: Strong, unambiguous stack-trace / debug-page signatures (label, matcher).
#: Every matcher is linear-time on hostile bodies: repeats are bounded, no
#: repeated class spans a newline, and frame signatures with a long variable
#: head are only evaluated around their rare tail (:class:`AnchoredPattern`).
_STRONG: Final[tuple[tuple[str, Searcher], ...]] = (
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Python traceback", re.compile(r"File \\?\"[^\"\n]{1,400}\", line \d{1,7}, in ")),
    (
        "Java stack trace",
        re.compile(r"\bat [\w.$]{1,300}\([\w.$]{1,200}\.java:\d{1,7}\)"),
    ),
    ("PHP error", PHP_ERROR),
    ("PHP stack trace", re.compile(r"Stack trace:(?:\s|\\n){0,20}#0 ")),
    ("Node.js stack trace", NODE_FRAME),
    (".NET stack trace", DOTNET_FRAME),
    ("Ruby stack trace", re.compile(r"\.rb:\d{1,7}:in `")),
    (
        "Go panic",
        re.compile(
            r"^panic: [^\n]{1,500}\n(?:[ \t]*\n){0,3}[ \t]*goroutine \d{1,7}",
            re.MULTILINE,
        ),
    ),
    ("Werkzeug debugger", re.compile(r"Werkzeug Debugger|werkzeug\.debug")),
)

#: The body is scanned up to this many characters from its head plus
#: :data:`_SCAN_TAIL` from its tail (error pages put the trace first; debug
#: pages sometimes repeat it at the end). Defence in depth on top of the
#: linear-time matchers.
_SCAN_HEAD: Final = 512 * 1024
_SCAN_TAIL: Final = 64 * 1024


def _scan_window(body: str) -> str:
    if len(body) <= _SCAN_HEAD + _SCAN_TAIL:
        return body
    return body[:_SCAN_HEAD] + "\n" + body[-_SCAN_TAIL:]


class VerboseErrorsCheck(PassiveCheck):
    id = "verbose_errors"
    name = "Verbose Errors / Stack Traces"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        response = exchange.response
        if response is None or not response.body:
            return []
        body = _scan_window(response.body)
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
                    owasp=[
                        "API8:2023 Security Misconfiguration",
                        "A05:2021 Security Misconfiguration",
                    ],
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
