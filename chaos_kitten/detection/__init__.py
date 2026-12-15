"""The detection engine: the checks that turn responses into findings.

This package is the heart of Chaos Kitten. It provides:

* the check contracts (:class:`~chaos_kitten.detection.base.CheckContext`,
  :class:`~chaos_kitten.detection.base.ActiveCheck`,
  :class:`~chaos_kitten.detection.base.PassiveCheck`);
* a registry (:func:`active_checks`, :func:`passive_checks`,
  :func:`get_active_check`, :func:`check_scope`, :func:`is_phase_check`,
  :data:`PHASE_CHECK_IDS`) mapping a profile's ``check`` id to an implementation;
* every active check (SQLi, XSS, path traversal, command injection, SSTI, NoSQL,
  XXE, open redirect, SSRF, prompt injection / system-prompt leakage on LLM and
  agent endpoints, the ``generic`` matcher engine, and the endpoint-level
  auth/BOLA/mass-assignment/CORS/HTTP-methods/rate-limit/JWT checks, and
  ``mcp.auth-missing`` for MCP endpoints);
* every passive check (security headers, verbose errors, secrets, sensitive data,
  server banners, insecure cookies, MCP tool poisoning and dangerous MCP tools).

Design principles (see PLAN.md): high true-positive rate with very low false
positives. Every active check is **baseline-aware** (a signal that is also
present in the benign baseline is never a finding) and prefers confirmation
(differentials, canaries, computed markers) over heuristics. A status code alone
is never, by itself, above ``info``. Attacker-influenced responses are treated as
hostile input throughout: no ``eval``, bounded work, and secrets are redacted in
evidence.
"""

from __future__ import annotations

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    PassiveCheck,
    make_finding,
)
from chaos_kitten.detection.registry import (
    PHASE_CHECK_IDS,
    active_checks,
    check_scope,
    get_active_check,
    is_phase_check,
    passive_checks,
)

__all__ = [
    "PHASE_CHECK_IDS",
    "ActiveCheck",
    "CheckContext",
    "PassiveCheck",
    "active_checks",
    "check_scope",
    "get_active_check",
    "is_phase_check",
    "make_finding",
    "passive_checks",
]
