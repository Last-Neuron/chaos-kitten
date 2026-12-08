"""HTTP execution layer — the single choke point for all traffic to the target.

Every request Chaos Kitten makes goes through :class:`HttpExecutor`, which
enforces scope (:class:`ScopePolicy`), safety (:class:`SafetyPolicy`), rate
limits and concurrency (:class:`RateLimiter`), retries (:class:`RetryPolicy`),
authentication (:class:`AuthManager`), redaction (:class:`Redactor`) and
auditing (:class:`AuditSink`).

Quick start::

    from chaos_kitten.http import HttpExecutor, JsonlAuditSink
    from chaos_kitten.models import RequestSpec

    async with HttpExecutor(config, audit=JsonlAuditSink("audit.jsonl")) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/health"))
        if exchange.ok:
            print(exchange.response.status)
"""

from chaos_kitten.http.audit import (
    AuditEntry,
    AuditSink,
    JsonlAuditSink,
    MemoryAuditSink,
)
from chaos_kitten.http.auth import AuthManager, AuthRequest, AuthResponse, Credentials
from chaos_kitten.http.executor import (
    MAX_BURST,
    RAW_PATH_PARAMS_TAG,
    HttpExecutor,
    Interceptor,
)
from chaos_kitten.http.ratelimit import HostLimiter, RateLimiter, TokenBucket
from chaos_kitten.http.redaction import (
    REDACTED,
    Redactor,
    config_secrets,
    is_sensitive_header,
    is_sensitive_key,
)
from chaos_kitten.http.retry import RetryDecision, RetryPolicy, parse_retry_after
from chaos_kitten.http.safety import SafetyDecision, SafetyPolicy
from chaos_kitten.http.scope import (
    ScopeDecision,
    ScopePolicy,
    is_metadata_host,
    same_origin,
)
from chaos_kitten.http.stats import ExecutorStats

__all__ = [
    "MAX_BURST",
    "RAW_PATH_PARAMS_TAG",
    "REDACTED",
    "AuditEntry",
    "AuditSink",
    "AuthManager",
    "AuthRequest",
    "AuthResponse",
    "Credentials",
    "ExecutorStats",
    "HostLimiter",
    "HttpExecutor",
    "Interceptor",
    "JsonlAuditSink",
    "MemoryAuditSink",
    "RateLimiter",
    "Redactor",
    "RetryDecision",
    "RetryPolicy",
    "SafetyDecision",
    "SafetyPolicy",
    "ScopeDecision",
    "ScopePolicy",
    "TokenBucket",
    "config_secrets",
    "is_metadata_host",
    "is_sensitive_header",
    "is_sensitive_key",
    "parse_retry_after",
    "same_origin",
]
