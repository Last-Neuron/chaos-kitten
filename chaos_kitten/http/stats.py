"""Counters describing what the executor did (exposed as :class:`ExecutorStats`)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from chaos_kitten.models.http import ErrorKind, Exchange

#: Error kinds meaning "refused by policy, nothing sent".
BLOCKED_KINDS = frozenset(
    {ErrorKind.SCOPE_BLOCKED, ErrorKind.SAFETY_BLOCKED, ErrorKind.BUDGET_EXHAUSTED}
)


class ExecutorStats(BaseModel):
    """Snapshot of executor activity.

    * ``exchanges`` — calls to ``send``/``send_many``/``send_burst`` items;
    * ``sent`` — HTTP requests put on the wire (retries, redirect hops and
      authentication requests included; this is what ``max_requests`` limits);
    * ``blocked`` — exchanges refused by scope, safety or budget;
    * ``failed`` — exchanges that ended in a transport/protocol/invalid-request
      error or rate limiting;
    * ``by_status`` / ``by_error_kind`` — final outcome per exchange.
    """

    model_config = ConfigDict(extra="forbid")

    exchanges: int = 0
    sent: int = 0
    blocked: int = 0
    failed: int = 0
    dry_run: int = 0
    retries: int = 0
    auth_requests: int = 0
    auth_failures: int = 0
    by_status: dict[int, int] = Field(default_factory=dict)
    by_error_kind: dict[str, int] = Field(default_factory=dict)


class StatsRecorder:
    """Mutable accumulator behind :attr:`HttpExecutor.stats`."""

    def __init__(self) -> None:
        self._stats = ExecutorStats()

    @property
    def raw(self) -> ExecutorStats:
        return self._stats

    def snapshot(self) -> ExecutorStats:
        return self._stats.model_copy(deep=True)

    def record(self, exchange: Exchange) -> None:
        s = self._stats
        s.exchanges += 1
        kind = exchange.error_kind
        s.by_error_kind[kind.value] = s.by_error_kind.get(kind.value, 0) + 1
        if exchange.response is not None:
            code = exchange.response.status
            s.by_status[code] = s.by_status.get(code, 0) + 1
        if kind in BLOCKED_KINDS:
            s.blocked += 1
        elif kind == ErrorKind.DRY_RUN:
            s.dry_run += 1
        elif kind != ErrorKind.NONE:
            s.failed += 1


__all__ = ["BLOCKED_KINDS", "ExecutorStats", "StatsRecorder"]
