"""Audit trail of every request the scanner made (or refused to make).

The executor emits one :class:`AuditEntry` per exchange — including blocked,
budget-exhausted and dry-run ones — and one per authentication request.
Entries are built from already-redacted records, carry no bodies, and are
safe to persist.

Sinks implement the :class:`AuditSink` protocol:

* :class:`JsonlAuditSink` — one JSON object per line, file created ``0600``,
  writes offloaded to a thread so the event loop never blocks.
* :class:`MemoryAuditSink` — a bounded in-memory buffer (tests, live
  dashboard view).

``aclose()`` flushes and releases resources; a sink must accept further
records afterwards (re-opening as needed), because an executor may be
re-entered.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from chaos_kitten.models.http import Exchange


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditEntry(BaseModel):
    """One line of the audit log (no bodies; URL and error already redacted)."""

    model_config = ConfigDict(extra="forbid")

    seq: int
    ts: datetime = Field(default_factory=_utcnow)
    kind: Literal["request", "auth"] = "request"
    scan_id: str | None = None
    exchange_id: str | None = None
    identity: str | None = None
    method: str
    url: str
    status: int | None = None
    error_kind: str = "none"
    error: str | None = None
    attempts: int = 0
    wall_ms: float = 0.0
    elapsed_ms: float | None = None
    request_bytes: int = 0
    response_bytes: int | None = None
    truncated: bool = False
    redirects: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)

    @classmethod
    def from_exchange(
        cls, exchange: Exchange, *, seq: int, scan_id: str | None = None
    ) -> AuditEntry:
        """Summarise an (already redacted) exchange."""
        req = exchange.request
        resp = exchange.response
        return cls(
            seq=seq,
            ts=exchange.started_at,
            scan_id=scan_id,
            exchange_id=exchange.id,
            identity=exchange.spec.identity,
            method=req.method if req is not None else exchange.spec.method.upper(),
            url=req.url if req is not None else exchange.spec.path,
            status=resp.status if resp is not None else None,
            error_kind=exchange.error_kind.value,
            error=exchange.error,
            attempts=exchange.attempts,
            wall_ms=round(exchange.wall_ms, 3),
            elapsed_ms=round(resp.elapsed_ms, 3) if resp is not None else None,
            request_bytes=(
                len(req.body.encode("utf-8", "replace")) if req is not None else 0
            ),
            response_bytes=resp.body_size if resp is not None else None,
            truncated=resp.body_truncated if resp is not None else False,
            redirects=list(resp.redirect_chain) if resp is not None else [],
            tags=dict(exchange.spec.tags),
        )


@runtime_checkable
class AuditSink(Protocol):
    """Destination for audit entries."""

    async def record(self, entry: AuditEntry) -> None: ...

    async def aclose(self) -> None: ...


class MemoryAuditSink:
    """Keeps the last ``maxlen`` entries in memory."""

    def __init__(self, maxlen: int = 10_000) -> None:
        self._entries: deque[AuditEntry] = deque(maxlen=maxlen)
        self.closed_count = 0

    @property
    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    async def record(self, entry: AuditEntry) -> None:
        self._entries.append(entry)

    async def aclose(self) -> None:
        self.closed_count += 1


class JsonlAuditSink:
    """Appends entries as JSON lines to ``path`` (created with mode ``0600``)."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._fh: IO[str] | None = None
        self._lock = asyncio.Lock()

    def _open(self) -> IO[str]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8")

    def _write(self, line: str) -> None:
        if self._fh is None:
            self._fh = self._open()
        self._fh.write(line)
        self._fh.flush()

    def _close(self) -> None:
        fh, self._fh = self._fh, None
        if fh is not None:
            fh.close()

    async def record(self, entry: AuditEntry) -> None:
        line = (
            json.dumps(
                entry.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":")
            )
            + "\n"
        )
        async with self._lock:
            await asyncio.to_thread(self._write, line)

    async def aclose(self) -> None:
        async with self._lock:
            await asyncio.to_thread(self._close)

    async def __aenter__(self) -> JsonlAuditSink:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()


__all__ = ["AuditEntry", "AuditSink", "JsonlAuditSink", "MemoryAuditSink"]
