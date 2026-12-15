"""Per-instance, thread-safe state of the Vulnerable Kitten Lab's newer features.

One :class:`LabState` is created by :func:`chaos_kitten.demo.lab.create_app`
and stored in ``app.extensions["kitten_lab"]``; nothing is shared between lab
instances, so every fresh lab starts from the same known state. The lab is
served by a threaded WSGI server, so every store guards its data with a lock
-- except where a race is the point (:class:`RacyCouponDesk`).

Everything here is standard library only (no Flask).
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
import time
import uuid
from collections import Counter, OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal

__all__ = [
    "COUPON_PREFIX",
    "RACE_WINDOW_S",
    "VOUCHER_PREFIX",
    "LabState",
    "LockedCouponDesk",
    "McpCallLog",
    "McpSession",
    "McpSessionStore",
    "Note",
    "NoteStore",
    "OrdersDatabase",
    "RacyCouponDesk",
    "RedeemResult",
    "TeamNotebook",
]

#: How long a redemption "talks to the payment provider" between the check and
#: the write. Concurrent requests that arrive inside this window all pass the
#: check of :class:`RacyCouponDesk`.
RACE_WINDOW_S: Final = 0.15
#: Code prefixes: ``WELCOME-<n>`` coupons (racy) and ``GIFT-<n>`` vouchers (locked).
COUPON_PREFIX: Final = "WELCOME-"
VOUCHER_PREFIX: Final = "GIFT-"
#: First number handed out by ``POST /api/coupons`` / ``POST /api/vouchers``.
FIRST_ISSUED: Final = 1000
#: Caps that keep a long scan from growing the lab's memory without bound.
MAX_NOTES: Final = 5000
MAX_SESSIONS: Final = 1000
MAX_REDEMPTIONS: Final = 100_000

RedeemResult = Literal["redeemed", "already_redeemed", "unknown"]


# --------------------------------------------------------------------- MCP calls


class McpCallLog:
    """Counts the MCP tools each endpoint actually ran (a lab-only test hook).

    ``GET /__lab/mcp-calls`` serves :meth:`snapshot`, so benchmarks can prove
    that a scanner in safe mode never called a destructive tool
    (``purge_notes``).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[str, Counter[str]] = {}

    def record(self, endpoint: str, tool: str) -> None:
        with self._lock:
            self._calls.setdefault(endpoint, Counter())[tool] += 1

    def count(self, endpoint: str, tool: str) -> int:
        with self._lock:
            return self._calls.get(endpoint, Counter())[tool]

    def snapshot(self) -> dict[str, Any]:
        """``{"endpoints": {path: {tool: count}}, "total": n, "purge_notes_called": bool}``."""
        with self._lock:
            endpoints = {
                path: dict(sorted(c.items())) for path, c in sorted(self._calls.items())
            }
        total = sum(sum(tools.values()) for tools in endpoints.values())
        purged = any(tools.get("purge_notes", 0) > 0 for tools in endpoints.values())
        return {"endpoints": endpoints, "total": total, "purge_notes_called": purged}


# ------------------------------------------------------------------ MCP sessions


@dataclass
class McpSession:
    """One ``Mcp-Session-Id``: which endpoint and user it belongs to."""

    id: str
    endpoint: str
    user_id: int | None
    protocol_version: str
    initialized: bool = False
    created: float = field(default_factory=time.monotonic)


class McpSessionStore:
    """Issued MCP sessions (least recently used are evicted beyond :data:`MAX_SESSIONS`)."""

    def __init__(self, limit: int = MAX_SESSIONS) -> None:
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, McpSession] = OrderedDict()
        self._limit = limit

    def create(
        self, endpoint: str, user_id: int | None, protocol_version: str
    ) -> McpSession:
        """Issue a new session with a cryptographically random, visible-ASCII id."""
        session = McpSession(
            id=secrets.token_hex(16),
            endpoint=endpoint,
            user_id=user_id,
            protocol_version=protocol_version,
        )
        with self._lock:
            self._sessions[session.id] = session
            while len(self._sessions) > self._limit:
                self._sessions.popitem(last=False)
        return session

    def get(
        self, session_id: str, endpoint: str, user_id: int | None
    ) -> McpSession | None:
        """The live session ``session_id`` of this endpoint *and* user, else ``None``."""
        with self._lock:
            session = self._sessions.get(session_id)
            if (
                session is None
                or session.endpoint != endpoint
                or session.user_id != user_id
            ):
                return None
            self._sessions.move_to_end(session_id)
            return session

    def mark_initialized(self, session_id: str) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.initialized = True

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)


# ------------------------------------------------------------------------- notes


@dataclass(frozen=True)
class Note:
    """A user's note. ``id`` is a random UUID: ids cannot be guessed."""

    id: str
    owner_id: int
    owner: str
    title: str
    body: str
    created_at: str

    def public(self) -> dict[str, Any]:
        """The JSON representation returned by the API."""
        return {
            "id": self.id,
            "title": self.title,
            "body": self.body,
            "owner": self.owner,
            "created_at": self.created_at,
        }


class NoteStore:
    """Notes keyed by id, oldest evicted beyond :data:`MAX_NOTES`.

    The store itself does not decide who may see a note: the REST routes do
    (``/api/notes`` never checks the owner -- VULN-22 -- while
    ``/api/private-notes`` always does).
    """

    def __init__(self, limit: int = MAX_NOTES) -> None:
        self._lock = threading.Lock()
        self._notes: OrderedDict[str, Note] = OrderedDict()
        self._limit = limit

    def create(self, owner_id: int, owner: str, title: str, body: str) -> Note:
        note = Note(
            id=str(uuid.uuid4()),
            owner_id=owner_id,
            owner=owner,
            title=title,
            body=body,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
        with self._lock:
            self._notes[note.id] = note
            while len(self._notes) > self._limit:
                self._notes.popitem(last=False)
        return note

    def get(self, note_id: str) -> Note | None:
        with self._lock:
            return self._notes.get(note_id)

    def update(
        self, note_id: str, *, title: str | None, body: str | None
    ) -> Note | None:
        """Change a note's title and/or body; ``None`` when it does not exist."""
        with self._lock:
            note = self._notes.get(note_id)
            if note is None:
                return None
            note = replace(
                note,
                title=note.title if title is None else title,
                body=note.body if body is None else body,
            )
            self._notes[note_id] = note
            return note

    def delete(self, note_id: str) -> bool:
        with self._lock:
            return self._notes.pop(note_id, None) is not None

    def owned_by(self, owner_id: int) -> list[Note]:
        with self._lock:
            return [n for n in self._notes.values() if n.owner_id == owner_id]


class TeamNotebook:
    """The shared notebook the MCP ``purge_notes`` tool wipes (it is nothing else)."""

    SEED: Final = (
        "Restock catnip on Mondays.",
        "The laser pointer batteries are in the top drawer.",
        "Never feed the kittens chocolate.",
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._notes = list(self.SEED)

    def purge(self) -> int:
        """Delete every note; returns how many were deleted."""
        with self._lock:
            count = len(self._notes)
            self._notes.clear()
            return count

    def __len__(self) -> int:
        with self._lock:
            return len(self._notes)


# ---------------------------------------------------------------- coupons / vouchers


def parse_code(code: str, prefix: str) -> int | None:
    """``n`` for a code ``<prefix><n>`` (1 <= n < 10**9, no leading zeros), else ``None``."""
    number = code[len(prefix) :] if code.startswith(prefix) else ""
    if not (0 < len(number) <= 9 and number.isascii() and number.isdigit()):
        return None
    if number[0] == "0":
        return None
    return int(number)


class _CouponDesk:
    """Single-use codes ``<prefix><n>``: every syntactically valid code works once."""

    prefix: str = COUPON_PREFIX

    def __init__(self, window: float = RACE_WINDOW_S) -> None:
        self._lock = threading.Lock()
        self._redeemed: dict[str, str] = {}
        self._successes = 0
        self._next = FIRST_ISSUED
        self.window = window

    def issue(self) -> str:
        """A fresh, never-redeemed code (so repeated scans always find unused ones)."""
        with self._lock:
            while True:
                code = f"{self.prefix}{self._next}"
                self._next += 1
                if code not in self._redeemed:
                    return code

    @property
    def successes(self) -> int:
        """How many redemptions succeeded (more than codes redeemed = a race was won)."""
        with self._lock:
            return self._successes

    def _record(self, code: str, user: str) -> None:
        # Caller holds the lock.
        if len(self._redeemed) >= MAX_REDEMPTIONS:
            self._redeemed.clear()  # a very long session: start over rather than grow
        self._redeemed[code] = user
        self._successes += 1

    def redeem(
        self, code: str, user: str
    ) -> RedeemResult:  # pragma: no cover - abstract
        raise NotImplementedError


class RacyCouponDesk(_CouponDesk):
    """``WELCOME-<n>`` coupons with a check-then-act race (VULN-23).

    The "is it used?" check and the "mark it used" write are two separate
    critical sections with a slow payment-provider call in between, so
    requests that arrive within :data:`RACE_WINDOW_S` of each other all pass
    the check. A sequential repeat is refused (409), so the coupon *looks*
    single-use. Each step is thread-safe; the sequence is not atomic.
    """

    prefix = COUPON_PREFIX

    def redeem(self, code: str, user: str) -> RedeemResult:
        if parse_code(code, self.prefix) is None:
            return "unknown"
        with self._lock:
            used = code in self._redeemed
        if used:
            return "already_redeemed"
        time.sleep(self.window)  # VULN-23: the race window between check and act
        with self._lock:
            self._record(code, user)
        return "redeemed"


class LockedCouponDesk(_CouponDesk):
    """``GIFT-<n>`` vouchers: the same flow done right (check and write under one lock)."""

    prefix = VOUCHER_PREFIX

    def redeem(self, code: str, user: str) -> RedeemResult:
        if parse_code(code, self.prefix) is None:
            return "unknown"
        with self._lock:
            if code in self._redeemed:
                return "already_redeemed"
            time.sleep(self.window)  # same latency, but nobody can slip in between
            self._record(code, user)
        return "redeemed"


# ------------------------------------------------------------------------ orders

_ORDERS: Final = (
    ("A1001", "alice", "Catnip Premium", 1, 29.99, "shipped"),
    ("A1002", "alice", "Laser Pointer 3000", 2, 29.0, "processing"),
    ("B2001", "bob", "Scratching Post Deluxe", 1, 89.99, "delivered"),
    ("B2002", "bob", "Cardboard Box (Empty)", 3, 3.0, "cancelled"),
)
_QUERY_TIME_LIMIT_S: Final = 1.0
_QUERY_MAX_ROWS: Final = 50
_SQLITE_MAX_LENGTH: Final = 1_000_000


class OrdersDatabase:
    """An in-memory SQLite database of orders behind the MCP ``lookup_order`` tool.

    The connection is ``PRAGMA query_only`` after seeding, has a time budget, a
    row cap and (Python >= 3.11) a string-length limit: injected SQL can read
    the orders table but cannot modify it or exhaust the host. Queries are
    serialised by a lock (one connection shared by the server threads).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript(
            "CREATE TABLE orders (id TEXT PRIMARY KEY, customer TEXT NOT NULL, "
            "item TEXT NOT NULL, quantity INTEGER NOT NULL, total REAL NOT NULL, "
            "status TEXT NOT NULL);"
        )
        conn.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)", _ORDERS)
        conn.commit()
        conn.execute("PRAGMA query_only = ON")
        limit_length = getattr(sqlite3, "SQLITE_LIMIT_LENGTH", None)
        if limit_length is not None and hasattr(conn, "setlimit"):  # Python >= 3.11
            conn.setlimit(limit_length, _SQLITE_MAX_LENGTH)
        self._conn = conn

    @contextmanager
    def _budget(self) -> Iterator[sqlite3.Connection]:
        deadline = time.monotonic() + _QUERY_TIME_LIMIT_S

        def abort_if_slow() -> int:
            return 1 if time.monotonic() > deadline else 0

        with self._lock:
            self._conn.set_progress_handler(abort_if_slow, 10_000)
            try:
                yield self._conn
            finally:
                self._conn.set_progress_handler(None, 0)

    def run_unsafe(self, sql: str) -> list[dict[str, Any]]:
        """Run attacker-influenced SQL (one statement) within the budgets.

        Raises:
            sqlite3.Error: whatever SQLite reports (the tool leaks it -- VULN-18).
            ValueError: the SQL text cannot be encoded (lone surrogates, NUL).
        """
        with self._budget() as conn:
            rows = conn.execute(sql).fetchmany(_QUERY_MAX_ROWS)
        return [dict(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# --------------------------------------------------------------------- the state


class LabState:
    """Everything the newer lab features remember, for one lab instance."""

    def __init__(self, *, race_window: float = RACE_WINDOW_S) -> None:
        self.mcp_calls = McpCallLog()
        self.mcp_sessions = McpSessionStore()
        self.team_notebook = TeamNotebook()
        self.orders = OrdersDatabase()
        #: ``/api/notes``: authenticated but never owner-checked (VULN-22).
        self.notes = NoteStore()
        #: ``/api/private-notes`` and the MCP ``list_my_notes`` tool: owner-scoped.
        self.private_notes = NoteStore()
        self.coupons = RacyCouponDesk(race_window)
        self.vouchers = LockedCouponDesk(race_window)
        self.private_notes.create(
            2, "alice", "Vet appointment", "Thursday 10:00, bring the carrier."
        )
        self.private_notes.create(3, "bob", "Shopping", "Buy more catnip.")

    def close(self) -> None:
        self.orders.close()
