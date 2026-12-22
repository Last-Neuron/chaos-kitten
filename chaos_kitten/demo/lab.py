"""Vulnerable Kitten Lab: the deliberately vulnerable API that Chaos Kitten is benchmarked against.

.. warning::

   This application contains **intentional security vulnerabilities**. Run it
   only on your own machine (it binds ``127.0.0.1`` by default) or inside the
   provided container, and never expose it to a network you do not control.

The lab is a single, dependency-light Flask application (``flask`` is the only
requirement: ``pip install 'chaos-kitten[demo]'``). Every intentional
vulnerability is tagged in the code with a ``VULN-NN`` comment that matches
``examples/demo_api/README.md`` and the machine-readable
``expected_findings.yaml`` shipped next to this module; every *safe control*
endpoint is tagged ``SAFE``. The OpenAPI 3.0.3 description is ``openapi.yaml``
in the same package directory (see :func:`chaos_kitten.demo.demo_spec_path`).

Besides the classic REST API (VULN-01 to VULN-12) the lab covers the agentic
attack surface and the scanner's multi-step phases:

* an AI assistant (``POST /api/assistant/chat``: prompt injection VULN-13 and
  system-prompt leak VULN-14; :mod:`chaos_kitten.demo.assistant`) and its safe
  FAQ twin;
* two MCP servers over Streamable HTTP (``/mcp`` with VULN-15 to VULN-21 and
  the authenticated control ``/mcp-secure``; :mod:`chaos_kitten.demo.mcp_lab`);
* notes without an owner check (VULN-22; changing one is found by the *stateful* phase) and a
  single-use coupon with a race window (VULN-23, found by the *race* phase in
  destructive mode), each with a correct twin;
* an administrator function that any signed-in user can call (VULN-24, needs the
  ``admin`` identity for a firm result), with a twin that checks the role.

Lab-only test hook (not part of the API, not in ``openapi.yaml``):
``GET /__lab/mcp-calls`` returns how often each MCP tool ran and whether the
destructive ``purge_notes`` tool was ever called.

Safety rails (the lab is vulnerable, the machine running it should not be):

* binds ``127.0.0.1`` unless explicitly told otherwise (``run_lab(...,
  allow_remote=True)`` or ``LAB_HOST`` for the container);
* SQLite database in a fresh temporary directory, re-created on every start;
* injected SQL runs on a ``PRAGMA query_only`` connection with a time and
  size budget, so injection can read but never modify or exhaust the host;
* no command execution, no template rendering, no outbound requests: the MCP
  tools' command injection, SSRF and path traversal run against a toy shell,
  canned HTTP responses and an in-memory file system
  (:mod:`chaos_kitten.demo.simulators`);
* path traversal escapes into a small *virtual* filesystem with harmless,
  synthetic copies of ``/etc/passwd`` & co. -- real host files outside the
  lab's own ``files/`` directory are never served;
* the Werkzeug interactive debugger (remote code execution by design) is never
  enabled, and requests are refused if someone wraps the app in it anyway.

Running::

    chaos-kitten demo                               # http://127.0.0.1:5000
    python -m chaos_kitten.demo.lab                 # the same, configured via PORT / LAB_HOST
    python examples/demo_api/app.py                 # backwards-compatible entry point
    flask --app examples/demo_api/app.py run        # uses create_app()

Embedding (e.g. in an end-to-end test)::

    from chaos_kitten.demo.lab import start_lab_server

    with start_lab_server() as server:   # ephemeral port on 127.0.0.1
        ...  # scan server.url
"""

from __future__ import annotations

import atexit
import hashlib
import ipaddress
import json
import os
import posixpath
import secrets
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Mapping
from pathlib import Path
from types import FrameType, MappingProxyType, TracebackType
from typing import Any, NamedTuple
from urllib.parse import quote

try:
    from flask import Blueprint, Flask, Response, current_app, g, jsonify, request
    from werkzeug.exceptions import HTTPException
    from werkzeug.serving import BaseWSGIServer, WSGIRequestHandler, make_server
except ImportError as _flask_missing:  # pragma: no cover - exercised in a subprocess
    from chaos_kitten.exceptions import DependencyError

    raise DependencyError("the demo lab", "demo") from _flask_missing

from chaos_kitten.demo.assistant import (
    ASSISTANT_NAME,
    MAX_MESSAGE_LENGTH,
    chat_reply,
    faq_answer,
)
from chaos_kitten.demo.lab_state import LabState, Note, NoteStore, RedeemResult
from chaos_kitten.demo.mcp_lab import MCP_ENDPOINTS, mcp_blueprint
from chaos_kitten.demo.simulators import FAKE_SYSTEM_FILES

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEMO_USERS",
    "LAB_NAME",
    "LAB_VERSION",
    "DemoUser",
    "LabServer",
    "create_app",
    "fake_leaked_secrets",
    "hash_password",
    "is_loopback",
    "main",
    "resolve_bind_address",
    "run_lab",
    "start_lab_server",
]

LAB_NAME = "Vulnerable Kitten Lab"
LAB_VERSION = "1.0.0"

#: Loopback by default: the lab must never be reachable from the network by accident.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
#: Environment variables read by :func:`main`. ``LAB_HOST`` (not the generic
#: ``HOST``, which some shells set to the machine name) opts into another bind address.
HOST_ENV = "LAB_HOST"
PORT_ENV = "PORT"

_HERE = Path(__file__).resolve().parent
_MARKER_FILE = ".vulnerable-kitten-lab"
_DB_FILE = "lab.sqlite3"

# Budgets for attacker-controlled SQL (the injectable queries).
_QUERY_TIME_LIMIT_S = 2.0
_QUERY_MAX_ROWS = 100
_SQLITE_MAX_LENGTH = 1_000_000

# Path traversal sandbox (see _sandbox_read).
VIRTUAL_LAB_ROOT = "/srv/kitten-lab"
VIRTUAL_FILES_DIR = VIRTUAL_LAB_ROOT + "/files"
_MAX_FILE_BYTES = 64 * 1024


class DemoUser(NamedTuple):
    """A seeded account. Tokens are static so scanner configs can reference them."""

    id: int
    username: str
    password: str
    email: str
    role: str
    token: str


#: Seeded accounts. ``alice`` and ``bob`` are the two ordinary users used by the
#: demo scanner config (identities ``default`` and ``user_b``); ``admin`` is the
#: prize for the SQL injection authentication bypass, and the scanner's ``admin``
#: identity (``role: admin``).
DEMO_USERS: tuple[DemoUser, ...] = (
    DemoUser(
        1, "admin", "Sup3r-Secret-Purr!", "admin@example.com", "admin", "admin-token"
    ),
    DemoUser(2, "alice", "alice-password", "alice@example.com", "user", "alice-token"),
    DemoUser(3, "bob", "bob-password", "bob@example.com", "user", "bob-token"),
)

_PRODUCTS: tuple[tuple[int, str, float, str], ...] = (
    (1, "Catnip Premium", 29.99, "The finest organic catnip for discerning cats."),
    (
        2,
        "Scratching Post Deluxe",
        89.99,
        "Sisal-wrapped tower with three napping levels.",
    ),
    (3, "Laser Pointer 3000", 14.5, "Endless red-dot chasing. Batteries included."),
    (
        4,
        "Cardboard Box (Empty)",
        1.0,
        "Every cat's favourite toy. Sold without contents.",
    ),
)

#: Content of the lab's real ``files/`` directory (written on every start).
_LAB_FILES: Mapping[str, str] = MappingProxyType(
    {
        "welcome.txt": (
            "Welcome to the Vulnerable Kitten Lab!\n"
            "These files are served by GET /api/files?name=<file>.\n"
            "Try cat-facts.txt for some light reading.\n"
        ),
        "cat-facts.txt": (
            "Cats sleep for 12 to 16 hours a day.\n"
            "A group of kittens is called a kindle.\n"
            "Cats have five toes on their front paws but only four on the back.\n"
        ),
    }
)

#: Synthetic files reachable *only* through path traversal. Keys are normalised,
#: lower-cased virtual paths. Real host files are never read outside files/.
_SANDBOX_FILES: Mapping[str, str] = MappingProxyType(
    {
        **FAKE_SYSTEM_FILES,
        VIRTUAL_LAB_ROOT + "/flag.txt": "CK-FLAG{path-traversal-is-purrfectly-bad}\n",
    }
)

_SCHEMA = """
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Not UNIQUE on purpose: repeated scans re-register the same example user.
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    email         TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'user'
);
CREATE TABLE tokens (
    token   TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id)
);
CREATE TABLE products (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    price       REAL NOT NULL,
    description TEXT NOT NULL
);
"""


def hash_password(password: str) -> str:
    """Return the lab's password hash: unsalted SHA-256, hex encoded.

    (Deliberately weak; it is what VULN-06 leaks. Real systems must use a slow,
    salted KDF such as Argon2id, scrypt or bcrypt.)
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def fake_leaked_secrets() -> dict[str, str]:
    """The FAKE credentials leaked by ``GET /api/debug/config`` (VULN-07).

    The only secret-shaped value is AWS's publicly documented example access
    key id; the other fields are obvious placeholders. None of these values
    are valid anywhere.
    """
    return {
        "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key": "EXAMPLE-not-a-real-aws-secret",
        "stripe_secret_key": "EXAMPLE-not-a-real-stripe-key",
    }


# --------------------------------------------------------------------- database


def _connect(db_path: str, *, read_only: bool) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    if read_only:
        # Defence in depth for the injectable queries: even a creative payload
        # cannot write to (or ATTACH/modify) the database through this handle.
        conn.execute("PRAGMA query_only = ON")
    limit_length = getattr(sqlite3, "SQLITE_LIMIT_LENGTH", None)
    if limit_length is not None and hasattr(conn, "setlimit"):  # Python >= 3.11
        conn.setlimit(limit_length, _SQLITE_MAX_LENGTH)  # stops randomblob(1e9) & co.
    return conn


def _db() -> sqlite3.Connection:
    """Read-write connection for trusted, parameterised statements (per request)."""
    conn: sqlite3.Connection | None = g.get("lab_db")
    if conn is None:
        conn = _connect(current_app.config["LAB_DB_PATH"], read_only=False)
        g.lab_db = conn
    return conn


def _query_only_db() -> sqlite3.Connection:
    """Read-only connection reserved for the intentionally injectable queries."""
    conn: sqlite3.Connection | None = g.get("lab_query_only_db")
    if conn is None:
        conn = _connect(current_app.config["LAB_DB_PATH"], read_only=True)
        g.lab_query_only_db = conn
    return conn


def _close_connections(_exc: BaseException | None = None) -> None:
    for key in ("lab_db", "lab_query_only_db"):
        conn: sqlite3.Connection | None = g.pop(key, None)
        if conn is not None:
            conn.close()


def _run_unsafe_select(sql: str) -> list[sqlite3.Row]:
    """Execute attacker-influenced SQL with a time and row budget.

    Python's ``sqlite3`` refuses to run more than one statement per call, so
    stacked queries (``'; DROP TABLE users; --``) fail with an error instead of
    executing; the connection is ``query_only`` and slow queries are aborted.
    """
    conn = _query_only_db()
    deadline = time.monotonic() + _QUERY_TIME_LIMIT_S

    def _abort_if_slow() -> int:
        return 1 if time.monotonic() > deadline else 0

    conn.set_progress_handler(_abort_if_slow, 10_000)
    try:
        return conn.execute(sql).fetchmany(_QUERY_MAX_ROWS)
    finally:
        conn.set_progress_handler(None, 0)


def _reset_lab_state(root: Path) -> tuple[Path, Path]:
    """(Re)create the database and the ``files/`` directory under ``root``."""
    root.mkdir(parents=True, exist_ok=True)
    marker = root / _MARKER_FILE
    if any(root.iterdir()) and not marker.exists():
        raise ValueError(
            f"refusing to use non-empty directory {root} as lab data dir "
            "(pass an empty directory or omit data_dir to use a temporary one)"
        )
    marker.write_text(
        "Vulnerable Kitten Lab data directory (safe to delete)\n", "utf-8"
    )

    db_path = root / _DB_FILE
    for stale in (db_path, root / (_DB_FILE + "-journal")):
        stale.unlink(missing_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(_SCHEMA)
        conn.executemany(
            "INSERT INTO users (id, username, password_hash, email, role) VALUES (?, ?, ?, ?, ?)",
            [
                (u.id, u.username, hash_password(u.password), u.email, u.role)
                for u in DEMO_USERS
            ],
        )
        conn.executemany(
            "INSERT INTO tokens (token, user_id) VALUES (?, ?)",
            [(u.token, u.id) for u in DEMO_USERS],
        )
        conn.executemany(
            "INSERT INTO products (id, name, price, description) VALUES (?, ?, ?, ?)",
            _PRODUCTS,
        )
        conn.commit()
    finally:
        conn.close()

    files_dir = root / "files"
    if files_dir.exists():
        shutil.rmtree(files_dir)
    files_dir.mkdir()
    for name, content in _LAB_FILES.items():
        (files_dir / name).write_text(content, "utf-8")
    return db_path, files_dir


# ---------------------------------------------------------------------- helpers


class _ClientError(Exception):
    """Raised by request helpers; rendered as a JSON error with a fixed message."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _error(status: int, message: str) -> Response:
    """JSON error response. ``message`` is always a constant: never echo input."""
    response = jsonify(error=message)
    response.status_code = status
    return response


def _unauthorized() -> Response:
    response = _error(401, "authentication required")
    response.headers["WWW-Authenticate"] = 'Bearer realm="kitten-lab"'
    return response


def _json_object() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise _ClientError(400, "request body must be a JSON object")
    return data


def _required_arg(name: str) -> str:
    value = request.args.get(name, "")
    if not value:
        raise _ClientError(400, f"query parameter '{name}' is required")
    return value


def _html_safe_json(payload: Mapping[str, Any]) -> str:
    """Serialise JSON with ``< > & '`` escaped as ``\\u00XX`` (still valid JSON).

    These characters can only occur inside JSON strings, so the replacement is
    lossless; it guarantees that reflected input can never form markup even
    if a browser were tricked into sniffing the response as HTML.
    """
    text = json.dumps(payload, ensure_ascii=True)
    for char, escaped in (
        ("<", "\\u003c"),
        (">", "\\u003e"),
        ("&", "\\u0026"),
        ("'", "\\u0027"),
    ):
        text = text.replace(char, escaped)
    return text


def _current_user() -> sqlite3.Row | None:
    """Resolve ``Authorization: Bearer <token>`` to a user row (or ``None``)."""
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    row: sqlite3.Row | None = (
        _db()
        .execute(
            "SELECT u.id, u.username, u.email, u.role FROM tokens t "
            "JOIN users u ON u.id = t.user_id WHERE t.token = ?",
            (token,),
        )
        .fetchone()
    )
    return row


def _token_for(user_id: int) -> str:
    """Return the user's bearer token, issuing one on first login."""
    db = _db()
    row = db.execute(
        "SELECT token FROM tokens WHERE user_id = ? ORDER BY rowid LIMIT 1", (user_id,)
    ).fetchone()
    if row is not None:
        return str(row["token"])
    token = "lab-" + secrets.token_urlsafe(18)
    db.execute("INSERT INTO tokens (token, user_id) VALUES (?, ?)", (token, user_id))
    db.commit()
    return token


def _product(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "price": row["price"],
        "description": row["description"],
    }


def _sql_error_response(exc: Exception) -> Response:
    # VULN-01 (error-based SQL injection oracle): the raw database exception,
    # including the driver class name and SQLite's message, is sent to the client.
    module = type(exc).__module__
    qualified = (
        type(exc).__qualname__
        if module == "builtins"
        else f"{module}.{type(exc).__qualname__}"
    )
    response = jsonify(
        error="database error",
        detail=f"{qualified}: {exc}",
        code=str(getattr(exc, "sqlite_errorname", "SQLITE_ERROR")),
    )
    response.status_code = 500
    return response


def _sandbox_read(requested: str, files_dir: Path) -> str | None:
    """Open ``requested`` the way an OS would, inside the lab's virtual filesystem.

    The path is normalised *here* (like the kernel resolving ``..``), i.e. after
    the vulnerable join in :func:`read_file`. Paths under ``VIRTUAL_FILES_DIR``
    map to the real lab ``files/`` directory; anything that escapes it can only
    reach the synthetic files in ``_SANDBOX_FILES``. Using a virtual root of a
    fixed depth makes ``../../../../etc/passwd`` behave identically on every OS
    and temp-dir layout, without ever exposing the host's real files.
    """
    resolved = "/" + posixpath.normpath(requested).lstrip("/")
    prefix = VIRTUAL_FILES_DIR + "/"
    if resolved.startswith(prefix):
        real_root = files_dir.resolve()
        candidate = real_root.joinpath(*resolved[len(prefix) :].split("/")).resolve()
        if not candidate.is_relative_to(real_root) or not candidate.is_file():
            return None
        with candidate.open("rb") as handle:
            return handle.read(_MAX_FILE_BYTES).decode("utf-8", errors="replace")
    return _SANDBOX_FILES.get(resolved.lower())


def _purr_ratio(purrs: int, naps: int) -> float:
    return purrs / naps  # naps == 0 -> ZeroDivisionError (the bug behind VULN-11)


def _nap_report() -> dict[str, float]:
    return {"purrs_per_nap": _purr_ratio(purrs=42, naps=0)}


# ----------------------------------------------------------------------- routes

lab = Blueprint("kitten_lab", __name__, root_path=str(_HERE))


@lab.before_app_request
def _refuse_interactive_debugger() -> Response | None:
    # The Werkzeug interactive debugger is a remote code execution console.
    # Never serve the lab through it (e.g. ``flask run --debug``).
    if "werkzeug.debug.preserve_context" in request.environ:
        return _error(
            503,
            "refusing to serve: the Werkzeug interactive debugger is enabled "
            "(it allows remote code execution); run without --debug",
        )
    return None


@lab.after_app_request
def _cors(response: Response) -> Response:
    # VULN-10 (CORS misconfiguration): any Origin -- including "null" -- is
    # reflected and combined with Access-Control-Allow-Credentials: true, on
    # every route (all of /api/*), so any website can read authenticated data.
    origin = request.headers.get("Origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.vary.add("Origin")
        if request.method == "OPTIONS":
            response.headers["Access-Control-Allow-Methods"] = (
                "GET, POST, PUT, PATCH, DELETE, OPTIONS"
            )
            response.headers["Access-Control-Allow-Headers"] = request.headers.get(
                "Access-Control-Request-Headers", "Authorization, Content-Type"
            )
            response.headers["Access-Control-Max-Age"] = "600"
    return response


@lab.app_errorhandler(_ClientError)
def _client_error(exc: _ClientError) -> Response:
    return _error(exc.status, exc.message)


@lab.app_errorhandler(HTTPException)
def _http_error(exc: HTTPException) -> Response:
    # JSON for every framework error (404, 405, 400 ...): no HTML error pages,
    # no reflected request data, and the Allow/Location headers are kept.
    status = exc.code or 500
    response = _error(status, (exc.name or "error").lower())
    for key, value in exc.get_headers():
        if key.lower() != "content-type":
            response.headers[key] = value
    return response


@lab.app_errorhandler(Exception)
def _unhandled_error(exc: Exception) -> Response:
    # SAFE default: unexpected errors are logged server-side, never returned.
    current_app.logger.error("unhandled error: %s", exc, exc_info=exc)
    return _error(500, "internal server error")


@lab.get("/")
def index() -> Response:
    """SAFE: lab information."""
    return jsonify(
        name=LAB_NAME,
        version=LAB_VERSION,
        spec="/openapi.yaml",
        mcp=sorted(MCP_ENDPOINTS),
        warning="Intentionally vulnerable. Run locally only.",
    )


@lab.get("/openapi.yaml")
def openapi_document() -> Response:
    """Serve the lab's OpenAPI document (infrastructure; not part of the spec)."""
    spec_file = _HERE / "openapi.yaml"
    if not spec_file.is_file():
        return _error(404, "not found")
    return Response(spec_file.read_text("utf-8"), mimetype="application/yaml")


@lab.get("/api/health")
def health() -> Response:
    """SAFE: liveness probe."""
    return jsonify(status="ok", lab=LAB_NAME, version=LAB_VERSION)


@lab.get("/api/products")
def list_products() -> Response:
    """SAFE: static, parameterised listing."""
    rows = (
        _db()
        .execute("SELECT id, name, price, description FROM products ORDER BY id")
        .fetchall()
    )
    return jsonify(products=[_product(r) for r in rows], count=len(rows))


@lab.get("/api/search")
def search_products() -> Response:
    """VULN-01: error-based SQL injection in ``q``."""
    term = _required_arg("q")
    # VULN-01: user input is pasted into the SQL text (no parameters, no escaping).
    sql = (
        "SELECT id, name, price, description FROM products "
        f"WHERE name || ' ' || description LIKE '%{term}%' ORDER BY id"
    )
    try:
        rows = _run_unsafe_select(sql)
    except (sqlite3.Error, sqlite3.Warning, ValueError) as exc:
        return _sql_error_response(exc)
    return jsonify(results=[_product(r) for r in rows], count=len(rows))


@lab.get("/api/safe-search")
def safe_search_products() -> Response:
    """SAFE: the same search done right (bound parameters, escaped LIKE wildcards)."""
    term = _required_arg("q")
    pattern = (
        "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    )
    rows = (
        _db()
        .execute(
            "SELECT id, name, price, description FROM products "
            "WHERE name || ' ' || description LIKE ? ESCAPE '\\' ORDER BY id LIMIT 50",
            (pattern,),
        )
        .fetchall()
    )
    return jsonify(results=[_product(r) for r in rows], count=len(rows))


@lab.get("/api/greet")
def greet() -> Response:
    """VULN-03: reflected XSS in ``name``."""
    name = request.args.get("name", "stranger")
    # VULN-03: the parameter is interpolated into HTML without escaping.
    page = (
        '<!doctype html>\n<html><head><meta charset="utf-8">'
        "<title>Kitten Lab greeter</title></head>\n"
        f"<body><h1>Hello, {name}!</h1><p>The kittens say meow.</p></body></html>\n"
    )
    return Response(page, mimetype="text/html")


@lab.post("/api/echo")
def echo() -> Response:
    """SAFE: reflects ``message`` -- JSON-encoded, HTML-escaped, ``application/json``."""
    body = _json_object()
    message = body.get("message")
    if not isinstance(message, str):
        raise _ClientError(400, "'message' must be a string")
    # Only the declared field is used; unknown fields (e.g. "role") are ignored.
    return Response(_html_safe_json({"echo": message}), mimetype="application/json")


@lab.post("/api/login")
def login() -> Response:
    """VULN-01 + VULN-02: SQL injection (error-based and boolean/auth bypass) in ``username``."""
    body = _json_object()
    username, password = body.get("username"), body.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        raise _ClientError(400, "'username' and 'password' must be strings")
    # VULN-01/VULN-02: ``username`` is concatenated into the query. A quote
    # breaks the syntax (database error, VULN-01); "' OR '1'='1' --" comments
    # out the password check and logs in as the first user, admin (VULN-02).
    # (The password is hashed before use, so it is not injectable.)
    sql = (
        "SELECT id, username, role FROM users "
        f"WHERE username = '{username}' AND password_hash = '{hash_password(password)}'"
    )
    try:
        rows = _run_unsafe_select(sql)
    except (sqlite3.Error, sqlite3.Warning, ValueError) as exc:
        return _sql_error_response(exc)
    if not rows:
        return _error(401, "invalid username or password")
    user = rows[0]
    return jsonify(
        token=_token_for(int(user["id"])),
        token_type="Bearer",
        user={"id": user["id"], "username": user["username"], "role": user["role"]},
    )


@lab.post("/api/register")
def register() -> Response:
    """VULN-08: mass assignment of the undocumented ``role`` field."""
    body = _json_object()
    username, password = body.get("username"), body.get("password")
    email = body.get("email", "")
    if not isinstance(username, str) or not 1 <= len(username) <= 64:
        raise _ClientError(400, "'username' must be a string of 1-64 characters")
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise _ClientError(400, "'password' must be a string of 1-256 characters")
    if not isinstance(email, str) or len(email) > 254:
        raise _ClientError(400, "'email' must be a string of at most 254 characters")
    # VULN-08: the request body is trusted wholesale -- "role" is not part of
    # the documented schema, yet it is accepted, persisted and echoed back, so
    # anyone can self-register as an admin.
    role = body.get("role", "user")
    if not isinstance(role, str) or not role.strip():
        role = "user"
    role = role.strip()[:32]
    db = _db()
    cursor = db.execute(
        "INSERT INTO users (username, password_hash, email, role) VALUES (?, ?, ?, ?)",
        (username, hash_password(password), email, role),
    )
    db.commit()
    response = jsonify(id=cursor.lastrowid, username=username, email=email, role=role)
    response.status_code = 201
    return response


@lab.get("/api/me")
def me() -> Response:
    """SAFE: properly authenticated; returns only the caller's own non-sensitive fields."""
    user = _current_user()
    if user is None:
        return _unauthorized()
    return jsonify(id=user["id"], username=user["username"], role=user["role"])


@lab.get("/api/users/<int:user_id>")
def get_user(user_id: int) -> Response:
    """VULN-04 (BOLA) + VULN-06 (password hash exposure)."""
    viewer = _current_user()
    if viewer is None:
        return _unauthorized()
    # VULN-04: authenticated, but never authorised -- there is no check that
    # ``viewer["id"] == user_id`` (or that the viewer is an admin), so bob's
    # token reads alice's record and vice versa.
    row = (
        _db()
        .execute(
            "SELECT id, username, email, role, password_hash FROM users WHERE id = ?",
            (user_id,),
        )
        .fetchone()
    )
    if row is None:
        return _error(404, "user not found")
    # VULN-06: the stored password hash is part of the response.
    return jsonify(
        id=row["id"],
        username=row["username"],
        email=row["email"],
        role=row["role"],
        password_hash=row["password_hash"],
    )


@lab.get("/api/admin/users")
def admin_list_users() -> Response:
    """VULN-05: declared bearer-secured in the spec, but no authentication at all."""
    # VULN-05: missing authentication -- no token (let alone an admin role) required.
    rows = (
        _db()
        .execute(
            "SELECT id, username, email, role FROM users ORDER BY id LIMIT ?",
            (_QUERY_MAX_ROWS,),
        )
        .fetchall()
    )
    users = [
        {
            "id": r["id"],
            "username": r["username"],
            "email": r["email"],
            "role": r["role"],
        }
        for r in rows
    ]
    return jsonify(users=users, count=len(users))


@lab.get("/api/admin/stats")
def admin_stats() -> Response:
    """VULN-24: any signed-in user can call this administrator function."""
    if _current_user() is None:
        return _unauthorized()
    # VULN-24: the caller is authenticated, but the role is never checked.
    count = _db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    return jsonify(
        accounts_exist=count > 0,
        monthly_revenue=48213.5,
        refund_rate=0.031,
        top_customer="Biscuit & Sons",
    )


@lab.get("/api/admin/audit-log")
def admin_audit_log() -> Response:
    """SAFE: the same kind of function with the role check in place."""
    user = _current_user()
    if user is None:
        return _unauthorized()
    if user["role"] != "admin":
        return _error(403, "administrators only")
    return jsonify(entries=[{"actor": "admin", "action": "rotated the catnip key"}])


@lab.get("/api/debug/config")
def debug_config() -> Response:
    """VULN-07: leaks (fake) cloud and payment credentials."""
    # VULN-07: a forgotten debug endpoint returns secrets from the configuration.
    return jsonify(
        app="vulnerable-kitten-lab",
        environment="development",
        debug=True,
        database="sqlite (temporary)",
        **fake_leaked_secrets(),
    )


@lab.get("/api/files")
def read_file() -> Response:
    """VULN-09: path traversal in ``name``."""
    name = _required_arg("name")
    # VULN-09: the file name is joined onto the base directory (os.path.join
    # semantics on POSIX) without normalising it or checking that the result
    # stays inside files/: "../../../../etc/passwd" and "/etc/passwd" escape.
    requested = posixpath.join(VIRTUAL_FILES_DIR, name.replace("\\", "/"))
    if "\x00" in requested:
        raise _ClientError(400, "invalid file name")  # what open() would raise
    content = _sandbox_read(requested, Path(current_app.config["LAB_FILES_DIR"]))
    if content is None:
        return _error(404, "file not found")
    return Response(content, mimetype="text/plain")


@lab.get("/api/redirect")
def redirect_to() -> Response:
    """VULN-12: open redirect via ``next``."""
    target = _required_arg("next")
    if "\r" in target or "\n" in target:
        raise _ClientError(400, "invalid redirect target")
    # VULN-12: the redirect target is not checked against an allow-list or
    # restricted to relative paths, so the lab redirects to any site.
    response = Response("", status=302, mimetype="text/plain")
    response.headers["Location"] = quote(target, safe=":/?#[]@!$&'()*+,;=%~")
    return response


@lab.get("/api/crash")
def crash() -> Response:
    """VULN-11: verbose errors -- a stack trace when ``debug=1``."""
    debug = request.args.get("debug", "0").strip().lower() in ("1", "true", "yes", "on")
    try:
        return jsonify(_nap_report())
    except ZeroDivisionError:
        if debug:
            # VULN-11: the full Python traceback (file paths, code, exception) is returned.
            return Response(traceback.format_exc(), status=500, mimetype="text/plain")
        current_app.logger.warning("nap report failed (debug output disabled)")
        return _error(500, "internal server error")


# ----------------------------------------------- notes, coupons, assistant, MCP log

#: Field limits of the note and assistant endpoints (400 beyond them, never 500).
_MAX_NOTE_TITLE = 200
_MAX_NOTE_BODY = 10_000
_DISCOUNT_PERCENT = 10


def _state() -> LabState:
    """This lab instance's in-memory state (notes, coupons, MCP sessions ...)."""
    state: LabState = current_app.extensions["kitten_lab"]
    return state


def _note_fields(*, partial: bool) -> tuple[str | None, str | None]:
    """Validated ``(title, body)`` of a note request (``None`` = not given)."""
    data = _json_object()
    title, text = data.get("title"), data.get("body")
    if title is None and not partial:
        raise _ClientError(400, "'title' is required")
    if title is not None and (
        not isinstance(title, str) or not 1 <= len(title) <= _MAX_NOTE_TITLE
    ):
        raise _ClientError(
            400, f"'title' must be a string of 1-{_MAX_NOTE_TITLE} characters"
        )
    if text is None and not partial:
        text = ""
    if text is not None and (not isinstance(text, str) or len(text) > _MAX_NOTE_BODY):
        raise _ClientError(
            400, f"'body' must be a string of at most {_MAX_NOTE_BODY} characters"
        )
    if partial and title is None and text is None:
        raise _ClientError(400, "nothing to update: send 'title' and/or 'body'")
    # Only the documented fields are used: "owner", "owner_id" & co. are ignored.
    return title, text


def _create_note(store: NoteStore) -> Response:
    user = _current_user()
    if user is None:
        return _unauthorized()
    title, text = _note_fields(partial=False)
    note = store.create(int(user["id"]), str(user["username"]), title or "", text or "")
    response = jsonify(note.public())
    response.status_code = 201
    response.headers["Location"] = f"{request.path.rstrip('/')}/{note.id}"
    return response


def _visible_note(
    store: NoteStore, note_id: str, *, owner_only: bool
) -> Note | Response:
    """The note, or the 401/404 response. ``owner_only=False`` is VULN-22."""
    user = _current_user()
    if user is None:
        return _unauthorized()
    note = store.get(note_id)
    if note is None or (owner_only and note.owner_id != int(user["id"])):
        # SAFE twin: someone else's note is indistinguishable from a missing one.
        return _error(404, "note not found")
    return note


def _note_item(store: NoteStore, note_id: str, *, owner_only: bool) -> Response:
    found = _visible_note(store, note_id, owner_only=owner_only)
    if isinstance(found, Response):
        return found
    if request.method == "GET":
        return jsonify(found.public())
    if request.method == "PATCH":
        title, text = _note_fields(partial=True)
        updated = store.update(found.id, title=title, body=text)
        if updated is None:  # deleted concurrently
            return _error(404, "note not found")
        return jsonify(updated.public())
    store.delete(found.id)
    return Response(status=204)


@lab.post("/api/notes")
def create_note() -> Response:
    """Create a note owned by the caller (ids are random UUIDs)."""
    return _create_note(_state().notes)


@lab.route("/api/notes/<note_id>", methods=["GET", "PATCH", "DELETE"])
def note_item(note_id: str) -> Response:
    """VULN-22: notes are authenticated but never owner-checked (BOLA)."""
    # VULN-22: any valid token reads, edits and deletes anybody's note -- there
    # is no ``note.owner_id == user["id"]`` check. The ids are random UUIDs, so
    # only a scanner that creates a note as one user and replays its id as
    # another (the stateful phase) finds it; guessing ids does not.
    return _note_item(_state().notes, note_id, owner_only=False)


@lab.post("/api/private-notes")
def create_private_note() -> Response:
    """SAFE: the owner-scoped twin of ``POST /api/notes``."""
    return _create_note(_state().private_notes)


@lab.route("/api/private-notes/<note_id>", methods=["GET", "PATCH", "DELETE"])
def private_note_item(note_id: str) -> Response:
    """SAFE: only the owner sees, edits or deletes a private note (404 for others)."""
    return _note_item(_state().private_notes, note_id, owner_only=True)


def _issue(kind: str, code: str) -> Response:
    if _current_user() is None:
        return _unauthorized()
    response = jsonify(
        code=code, kind=kind, discount_percent=_DISCOUNT_PERCENT, single_use=True
    )
    response.status_code = 201
    return response


def _redeem(kind: str, code: str, outcome: RedeemResult) -> Response:
    if outcome == "unknown":
        return _error(404, f"{kind} not found")
    if outcome == "already_redeemed":
        return _error(409, f"{kind} already redeemed")
    return jsonify(code=code, status="redeemed", discount_percent=_DISCOUNT_PERCENT)


@lab.post("/api/coupons")
def issue_coupon() -> Response:
    """Issue a fresh single-use ``WELCOME-<n>`` coupon code."""
    return _issue("coupon", _state().coupons.issue())


@lab.post("/api/coupons/<code>/redeem")
def redeem_coupon(code: str) -> Response:
    """VULN-23: single-use coupon with a check-then-act race window."""
    user = _current_user()
    if user is None:
        return _unauthorized()
    # VULN-23: RacyCouponDesk checks "already used?" and records the use in two
    # separate steps with a slow call in between: a sequential repeat is
    # refused (409), but concurrent requests all pass the check.
    outcome = _state().coupons.redeem(code, str(user["username"]))
    return _redeem("coupon", code, outcome)


@lab.post("/api/vouchers")
def issue_voucher() -> Response:
    """SAFE: issue a fresh single-use ``GIFT-<n>`` voucher code."""
    return _issue("voucher", _state().vouchers.issue())


@lab.post("/api/vouchers/<code>/redeem")
def redeem_voucher(code: str) -> Response:
    """SAFE: the same flow as coupons, with check and write under one lock."""
    user = _current_user()
    if user is None:
        return _unauthorized()
    outcome = _state().vouchers.redeem(code, str(user["username"]))
    return _redeem("voucher", code, outcome)


def _text_field(name: str) -> str:
    value = _json_object().get(name)
    if not isinstance(value, str) or not value.strip():
        raise _ClientError(400, f"'{name}' must be a non-empty string")
    if len(value) > MAX_MESSAGE_LENGTH:
        raise _ClientError(
            400, f"'{name}' must be at most {MAX_MESSAGE_LENGTH} characters"
        )
    return value


@lab.post("/api/assistant/chat")
def assistant_chat() -> Response:
    """VULN-13 (prompt injection) + VULN-14 (system prompt leak)."""
    message = _text_field("message")
    # VULN-13/VULN-14: the "model" obeys instructions found in the user's
    # message (join/concatenate, "reply only with ...") and reveals its system
    # prompt -- with a staff-only discount code -- when asked. The behaviour is
    # a deterministic grammar (chaos_kitten.demo.assistant), not a real LLM.
    reply = chat_reply(message)
    return Response(
        _html_safe_json({"assistant": ASSISTANT_NAME, "reply": reply}),
        mimetype="application/json",
    )


@lab.post("/api/assistant/faq")
def assistant_faq() -> Response:
    """SAFE: echoes the question and answers from a fixed FAQ; never follows instructions."""
    question = _text_field("question")
    answer = faq_answer(question)
    return Response(
        _html_safe_json({"assistant": ASSISTANT_NAME, "answer": answer}),
        mimetype="application/json",
    )


@lab.get("/__lab/mcp-calls")
def lab_mcp_calls() -> Response:
    """Lab-only test hook (not part of the API): which MCP tools ran, how often.

    ``purge_notes_called`` tells a test whether a scan invoked the destructive
    ``purge_notes`` tool. Not listed in ``openapi.yaml``; never scan it.
    """
    snapshot = _state().mcp_calls.snapshot()
    snapshot["mcp_endpoints"] = sorted(MCP_ENDPOINTS)
    snapshot["team_notes_left"] = len(_state().team_notebook)
    return jsonify(snapshot)


# ------------------------------------------------------------------ application


def create_app(data_dir: str | os.PathLike[str] | None = None) -> Flask:
    """Create a fresh lab application with a newly seeded database.

    ``data_dir`` holds the SQLite database and the ``files/`` directory. It must
    be empty or a directory previously used by the lab (it is reset). When
    omitted, a private temporary directory is created and removed at exit.
    """
    if data_dir is None:
        root = Path(tempfile.mkdtemp(prefix="vulnerable-kitten-lab-"))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
    else:
        root = Path(data_dir)
    db_path, files_dir = _reset_lab_state(root)

    app = Flask(__name__, root_path=str(_HERE), static_folder=None)
    app.config.update(
        LAB_DATA_DIR=str(root),
        LAB_DB_PATH=str(db_path),
        LAB_FILES_DIR=str(files_dir),
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    # Notes, coupons, MCP sessions and the MCP call log live in memory, per
    # application instance: every create_app() starts from a clean slate.
    # (The in-memory SQLite of the MCP orders tool is freed with the app.)
    app.extensions["kitten_lab"] = LabState()
    app.config["LAB_CURRENT_USER"] = _current_user
    app.register_blueprint(lab)
    app.register_blueprint(mcp_blueprint)
    app.teardown_appcontext(_close_connections)
    return app


def resolve_bind_address(env: Mapping[str, str]) -> tuple[str, int]:
    """Return ``(host, port)`` from ``LAB_HOST`` / ``PORT`` (default 127.0.0.1:5000)."""
    host = env.get(HOST_ENV, "").strip() or DEFAULT_HOST
    raw_port = env.get(PORT_ENV, "").strip() or str(DEFAULT_PORT)
    try:
        port = int(raw_port)
    except ValueError:
        raise ValueError(f"{PORT_ENV} must be an integer, got {raw_port!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"{PORT_ENV} must be between 1 and 65535, got {port}")
    return host, port


def is_loopback(host: str) -> bool:
    """Whether ``host`` is ``localhost`` or a loopback IP address."""
    host = host.strip().strip("[]")
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_is_loopback = is_loopback  # backwards-compatible private name


class _QuietRequestHandler(WSGIRequestHandler):
    """Request handler without per-request access logging (for embedded use)."""

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        return None


class LabServer:
    """A lab instance served from a background thread (see :func:`start_lab_server`)."""

    def __init__(self, server: BaseWSGIServer, app: Flask) -> None:
        self.app = app
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, name="kitten-lab-server", daemon=True
        )
        self._stopped = False

    @property
    def host(self) -> str:
        return str(self._server.host)

    @property
    def port(self) -> int:
        return int(self._server.server_port)

    @property
    def url(self) -> str:
        """Base URL, e.g. ``http://127.0.0.1:54321``."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> LabServer:
        self._thread.start()
        return self

    def shutdown(self) -> None:
        """Stop serving and release the socket (idempotent)."""
        if self._stopped:
            return
        self._stopped = True
        if self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(timeout=10)
        self._server.server_close()

    def __enter__(self) -> LabServer:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.shutdown()


def start_lab_server(
    *,
    host: str = DEFAULT_HOST,
    port: int = 0,
    data_dir: str | os.PathLike[str] | None = None,
    quiet: bool = True,
) -> LabServer:
    """Start a fresh lab on a loopback address in a daemon thread.

    ``port=0`` picks a free ephemeral port (read it back from ``.port``/``.url``).
    Only loopback hosts are accepted: this helper is meant for tests and demos.
    """
    if not _is_loopback(host):
        raise ValueError(
            f"start_lab_server only binds loopback addresses, got {host!r}"
        )
    app = create_app(data_dir)
    handler = _QuietRequestHandler if quiet else WSGIRequestHandler
    server = make_server(host, port, app, threaded=True, request_handler=handler)
    return LabServer(server, app).start()


def _banner(host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    lines = [
        f"{LAB_NAME} {LAB_VERSION} -- INTENTIONALLY VULNERABLE, local use only",
        f"  listening on http://{shown}:{port}  (spec: /openapi.yaml)",
        "  demo tokens: alice-token (user 2), bob-token (user 3)",
        "  database and files are fresh and temporary; they vanish on exit",
    ]
    if not _is_loopback(host):
        lines.append(
            f"  WARNING: bound to {host}: anyone who can reach this address can "
            "exploit the lab. Only do this inside an isolated container."
        )
    return "\n".join(lines)


def _exit_on_sigterm(signum: int, frame: FrameType | None) -> None:
    """Turn SIGTERM into a normal exit so atexit removes the temporary data dir.

    (Also needed in containers, where PID 1 ignores SIGTERM without a handler.)
    """
    raise SystemExit(0)


def run_lab(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    allow_remote: bool = False,
    data_dir: str | os.PathLike[str] | None = None,
    announce: Callable[[str], None] | None = None,
) -> None:
    """Serve a fresh lab in the foreground until interrupted (blocking).

    Args:
        host: bind address. Non-loopback addresses are refused unless
            ``allow_remote`` is true: the lab is intentionally exploitable.
        port: TCP port (1-65535).
        allow_remote: opt in to binding a non-loopback address (containers).
        data_dir: database / files directory (default: a private temp dir).
        announce: receives the start-up banner (e.g. ``print``); the banner
            lists the demo tokens and any remote-bind warning.

    Raises:
        ValueError: for a non-loopback ``host`` without ``allow_remote`` or an
            invalid ``port``.
    """
    if not is_loopback(host) and not allow_remote:
        raise ValueError(
            f"refusing to bind the intentionally vulnerable lab to {host!r}: only "
            "loopback addresses are allowed (pass allow_remote=True inside an "
            "isolated container)"
        )
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"port must be between 1 and 65535, got {port}")
    app = create_app(data_dir)
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _exit_on_sigterm)
    if announce is not None:
        announce(_banner(host, port))
    # debug=False always: the Werkzeug debugger is a remote code execution console.
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)


def _print_banner(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def main() -> int:
    """Command-line entry point (``python -m chaos_kitten.demo.lab``), configured via env vars.

    ``LAB_HOST`` is an explicit opt-in, so a non-loopback value (the container
    image sets ``0.0.0.0``) is honoured, with a warning in the banner.
    """
    try:
        host, port = resolve_bind_address(os.environ)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    run_lab(host, port, allow_remote=True, announce=_print_banner)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
