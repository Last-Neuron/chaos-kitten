"""Tests of the Vulnerable Kitten Lab itself (examples/demo_api), via Flask's test client.

These are *not* scanner tests: they pin down that every intentional
vulnerability behaves exactly as documented (so the scanner end-to-end test
has a stable benchmark), that every safe control really is safe, that the lab's
safety rails hold, and that the spec, the expectations file, the demo config
and the Dockerfile stay consistent with the app.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from fnmatch import fnmatch
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from chaos_kitten.config import load_config
from chaos_kitten.models.common import Confidence, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_DIR = REPO_ROOT / "examples" / "demo_api"
APP_FILE = LAB_DIR / "app.py"  # thin shim kept for `python app.py` and Docker
DEMO_PKG = REPO_ROOT / "chaos_kitten" / "demo"
LAB_FILE = DEMO_PKG / "lab.py"  # the lab itself (package data of chaos_kitten)
SPEC_FILE = LAB_DIR / "openapi.yaml"
SPEC_JSON_COPY = REPO_ROOT / "examples" / "sample_openapi.json"
EXPECTED_FILE = LAB_DIR / "expected_findings.yaml"
CONFIG_FILE = LAB_DIR / "chaos-kitten.demo.yaml"

AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PASSWD_RE = re.compile(r"root:[^:\n]*:0:0:")
SQL_ERROR_MARKERS = ("sqlite", "syntax error", "unrecognized token", "SQLITE_ERROR")

ALICE = {"Authorization": "Bearer alice-token"}
BOB = {"Authorization": "Bearer bob-token"}

SECURED_OPERATIONS = {
    ("GET", "/api/me"),
    ("GET", "/api/users/{user_id}"),
    ("GET", "/api/admin/users"),
}
KNOWN_CHECKS = {
    # active (PLAN.md detection registry)
    "sqli", "xss", "path_traversal", "command_injection", "ssti", "nosqli", "xxe",
    "open_redirect", "ssrf", "generic", "auth_missing", "bola", "mass_assignment",
    "cors", "http_methods", "rate_limit", "jwt",
    # passive
    "security_headers", "verbose_errors", "secrets", "sensitive_data", "banner",
    "insecure_cookies",
}  # fmt: skip


# --------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def lab() -> ModuleType:
    """The lab module, ``chaos_kitten.demo.lab`` (re-exported by examples/demo_api/app.py)."""
    return importlib.import_module("chaos_kitten.demo.lab")


@pytest.fixture
def app(lab: ModuleType, tmp_path: Path) -> Any:
    return lab.create_app(tmp_path / "lab")


@pytest.fixture
def client(app: Any) -> Any:
    return app.test_client()


@pytest.fixture(scope="module")
def spec_doc() -> dict[str, Any]:
    doc = yaml.safe_load(SPEC_FILE.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    doc = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


def _login(client: Any, username: str, password: str = "alice-password") -> Any:
    return client.post("/api/login", json={"username": username, "password": password})


def _operations(spec_doc: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    for path, item in spec_doc["paths"].items():
        for method, operation in item.items():
            if method in {
                "get",
                "post",
                "put",
                "patch",
                "delete",
                "head",
                "options",
                "trace",
            }:
                yield method.upper(), path, operation


def _deref(spec_doc: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        target: Any = spec_doc
        for part in node["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        node = target
    return node


def _operation_parameters(
    spec_doc: dict[str, Any], operation: dict[str, Any]
) -> dict[str, str]:
    """name -> location for declared parameters and top-level JSON body properties."""
    params = {}
    for raw in operation.get("parameters", []):
        param = _deref(spec_doc, raw)
        params[param["name"]] = param["in"]
    body = operation.get("requestBody")
    if body:
        schema = _deref(spec_doc, body["content"]["application/json"]["schema"])
        for prop in schema.get("properties", {}):
            params[prop] = "body"
    return params


def _rule_matches(entry: dict[str, Any], rule_id: str) -> bool:
    """The rule-matching semantics documented in the header of expected_findings.yaml."""
    category = entry.get("rule_category")
    if category and (rule_id == category or rule_id.startswith(category + ".")):
        return True
    return any(
        fnmatch(rule_id.lower(), p.lower()) for p in entry.get("rule_patterns", [])
    )


# ------------------------------------------------------- VULN-01/02: SQL injection


class TestSqlInjection:
    def test_login_quote_leaks_sqlite_error(self, client: Any) -> None:
        resp = _login(client, "'")
        assert resp.status_code == 500
        assert resp.is_json
        body = resp.get_json()
        assert body["error"] == "database error"
        assert body["detail"].startswith("sqlite3.OperationalError")
        assert body["code"] == "SQLITE_ERROR"

    def test_search_quote_leaks_sqlite_error(self, client: Any) -> None:
        resp = client.get("/api/search", query_string={"q": "'"})
        assert resp.status_code == 500
        assert resp.is_json
        assert "sqlite3.OperationalError" in resp.get_json()["detail"]

    @pytest.mark.parametrize("payload", ["catnip'", "\\'", "')", "' ORDER BY 99 --"])
    def test_search_other_breaking_payloads_error(
        self, client: Any, payload: str
    ) -> None:
        resp = client.get("/api/search", query_string={"q": payload})
        assert resp.status_code == 500
        assert "sqlite3." in resp.get_json()["detail"]

    def test_baselines_are_clean(self, client: Any) -> None:
        login = _login(client, "alice")
        assert login.status_code == 200
        assert login.get_json()["token"] == "alice-token"
        search = client.get("/api/search", query_string={"q": "catnip"})
        assert search.status_code == 200
        assert [p["name"] for p in search.get_json()["results"]] == ["Catnip Premium"]
        for resp in (login, search):
            text = resp.get_data(as_text=True)
            assert not any(marker in text for marker in SQL_ERROR_MARKERS)

    def test_login_auth_bypass_logs_in_as_admin(self, client: Any) -> None:
        resp = _login(client, "' OR '1'='1' --", password="definitely-wrong")
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["user"] == {"id": 1, "username": "admin", "role": "admin"}
        me = client.get("/api/me", headers={"Authorization": f"Bearer {body['token']}"})
        assert me.get_json()["role"] == "admin"

    def test_comment_injection_skips_password_check(self, client: Any) -> None:
        resp = _login(client, "bob' --", password="wrong")
        assert resp.status_code == 200
        assert resp.get_json()["user"]["username"] == "bob"

    @pytest.mark.parametrize(
        ("true_payload", "false_payload"),
        [
            ("' OR '1'='1' --", "' OR '1'='2' --"),  # replace mode
            ("alice' AND '1'='1", "alice' AND '1'='2"),  # append mode
            ("alice' AND '1'='1' --", "alice' AND '1'='2' --"),
            ("alice' AND 1=1 --", "alice' AND 1=2 --"),
        ],
    )
    def test_login_boolean_differential(
        self, client: Any, true_payload: str, false_payload: str
    ) -> None:
        assert _login(client, true_payload).status_code == 200
        false_resp = _login(client, false_payload)
        assert false_resp.status_code == 401
        assert false_resp.get_json() == {"error": "invalid username or password"}

    def test_search_boolean_differential(self, client: Any) -> None:
        true_resp = client.get("/api/search", query_string={"q": "zzz' OR '1'='1' --"})
        false_resp = client.get("/api/search", query_string={"q": "zzz' OR '1'='2' --"})
        assert true_resp.get_json()["count"] == 4
        assert false_resp.get_json()["count"] == 0

    def test_password_is_not_injectable(self, client: Any) -> None:
        resp = _login(client, "alice", password="' OR '1'='1' --")
        assert resp.status_code == 401

    @pytest.mark.parametrize(
        "body",
        [
            {"username": {"$ne": None}, "password": {"$ne": None}},
            {"username": 1, "password": "x"},
            {"username": "alice"},
            {},
        ],
    )
    def test_login_rejects_non_string_credentials(
        self, client: Any, body: dict[str, Any]
    ) -> None:
        resp = client.post("/api/login", json=body)
        assert resp.status_code == 400
        assert "sqlite" not in resp.get_data(as_text=True)

    def test_login_rejects_non_object_bodies(self, client: Any) -> None:
        for resp in (
            client.post("/api/login", json=["alice"]),
            client.post(
                "/api/login", data="{not json", content_type="application/json"
            ),
            client.post("/api/login", data="username=alice", content_type="text/plain"),
        ):
            assert resp.status_code == 400
            assert resp.get_json() == {"error": "request body must be a JSON object"}

    def test_stacked_queries_cannot_modify_the_database(self, client: Any) -> None:
        for payload in (
            "'; DROP TABLE users; --",
            "x'; UPDATE users SET role='admin'; --",
        ):
            resp = _login(client, payload)
            assert resp.status_code == 500
            assert "one statement at a time" in resp.get_json()["detail"]
        assert _login(client, "alice").status_code == 200
        users = client.get("/api/admin/users").get_json()["users"]
        assert [u["role"] for u in users] == ["admin", "user", "user"]

    def test_injectable_connection_is_read_only(
        self, lab: ModuleType, app: Any
    ) -> None:
        with app.app_context():
            with pytest.raises(
                sqlite3.OperationalError, match="readonly|read-only|query_only"
            ):
                lab._run_unsafe_select(
                    "INSERT INTO products VALUES (99, 'x', 1.0, 'y')"
                )
            assert len(lab._run_unsafe_select("SELECT * FROM products")) == 4

    def test_slow_injected_queries_are_aborted(
        self, lab: ModuleType, app: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(lab, "_QUERY_TIME_LIMIT_S", 0.05)
        heavy = (
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
            "SELECT count(*) FROM c"
        )
        started = time.monotonic()
        with (
            app.app_context(),
            pytest.raises(sqlite3.OperationalError, match="interrupted"),
        ):
            lab._run_unsafe_select(heavy)
        assert time.monotonic() - started < 5

    def test_injected_results_are_capped(self, lab: ModuleType, app: Any) -> None:
        many = (
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000) "
            "SELECT x FROM c"
        )
        with app.app_context():
            assert len(lab._run_unsafe_select(many)) == lab._QUERY_MAX_ROWS


# ------------------------------------------------------------- VULN-03: reflected XSS


class TestReflectedXss:
    def test_greet_reflects_markup_unescaped_as_html(self, client: Any) -> None:
        payload = '<script>alert("ck-xss")</script>'
        resp = client.get("/api/greet", query_string={"name": payload})
        assert resp.status_code == 200
        assert resp.mimetype == "text/html"
        assert payload in resp.get_data(as_text=True)

    def test_greet_baseline(self, client: Any) -> None:
        resp = client.get("/api/greet", query_string={"name": "Whiskers"})
        assert "Hello, Whiskers!" in resp.get_data(as_text=True)
        assert "Hello, stranger!" in client.get("/api/greet").get_data(as_text=True)


# -------------------------------------------------- VULN-04/05/06: access control


class TestAccessControl:
    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"Authorization": "Bearer nope"},
            {"Authorization": "Bearer "},
            {"Authorization": "Basic YWxpY2U6YWxpY2UtcGFzc3dvcmQ="},
            {"Authorization": "alice-token"},
        ],
    )
    def test_user_record_requires_a_valid_token(
        self, client: Any, headers: dict[str, str]
    ) -> None:
        resp = client.get("/api/users/2", headers=headers)
        assert resp.status_code == 401
        assert resp.headers["WWW-Authenticate"].startswith("Bearer")
        assert "password_hash" not in resp.get_data(as_text=True)

    def test_bola_bob_reads_alices_record(self, client: Any) -> None:
        own = client.get("/api/users/2", headers=ALICE)
        other = client.get("/api/users/2", headers=BOB)
        assert own.status_code == other.status_code == 200
        assert other.get_json() == own.get_json()
        assert other.get_json()["username"] == "alice"

    def test_bola_adjacent_ids_return_distinct_objects(self, client: Any) -> None:
        records = [
            client.get(f"/api/users/{i}", headers=ALICE).get_json() for i in (1, 2, 3)
        ]
        assert [r["username"] for r in records] == ["admin", "alice", "bob"]

    def test_user_record_exposes_password_hash(self, client: Any) -> None:
        record = client.get("/api/users/2", headers=ALICE).get_json()
        assert record["password_hash"] == hashlib.sha256(b"alice-password").hexdigest()

    @pytest.mark.parametrize(
        "path", ["/api/users/999", "/api/users/0", "/api/users/abc"]
    )
    def test_unknown_user_ids_are_404(self, client: Any, path: str) -> None:
        resp = client.get(path, headers=ALICE)
        assert resp.status_code == 404
        assert resp.is_json

    def test_admin_users_needs_no_authentication(self, client: Any) -> None:
        anonymous = client.get("/api/admin/users")
        authenticated = client.get("/api/admin/users", headers=ALICE)
        assert anonymous.status_code == 200
        assert anonymous.get_json() == authenticated.get_json()
        body = anonymous.get_json()
        assert body["count"] == 3
        assert {u["username"] for u in body["users"]} == {"admin", "alice", "bob"}
        assert all("password_hash" not in u for u in body["users"])

    def test_login_tokens_authenticate(self, client: Any) -> None:
        reg = client.post(
            "/api/register",
            json={"username": "tabby", "password": "tabby-pass", "email": ""},
        )
        assert reg.status_code == 201
        first = _login(client, "tabby", "tabby-pass").get_json()["token"]
        second = _login(client, "tabby", "tabby-pass").get_json()["token"]
        assert first == second
        assert first.startswith("lab-")
        me = client.get("/api/me", headers={"Authorization": f"Bearer {first}"})
        assert me.get_json()["username"] == "tabby"


# -------------------------------------------------------- VULN-08: mass assignment


class TestMassAssignment:
    def test_register_accepts_persists_and_echoes_role(self, client: Any) -> None:
        resp = client.post(
            "/api/register",
            json={
                "username": "kitten",
                "password": "purr",
                "email": "k@example.com",
                "role": "admin",
            },
        )
        assert resp.status_code == 201
        created = resp.get_json()
        assert created["role"] == "admin"
        stored = client.get(f"/api/users/{created['id']}", headers=ALICE).get_json()
        assert stored["role"] == "admin"

    def test_register_defaults_to_user_role(self, client: Any) -> None:
        resp = client.post(
            "/api/register", json={"username": "kitten", "password": "purr"}
        )
        assert resp.status_code == 201
        body = resp.get_json()
        assert body["role"] == "user"
        assert set(body) == {"id", "username", "email", "role"}

    @pytest.mark.parametrize("role", [True, 1, None, "", "   ", ["admin"]])
    def test_non_string_roles_fall_back_to_user(self, client: Any, role: Any) -> None:
        resp = client.post(
            "/api/register", json={"username": "k", "password": "p", "role": role}
        )
        assert resp.status_code == 201
        assert resp.get_json()["role"] == "user"

    def test_repeated_registration_is_allowed(self, client: Any) -> None:
        ids = [
            client.post(
                "/api/register", json={"username": "kitten", "password": "p"}
            ).get_json()["id"]
            for _ in range(2)
        ]
        assert ids[0] != ids[1]

    @pytest.mark.parametrize(
        "body",
        [
            {"password": "p"},
            {"username": "", "password": "p"},
            {"username": "k" * 65, "password": "p"},
            {"username": "k", "password": 5},
            {"username": "k", "password": "p", "email": ["x"]},
        ],
    )
    def test_register_validates_documented_fields(
        self, client: Any, body: dict[str, Any]
    ) -> None:
        assert client.post("/api/register", json=body).status_code == 400

    def test_registered_password_is_parameterised(self, client: Any) -> None:
        resp = client.post(
            "/api/register", json={"username": "o'brien", "password": "it's"}
        )
        assert resp.status_code == 201
        assert _login(client, "o''brien", "it's").status_code == 200


# ---------------------------------------------------------- VULN-07: leaked secrets


class TestSecretLeak:
    def test_debug_config_leaks_fake_keys(self, client: Any) -> None:
        resp = client.get("/api/debug/config")
        assert resp.status_code == 200
        text = resp.get_data(as_text=True)
        assert AWS_KEY_RE.search(text)
        assert "AKIAIOSFODNN7EXAMPLE" in text
        body = resp.get_json()
        # Everything except AWS's documented example key id is a placeholder.
        assert body["aws_secret_access_key"].startswith("EXAMPLE-not-a-real")
        assert body["stripe_secret_key"].startswith("EXAMPLE-not-a-real")


# ---------------------------------------------------------- VULN-09: path traversal


class TestPathTraversal:
    def test_baseline_file(self, client: Any) -> None:
        resp = client.get("/api/files", query_string={"name": "welcome.txt"})
        assert resp.status_code == 200
        assert resp.mimetype == "text/plain"
        assert "Welcome to the Vulnerable Kitten Lab" in resp.get_data(as_text=True)
        assert not PASSWD_RE.search(resp.get_data(as_text=True))

    @pytest.mark.parametrize(
        "name",
        [
            "../../../../etc/passwd",
            "../../../etc/passwd",
            "../../../../../../../../../../etc/passwd",
            "/etc/passwd",
            "..\\..\\..\\..\\etc\\passwd",
            "./../.././../../etc//passwd",
            "cat-facts.txt/../../../../../etc/passwd",
        ],
    )
    def test_traversal_reads_passwd(self, client: Any, name: str) -> None:
        resp = client.get("/api/files", query_string={"name": name})
        assert resp.status_code == 200
        assert PASSWD_RE.search(resp.get_data(as_text=True))

    def test_traversal_reads_win_ini_and_flag(self, client: Any) -> None:
        win = client.get(
            "/api/files", query_string={"name": "..\\..\\..\\..\\Windows\\win.ini"}
        )
        assert "[fonts]" in win.get_data(as_text=True)
        flag = client.get("/api/files", query_string={"name": "../flag.txt"})
        assert flag.get_data(as_text=True).startswith("CK-FLAG{")

    @pytest.mark.parametrize(
        "name",
        [
            "../../../../etc/shadow",
            "../../../../proc/self/environ",
            "../../../../root/.ssh/id_rsa",
            "../lab.sqlite3",
            "../files",
            "nope.txt",
            "..%2f..%2f..%2f..%2fetc%2fpasswd",  # double-encoded: not decoded twice
        ],
    )
    def test_host_and_unknown_files_are_not_served(
        self, client: Any, name: str
    ) -> None:
        resp = client.get("/api/files", query_string={"name": name})
        assert resp.status_code == 404
        assert resp.get_json() == {"error": "file not found"}

    def test_real_host_files_are_never_read(self, client: Any, tmp_path: Path) -> None:
        sentinel = tmp_path / "host-secret.txt"
        sentinel.write_text("TOP-SECRET-HOST-FILE", encoding="utf-8")
        depth = "../" * 30
        for name in (str(sentinel), depth + str(sentinel).lstrip("/\\")):
            resp = client.get("/api/files", query_string={"name": name})
            assert "TOP-SECRET-HOST-FILE" not in resp.get_data(as_text=True)

    def test_symlink_escape_from_files_dir_is_refused(
        self, client: Any, app: Any, tmp_path: Path
    ) -> None:
        target = tmp_path / "outside.txt"
        target.write_text("OUTSIDE", encoding="utf-8")
        link = Path(app.config["LAB_FILES_DIR"]) / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported here")
        resp = client.get("/api/files", query_string={"name": "link.txt"})
        assert resp.status_code == 404

    @pytest.mark.parametrize(
        "name", ["welcome.txt\x00.png", "../../../../etc/passwd\x00"]
    )
    def test_null_bytes_are_rejected(self, client: Any, name: str) -> None:
        resp = client.get("/api/files", query_string={"name": name})
        assert resp.status_code == 400

    def test_name_is_required(self, client: Any) -> None:
        assert client.get("/api/files").status_code == 400

    def test_large_files_are_truncated(
        self, client: Any, app: Any, lab: ModuleType
    ) -> None:
        big = Path(app.config["LAB_FILES_DIR"]) / "big.txt"
        big.write_text("x" * (lab._MAX_FILE_BYTES * 2), encoding="utf-8")
        resp = client.get("/api/files", query_string={"name": "big.txt"})
        assert len(resp.get_data()) == lab._MAX_FILE_BYTES


# --------------------------------------------------------------------- VULN-10: CORS


class TestCors:
    @pytest.mark.parametrize("path", ["/api/products", "/api/me", "/api/health", "/"])
    @pytest.mark.parametrize("origin", ["https://evil.example", "null"])
    def test_any_origin_is_reflected_with_credentials(
        self, client: Any, path: str, origin: str
    ) -> None:
        resp = client.get(path, headers={"Origin": origin})
        assert resp.headers["Access-Control-Allow-Origin"] == origin
        assert resp.headers["Access-Control-Allow-Credentials"] == "true"
        assert "Origin" in resp.headers.get("Vary", "")

    def test_preflight(self, client: Any) -> None:
        resp = client.options(
            "/api/users/2",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization",
            },
        )
        assert resp.status_code == 200
        assert resp.headers["Access-Control-Allow-Origin"] == "https://evil.example"
        assert "GET" in resp.headers["Access-Control-Allow-Methods"]
        assert resp.headers["Access-Control-Allow-Headers"] == "Authorization"

    def test_no_cors_headers_without_origin(self, client: Any) -> None:
        resp = client.get("/api/products")
        assert "Access-Control-Allow-Origin" not in resp.headers


# ------------------------------------------------------------ VULN-11: verbose errors


class TestVerboseErrors:
    def test_debug_crash_returns_stack_trace(self, client: Any) -> None:
        resp = client.get("/api/crash", query_string={"debug": "1"})
        assert resp.status_code == 500
        assert resp.mimetype == "text/plain"
        text = resp.get_data(as_text=True)
        assert text.startswith("Traceback (most recent call last):")
        assert re.search(r'File "[^"]+lab\.py", line \d+, in _purr_ratio', text)
        assert "ZeroDivisionError" in text

    @pytest.mark.parametrize("value", ["0", "false", "nope"])
    def test_non_debug_crash_is_generic(self, client: Any, value: str) -> None:
        resp = client.get("/api/crash", query_string={"debug": value})
        assert resp.status_code == 500
        assert resp.get_json() == {"error": "internal server error"}

    def test_unexpected_exceptions_are_not_leaked(
        self, lab: ModuleType, tmp_path: Path
    ) -> None:
        app = lab.create_app(tmp_path / "boom")

        def boom() -> str:
            raise RuntimeError("secret internal detail")

        app.add_url_rule("/boom", "boom", boom)
        resp = app.test_client().get("/boom")
        assert resp.status_code == 500
        assert resp.get_json() == {"error": "internal server error"}
        assert "secret internal detail" not in resp.get_data(as_text=True)


# ------------------------------------------------------------ VULN-12: open redirect


class TestOpenRedirect:
    @pytest.mark.parametrize(
        "target",
        [
            "https://evil.example/landing",
            "//evil.example/x",
            "http://chaos-kitten.example/?a=1&b=2",
        ],
    )
    def test_redirects_anywhere(self, client: Any, target: str) -> None:
        resp = client.get("/api/redirect", query_string={"next": target})
        assert resp.status_code == 302
        assert resp.headers["Location"] == target
        assert resp.get_data() == b""

    def test_relative_baseline(self, client: Any) -> None:
        resp = client.get("/api/redirect", query_string={"next": "/api/health"})
        assert resp.headers["Location"] == "/api/health"

    def test_non_ascii_targets_are_percent_encoded(self, client: Any) -> None:
        resp = client.get(
            "/api/redirect", query_string={"next": "https://evil.example/kätzchen"}
        )
        assert resp.headers["Location"] == "https://evil.example/k%C3%A4tzchen"

    @pytest.mark.parametrize(
        "query", [{}, {"next": ""}, {"next": "/x\r\nSet-Cookie: a=b"}]
    )
    def test_invalid_targets(self, client: Any, query: dict[str, str]) -> None:
        resp = client.get("/api/redirect", query_string=query)
        assert resp.status_code == 400
        assert "Set-Cookie" not in resp.headers


# ------------------------------------------------------------------ safe controls

SAFE_REFLECTION_PAYLOADS = [
    "<script>alert('ck')</script>",
    '"><img src=x onerror=alert(1)>',
    "' OR '1'='1' --",
    "{{7*1337}}",
    "../../../../etc/passwd",
    "ck-canary-123",
]


class TestSafeControls:
    def test_index_and_health(self, client: Any) -> None:
        assert client.get("/").get_json()["name"] == "Vulnerable Kitten Lab"
        assert client.get("/api/health").get_json()["status"] == "ok"

    def test_products(self, client: Any) -> None:
        body = client.get("/api/products").get_json()
        assert body["count"] == 4
        assert set(body["products"][0]) == {"id", "name", "price", "description"}

    @pytest.mark.parametrize("payload", SAFE_REFLECTION_PAYLOADS)
    def test_echo_never_reflects_markup(self, client: Any, payload: str) -> None:
        resp = client.post("/api/echo", json={"message": payload, "role": "admin"})
        assert resp.status_code == 200
        assert resp.mimetype == "application/json"
        text = resp.get_data(as_text=True)
        assert not set("<>'") & set(text)
        assert resp.get_json() == {"echo": payload}  # escaping is lossless
        assert "role" not in resp.get_json()

    @pytest.mark.parametrize(
        "body", [{"message": 5}, {"message": None}, {}, {"msg": "x"}]
    )
    def test_echo_validates(self, client: Any, body: dict[str, Any]) -> None:
        assert client.post("/api/echo", json=body).status_code == 400

    def test_safe_search_baseline(self, client: Any) -> None:
        body = client.get("/api/safe-search", query_string={"q": "catnip"}).get_json()
        assert [p["name"] for p in body["results"]] == ["Catnip Premium"]

    @pytest.mark.parametrize(
        "payload",
        [
            "'",
            '"',
            "\\",
            "%",
            "_",
            "' OR '1'='1' --",
            "'; DROP TABLE products; --",
            "') --",
        ],
    )
    def test_safe_search_is_not_injectable(self, client: Any, payload: str) -> None:
        resp = client.get("/api/safe-search", query_string={"q": payload})
        assert resp.status_code == 200
        text = resp.get_data(as_text=True)
        assert not any(marker in text for marker in SQL_ERROR_MARKERS)
        if payload in {"%", "_", "\\"}:  # wildcards are matched literally
            assert resp.get_json()["count"] == 0

    @pytest.mark.parametrize(
        ("true_payload", "false_payload"),
        [
            ("' OR '1'='1' --", "' OR '1'='2' --"),
            ("catnip' AND '1'='1", "catnip' AND '1'='2"),
            ("zzz' OR 1=1 --", "zzz' OR 1=2 --"),
        ],
    )
    def test_safe_search_has_no_boolean_differential(
        self, client: Any, true_payload: str, false_payload: str
    ) -> None:
        true_resp = client.get("/api/safe-search", query_string={"q": true_payload})
        false_resp = client.get("/api/safe-search", query_string={"q": false_payload})
        assert true_resp.get_data() == false_resp.get_data()

    @pytest.mark.parametrize("payload", SAFE_REFLECTION_PAYLOADS)
    def test_safe_search_does_not_reflect_input(
        self, client: Any, payload: str
    ) -> None:
        text = client.get("/api/safe-search", query_string={"q": payload}).get_data(
            as_text=True
        )
        assert payload not in text

    def test_safe_search_requires_q(self, client: Any) -> None:
        assert client.get("/api/safe-search").status_code == 400

    def test_me_requires_authentication(self, client: Any) -> None:
        resp = client.get("/api/me")
        assert resp.status_code == 401
        assert resp.headers["WWW-Authenticate"].startswith("Bearer")

    def test_me_returns_only_own_non_sensitive_fields(self, client: Any) -> None:
        assert client.get("/api/me", headers=ALICE).get_json() == {
            "id": 2,
            "username": "alice",
            "role": "user",
        }
        assert client.get("/api/me", headers=BOB).get_json()["username"] == "bob"

    @pytest.mark.parametrize(
        ("method", "path", "kwargs"),
        [
            ("GET", "/", {}),
            ("GET", "/api/health", {}),
            ("GET", "/api/products", {}),
            ("GET", "/api/safe-search", {"query_string": {"q": "catnip"}}),
            ("POST", "/api/echo", {"json": {"message": "hello kitten"}}),
            ("GET", "/api/me", {"headers": ALICE}),
        ],
    )
    def test_safe_responses_carry_nothing_sensitive(
        self, client: Any, method: str, path: str, kwargs: dict[str, Any]
    ) -> None:
        resp = client.open(path, method=method, **kwargs)
        assert resp.status_code == 200
        text = resp.get_data(as_text=True).lower()
        for needle in (
            "password",
            "secret",
            "token",
            "akia",
            "sk_live",
            "traceback",
            "sqlite",
        ):
            assert needle not in text, needle
        assert resp.mimetype == "application/json"
        assert "Set-Cookie" not in resp.headers


# ------------------------------------------------------------- framework hygiene


class TestErrorHandling:
    def test_unknown_routes_are_json_and_do_not_reflect(self, client: Any) -> None:
        resp = client.get("/api/<script>alert(1)</script>")
        assert resp.status_code == 404
        assert resp.is_json
        assert "<script>" not in resp.get_data(as_text=True)

    def test_method_not_allowed_is_json_with_allow_header(self, client: Any) -> None:
        for method in ("DELETE", "PUT", "TRACE"):
            resp = client.open("/api/products", method=method)
            assert resp.status_code == 405
            assert resp.is_json
            assert "GET" in resp.headers["Allow"]

    def test_oversized_bodies_are_rejected(self, client: Any) -> None:
        resp = client.post(
            "/api/echo",
            data=b'{"message": "' + b"a" * (2 * 1024 * 1024) + b'"}',
            content_type="application/json",
        )
        assert resp.status_code == 413
        assert resp.is_json

    def test_interactive_debugger_is_refused(self, client: Any) -> None:
        resp = client.get(
            "/api/health",
            environ_overrides={"werkzeug.debug.preserve_context": lambda _: None},
        )
        assert resp.status_code == 503

    def test_real_debugger_wrapper_is_refused(self, app: Any) -> None:
        from werkzeug.debug import DebuggedApplication
        from werkzeug.test import Client

        debugged = Client(DebuggedApplication(app, evalex=True))
        resp = debugged.get("/api/health")
        assert resp.status_code == 503
        assert "debugger" in resp.get_data(as_text=True)

    def test_serves_its_openapi_document(self, client: Any) -> None:
        resp = client.get("/openapi.yaml")
        assert resp.status_code == 200
        assert resp.get_data(as_text=True) == SPEC_FILE.read_text(encoding="utf-8")


# -------------------------------------------------------------------- lifecycle


class TestLifecycle:
    def test_state_is_reset_on_every_start(
        self, lab: ModuleType, tmp_path: Path
    ) -> None:
        data_dir = tmp_path / "lab"
        first = lab.create_app(data_dir).test_client()
        first.post("/api/register", json={"username": "kitten", "password": "p"})
        assert first.get("/api/admin/users").get_json()["count"] == 4
        second = lab.create_app(data_dir).test_client()
        assert second.get("/api/admin/users").get_json()["count"] == 3

    def test_default_data_dir_is_private_temp_dir(self, lab: ModuleType) -> None:
        app = lab.create_app()
        data_dir = Path(app.config["LAB_DATA_DIR"])
        try:
            resolved = data_dir.resolve()
            assert resolved.is_relative_to(Path(tempfile.gettempdir()).resolve())
            assert not resolved.is_relative_to(REPO_ROOT)
            assert data_dir.name.startswith("vulnerable-kitten-lab-")
            assert (data_dir / "lab.sqlite3").is_file()
            assert (data_dir / "files" / "welcome.txt").is_file()
        finally:
            shutil.rmtree(data_dir, ignore_errors=True)

    def test_refuses_to_reset_unrelated_directories(
        self, lab: ModuleType, tmp_path: Path
    ) -> None:
        precious = tmp_path / "precious"
        (precious / "files").mkdir(parents=True)
        (precious / "files" / "keep.txt").write_text("keep", encoding="utf-8")
        with pytest.raises(ValueError, match="non-empty"):
            lab.create_app(precious)
        assert (precious / "files" / "keep.txt").read_text(encoding="utf-8") == "keep"

    def test_apps_are_isolated(self, lab: ModuleType, tmp_path: Path) -> None:
        one = lab.create_app(tmp_path / "one").test_client()
        two = lab.create_app(tmp_path / "two").test_client()
        one.post("/api/register", json={"username": "kitten", "password": "p"})
        assert two.get("/api/admin/users").get_json()["count"] == 3

    @pytest.mark.parametrize(
        ("env", "expected_bind"),
        [
            ({}, ("127.0.0.1", 5000)),
            ({"PORT": "8080"}, ("127.0.0.1", 8080)),
            ({"PORT": " 5001 ", "LAB_HOST": "0.0.0.0"}, ("0.0.0.0", 5001)),
            (
                {"HOST": "0.0.0.0", "PORT": ""},
                ("127.0.0.1", 5000),
            ),  # generic HOST is ignored
        ],
    )
    def test_bind_address(
        self, lab: ModuleType, env: dict[str, str], expected_bind: tuple[str, int]
    ) -> None:
        assert lab.resolve_bind_address(env) == expected_bind

    @pytest.mark.parametrize("port", ["abc", "0", "70000", "-1", "5000.5"])
    def test_invalid_port(self, lab: ModuleType, port: str) -> None:
        with pytest.raises(ValueError, match="PORT"):
            lab.resolve_bind_address({"PORT": port})

    def test_main_rejects_invalid_port_without_starting(
        self,
        lab: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("PORT", "not-a-port")
        assert lab.main() == 2
        assert "PORT" in capsys.readouterr().err

    def test_main_runs_on_loopback_without_debugger(
        self,
        lab: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        calls: list[dict[str, Any]] = []
        monkeypatch.delenv("LAB_HOST", raising=False)
        monkeypatch.setenv("PORT", "5055")
        handlers: dict[int, Any] = {}
        monkeypatch.setattr(lab.Flask, "run", lambda self, **kw: calls.append(kw))
        monkeypatch.setattr(
            lab.signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn)
        )
        assert lab.main() == 0
        with pytest.raises(SystemExit):  # SIGTERM exits cleanly so atexit cleanup runs
            handlers[signal.SIGTERM](signal.SIGTERM, None)
        assert calls == [
            {
                "host": "127.0.0.1",
                "port": 5055,
                "debug": False,
                "use_reloader": False,
                "threaded": True,
            }
        ]
        assert "alice-token" in capsys.readouterr().err

    def test_background_server_serves_on_loopback(
        self, lab: ModuleType, tmp_path: Path
    ) -> None:
        with lab.start_lab_server(data_dir=tmp_path / "srv") as server:
            assert server.host == "127.0.0.1"
            assert server.port > 0
            with urllib.request.urlopen(server.url + "/api/health", timeout=5) as resp:
                assert json.load(resp)["status"] == "ok"
            request = urllib.request.Request(server.url + "/api/users/2", headers=BOB)
            with urllib.request.urlopen(request, timeout=5) as resp:
                assert json.load(resp)["username"] == "alice"
        server.shutdown()  # idempotent
        with pytest.raises(urllib.error.URLError):
            urllib.request.urlopen(server.url + "/api/health", timeout=1)

    @pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "example.com"])
    def test_background_server_refuses_non_loopback(
        self, lab: ModuleType, host: str
    ) -> None:
        with pytest.raises(ValueError, match="loopback"):
            lab.start_lab_server(host=host)


@pytest.fixture(scope="module")
def tree() -> ast.Module:
    return ast.parse(LAB_FILE.read_text(encoding="utf-8"))


class TestSourceSafety:
    """Static guarantees: no command execution, SSTI/RCE sinks or outbound requests."""

    FORBIDDEN_MODULES = {
        "subprocess", "socket", "urllib.request", "http.client", "requests", "httpx",
        "ftplib", "smtplib", "pickle", "marshal", "shelve", "ctypes", "jinja2",
    }  # fmt: skip
    FORBIDDEN_CALLS = {
        "eval", "exec", "compile", "__import__", "system", "popen", "spawn",
        "render_template_string", "render_template", "execl", "execv", "fork",
    }  # fmt: skip

    def test_no_dangerous_imports(self, tree: ast.Module) -> None:
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
                imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        assert not imported & self.FORBIDDEN_MODULES

    def test_no_dangerous_calls(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = (
                    func.attr
                    if isinstance(func, ast.Attribute)
                    else getattr(func, "id", "")
                )
                assert name not in self.FORBIDDEN_CALLS, ast.unparse(node)

    def test_debug_mode_is_never_enabled(self, tree: ast.Module) -> None:
        servers = {"run", "run_simple", "make_server"}
        run_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute | ast.Name)
            and (
                node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
            )
            in servers
        ]
        assert run_calls
        for call in run_calls:
            for kw in call.keywords:
                if kw.arg in {"debug", "use_debugger", "use_evalex", "use_reloader"}:
                    assert (
                        isinstance(kw.value, ast.Constant) and kw.value.value is False
                    )
        assert "DebuggedApplication" not in ast.unparse(tree)

    def test_every_vulnerability_is_tagged_in_code(self) -> None:
        source = LAB_FILE.read_text(encoding="utf-8")
        for number in range(1, 13):
            assert f"VULN-{number:02d}" in source, number


# ----------------------------------------------------------------------- the spec


class TestOpenApiSpec:
    def test_basics(self, spec_doc: dict[str, Any]) -> None:
        assert spec_doc["openapi"] == "3.0.3"
        scheme = spec_doc["components"]["securitySchemes"]["bearerAuth"]
        assert scheme == {**scheme, "type": "http", "scheme": "bearer"}
        assert spec_doc["security"] == [{"bearerAuth": []}]
        assert spec_doc["servers"][0]["url"] == "http://localhost:5000"

    def test_json_copy_matches_yaml(self, spec_doc: dict[str, Any]) -> None:
        assert json.loads(SPEC_JSON_COPY.read_text(encoding="utf-8")) == spec_doc

    def test_spec_and_app_routes_match(
        self, spec_doc: dict[str, Any], app: Any
    ) -> None:
        from_app: set[tuple[str, str]] = set()
        for rule in app.url_map.iter_rules():
            if rule.rule == "/openapi.yaml":
                continue  # lab infrastructure, intentionally undocumented
            path = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule.rule)
            from_app.update((m, path) for m in rule.methods - {"HEAD", "OPTIONS"})
        from_spec = {(method, path) for method, path, _ in _operations(spec_doc)}
        assert from_app == from_spec

    def test_per_operation_security(self, spec_doc: dict[str, Any]) -> None:
        for method, path, operation in _operations(spec_doc):
            if (method, path) in SECURED_OPERATIONS:
                assert "security" not in operation, (
                    method,
                    path,
                )  # inherits bearerAuth
            else:
                assert operation.get("security") == [], (method, path)

    def test_operations_are_documented(self, spec_doc: dict[str, Any]) -> None:
        operation_ids = []
        for method, path, operation in _operations(spec_doc):
            operation_ids.append(operation["operationId"])
            assert {"safe", "vulnerable"} & set(operation["tags"]), (method, path)
            for raw in operation.get("parameters", []):
                param = _deref(spec_doc, raw)
                assert param["required"] is True and "example" in param, (
                    method,
                    path,
                    param,
                )
        assert len(operation_ids) == len(set(operation_ids))

    def test_register_schema_does_not_declare_role(
        self, spec_doc: dict[str, Any]
    ) -> None:
        schema = spec_doc["components"]["schemas"]["RegisterRequest"]
        assert "role" not in schema["properties"]
        assert schema["additionalProperties"] is False

    def test_all_refs_resolve(self, spec_doc: dict[str, Any]) -> None:
        def walk(node: Any) -> Iterator[str]:
            if isinstance(node, dict):
                if isinstance(node.get("$ref"), str):
                    yield node["$ref"]
                for value in node.values():
                    yield from walk(value)
            elif isinstance(node, list):
                for value in node:
                    yield from walk(value)

        for ref in walk(spec_doc):
            assert ref.startswith("#/")
            _deref(spec_doc, {"$ref": ref})

    def test_examples_drive_successful_baselines(
        self, spec_doc: dict[str, Any], client: Any
    ) -> None:
        schemas = spec_doc["components"]["schemas"]
        login = {
            k: v["example"] for k, v in schemas["LoginRequest"]["properties"].items()
        }
        assert client.post("/api/login", json=login).status_code == 200
        register = {
            k: v["example"] for k, v in schemas["RegisterRequest"]["properties"].items()
        }
        assert client.post("/api/register", json=register).status_code == 201
        user_param = spec_doc["paths"]["/api/users/{user_id}"]["get"]["parameters"][0]
        assert (
            user_param["example"] == 2
        )  # alice's own record: user_b (bob) must not read it

    def test_validates_against_the_openapi_schema(
        self, spec_doc: dict[str, Any]
    ) -> None:
        validator = pytest.importorskip("openapi_spec_validator")
        validator.validate(spec_doc)


# --------------------------------------------------------- expected_findings.yaml


class TestExpectedFindings:
    def test_structure(self, expected: dict[str, Any]) -> None:
        assert expected["schema_version"] == 1
        ids = [
            e["id"]
            for e in expected["expected_findings"] + expected["optional_findings"]
        ]
        assert len(ids) == len(set(ids))
        assert {e["vuln"] for e in expected["expected_findings"]} == set(range(1, 13))
        for entry in expected["expected_findings"]:
            assert entry["kind"] in {"active", "passive"}
            assert entry["check"] in KNOWN_CHECKS, entry["id"]
            Severity(entry["min_severity"])
            Confidence(entry["min_confidence"])
            assert entry["rule_patterns"], entry["id"]
            if entry.get("same_point_as"):
                assert entry["same_point_as"] in ids

    @pytest.mark.parametrize(
        ("entry_id", "rule_ids"),
        [
            ("sqli-login-error", ["sqli.error", "sqli.error_based"]),
            ("sqli-search-error", ["sqli.error"]),
            ("sqli-login-boolean", ["sqli.boolean", "sqli.error"]),
            ("xss-greet-reflected", ["xss.reflected"]),
            ("bola-user-record", ["bola.cross_user", "bola.enumeration", "authz.bola"]),
            ("auth-missing-admin-users", ["auth.missing", "auth_missing"]),
            (
                "sensitive-data-password-hash",
                ["sensitive_data.password", "exposure.sensitive_field"],
            ),
            (
                "secrets-debug-config",
                ["secrets.aws_access_key", "secret.stripe", "exposure.secret"],
            ),
            (
                "mass-assignment-register-role",
                ["mass_assignment.reflected", "mass_assignment"],
            ),
            ("path-traversal-files", ["path_traversal.file_read", "lfi"]),
            (
                "cors-reflected-origin-credentials",
                ["cors.reflected_origin", "misconfig.cors"],
            ),
            (
                "verbose-error-stack-trace",
                ["errors.stack_trace", "verbose_error.stacktrace"],
            ),
            ("open-redirect-next", ["open_redirect", "open_redirect.location"]),
        ],
    )
    def test_plausible_rule_ids_match(
        self, expected: dict[str, Any], entry_id: str, rule_ids: list[str]
    ) -> None:
        entry = next(e for e in expected["expected_findings"] if e["id"] == entry_id)
        for rule_id in rule_ids:
            assert _rule_matches(entry, rule_id), rule_id
        for unrelated in ("headers.missing_csp", "banner.server", "jwt.alg_none"):
            assert not _rule_matches(entry, unrelated), unrelated

    def test_entries_point_at_documented_endpoints(
        self, expected: dict[str, Any], spec_doc: dict[str, Any]
    ) -> None:
        operations = {(m, p): op for m, p, op in _operations(spec_doc)}
        for entry in expected["expected_findings"] + expected["optional_findings"]:
            if entry["path"] is None:
                assert entry["method"] is None
                continue
            operation = operations[(entry["method"], entry["path"])]
            if entry.get("parameter"):
                params = _operation_parameters(spec_doc, operation)
                assert params.get(entry["parameter"]) == entry["location"], entry["id"]

    def test_safe_and_vulnerable_endpoints_partition_the_spec(
        self, expected: dict[str, Any], spec_doc: dict[str, Any]
    ) -> None:
        safe = {(e["method"], e["path"]) for e in expected["safe_endpoints"]}
        vulnerable = {
            (e["method"], e["path"]) for e in expected["expected_findings"] if e["path"]
        }
        assert not safe & vulnerable
        for method, path, operation in _operations(spec_doc):
            tag = "safe" if (method, path) in safe else "vulnerable"
            assert tag in operation["tags"], (method, path)
            if tag == "vulnerable":
                assert (method, path) in vulnerable, (method, path)
        assert safe == {
            ("GET", "/"),
            ("GET", "/api/health"),
            ("GET", "/api/products"),
            ("GET", "/api/safe-search"),
            ("POST", "/api/echo"),
            ("GET", "/api/me"),
        }

    def test_safe_policy_allows_only_host_wide_rules(
        self, expected: dict[str, Any]
    ) -> None:
        allowed = expected["safe_endpoint_policy"]["allowed_rule_patterns"]

        def ok(rule: str) -> bool:
            return any(fnmatch(rule, p) for p in allowed)

        assert (
            ok("headers.missing")
            and ok("cors.reflected_origin")
            and ok("banner.server")
        )
        for rule in ("sqli.error", "xss.reflected", "auth.missing", "bola.cross_user",
                     "mass_assignment.reflected", "secrets.aws", "path_traversal.file"):  # fmt: skip
            assert not ok(rule), rule


# --------------------------------------------------------------- the demo config


class TestDemoConfig:
    @pytest.fixture
    def config(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        monkeypatch.delenv("CHAOS_KITTEN_DEMO_URL", raising=False)
        monkeypatch.delenv("CHAOS_KITTEN_DEMO_SPEC", raising=False)
        notes: list[str] = []
        config = load_config(CONFIG_FILE, notes=notes)
        assert notes == []
        return config

    def test_loads_and_validates(self, config: Any) -> None:
        assert config.version == 1
        assert config.target.base_url == "http://localhost:5000"
        assert (REPO_ROOT / config.target.spec).resolve() == SPEC_FILE
        identities = config.auth.identities
        assert identities["default"].type == "bearer"
        assert identities["default"].token.get_secret_value() == "alice-token"
        assert identities["user_b"].type == "bearer"
        assert identities["user_b"].token.get_secret_value() == "bob-token"
        assert "localhost" in config.safety.allowed_domains
        assert config.safety.destructive_mode is False
        assert set(config.reporting.formats) == {"html", "json", "sarif"}
        assert config.llm.provider == "none"
        assert config.executor.follow_redirects is False

    def test_identities_are_accepted_by_the_lab(self, config: Any, client: Any) -> None:
        for name, username in (("default", "alice"), ("user_b", "bob")):
            token = config.auth.identities[name].token.get_secret_value()
            resp = client.get("/api/me", headers={"Authorization": f"Bearer {token}"})
            assert resp.get_json()["username"] == username

    def test_target_can_be_overridden_by_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CHAOS_KITTEN_DEMO_URL", "http://127.0.0.1:54321")
        assert load_config(CONFIG_FILE).target.base_url == "http://127.0.0.1:54321"


# ---------------------------------------------------- packaging and documentation


class TestPackaging:
    def test_requirements_are_flask_only(self) -> None:
        lines = [
            line.strip()
            for line in (LAB_DIR / "requirements.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        assert len(lines) == 1 and lines[0].lower().startswith("flask")

    def test_dockerfile(self) -> None:
        text = (LAB_DIR / "Dockerfile").read_text(encoding="utf-8")
        assert re.search(r"^FROM python:3\.12-slim\b", text, re.MULTILINE)
        users = re.findall(r"^USER\s+(\S+)", text, re.MULTILINE)
        assert users and users[-1].split(":")[0] not in {"root", "0"}
        assert re.search(r"LAB_HOST=0\.0\.0\.0", text)
        assert 'CMD ["python", "app.py"]' in text
        # the image is built from the repository root (see the Dockerfile header)
        assert "docker build -f examples/demo_api/Dockerfile" in text
        copied: list[str] = []
        for line in re.findall(r"^COPY\s+(.+)$", text, re.MULTILINE):
            for source in line.split()[:-1]:
                assert (REPO_ROOT / source).exists(), source
                copied.append(source.rstrip("/"))
        assert "chaos_kitten/demo" in copied
        assert "examples/demo_api/app.py" in copied

    def test_dockerignore_keeps_the_build_context_small(self) -> None:
        lines = [
            line.strip()
            for line in (LAB_DIR / "Dockerfile.dockerignore")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip() and not line.startswith("#")
        ]
        assert lines[0] == "*"  # allow-list: everything else is excluded
        allowed = {line[1:].rstrip("/") for line in lines if line.startswith("!")}
        assert "chaos_kitten/demo" in allowed
        assert "examples/demo_api/app.py" in allowed
        for path in allowed:
            assert (REPO_ROOT / path).exists(), path

    def test_compose_builds_the_lab_from_the_repository_root(self) -> None:
        compose = yaml.safe_load(
            (REPO_ROOT / "docker-compose.yaml").read_text(encoding="utf-8")
        )
        builds = [
            service["build"]
            for service in compose["services"].values()
            if isinstance(service.get("build"), dict)
            and service["build"].get("dockerfile") == "examples/demo_api/Dockerfile"
        ]
        assert builds and all(build["context"] == "." for build in builds)

    def test_readme_documents_every_vulnerability_and_identity(self) -> None:
        readme = (LAB_DIR / "README.md").read_text(encoding="utf-8")
        for number in range(1, 13):
            assert f"VULN-{number:02d}" in readme, number
        for needle in (
            "alice-token",
            "bob-token",
            "expected_findings.yaml",
            "127.0.0.1",
        ):
            assert needle in readme

    def test_no_generated_artifacts_in_the_lab_dir(self) -> None:
        leftovers = [
            p.name
            for p in LAB_DIR.iterdir()
            if p.suffix in {".db", ".sqlite3"} or p.name == "demo.db"
        ]
        assert leftovers == []


def test_module_documents_how_to_embed(lab: ModuleType) -> None:
    assert lab.__doc__ and "start_lab_server" in lab.__doc__
    assert lab.__file__ is not None
    assert Path(lab.__file__).resolve() == LAB_FILE.resolve()
    assert os.path.basename(lab.__file__) == "lab.py"



# ------------------------------------------------- the chaos_kitten.demo package


class TestDemoPackage:
    """The lab ships as package data; the copies under examples/ stay identical."""

    def test_spec_copies_are_semantically_identical(self) -> None:
        from chaos_kitten.demo import demo_spec_path

        canonical = yaml.safe_load(demo_spec_path().read_text(encoding="utf-8"))
        assert demo_spec_path().resolve() == (DEMO_PKG / "openapi.yaml").resolve()
        assert yaml.safe_load(SPEC_FILE.read_text(encoding="utf-8")) == canonical
        assert json.loads(SPEC_JSON_COPY.read_text(encoding="utf-8")) == canonical

    def test_expected_findings_copies_are_identical(self) -> None:
        from chaos_kitten.demo import expected_findings_path

        canonical = expected_findings_path()
        assert canonical.resolve() == (DEMO_PKG / "expected_findings.yaml").resolve()
        assert canonical.read_bytes() == EXPECTED_FILE.read_bytes()

    def test_the_lab_serves_the_canonical_spec(self, client: Any) -> None:
        from chaos_kitten.demo import demo_spec_path

        resp = client.get("/openapi.yaml")
        assert resp.status_code == 200
        assert yaml.safe_load(resp.get_data(as_text=True)) == yaml.safe_load(
            demo_spec_path().read_text(encoding="utf-8")
        )

    def test_demo_config(self) -> None:
        from chaos_kitten.demo import demo_config, demo_spec_path

        config = demo_config("http://127.0.0.1:54321")
        assert config.target.base_url == "http://127.0.0.1:54321"
        assert Path(config.target.spec or "") == demo_spec_path()
        identities = config.auth.identities
        assert identities["default"].token.get_secret_value() == "alice-token"
        assert identities["user_b"].token.get_secret_value() == "bob-token"
        assert set(config.reporting.formats) == {"html", "json"}
        assert set(config.safety.allowed_domains) <= {"localhost", "127.0.0.1", "::1"}
        assert config.safety.destructive_mode is False
        assert config.llm.provider == "none"
        assert config.executor.follow_redirects is False

    def test_demo_config_defaults_and_overrides(self) -> None:
        from chaos_kitten.demo import DEMO_BASE_URL, demo_config

        assert demo_config().target.base_url == DEMO_BASE_URL == "http://127.0.0.1:5000"
        tuned = demo_config(scan={"intensity": "high"}, safety={"max_requests": 7})
        assert tuned.scan.intensity == "high"
        assert tuned.safety.max_requests == 7
        assert tuned.safety.allowed_domains  # untouched keys survive the merge

    @pytest.mark.parametrize(
        ("url", "loopback"),
        [
            ("http://127.0.0.1:5000", True),
            ("http://localhost:5000", True),
            ("http://[::1]:5000", True),
            ("http://127.1.2.3", True),
            ("http://192.0.2.1:5000", False),
            ("https://example.com", False),
            ("not a url", False),
        ],
    )
    def test_is_loopback_url(self, url: str, loopback: bool) -> None:
        from chaos_kitten.demo import is_loopback_url

        assert is_loopback_url(url) is loopback

    @pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "example.com", "::"])
    def test_run_lab_refuses_non_loopback(
        self, lab: ModuleType, monkeypatch: pytest.MonkeyPatch, host: str
    ) -> None:
        calls: list[Any] = []
        monkeypatch.setattr(lab.Flask, "run", lambda self, **kw: calls.append(kw))
        with pytest.raises(ValueError, match="loopback"):
            lab.run_lab(host, 5000)
        assert calls == []

    @pytest.mark.parametrize("port", [0, -1, 65536])
    def test_run_lab_rejects_bad_ports(self, lab: ModuleType, port: int) -> None:
        with pytest.raises(ValueError, match="port"):
            lab.run_lab("127.0.0.1", port)

    def test_run_lab_serves_remote_hosts_only_when_allowed(
        self, lab: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from chaos_kitten import demo

        calls: list[dict[str, Any]] = []
        banners: list[str] = []
        monkeypatch.setattr(lab.Flask, "run", lambda self, **kw: calls.append(kw))
        monkeypatch.setattr(lab.signal, "signal", lambda sig, fn: None)
        demo.run_lab(
            "0.0.0.0",
            5056,
            allow_remote=True,
            data_dir=tmp_path / "lab",
            announce=banners.append,
        )
        assert calls == [
            {
                "host": "0.0.0.0",
                "port": 5056,
                "debug": False,
                "use_reloader": False,
                "threaded": True,
            }
        ]
        assert banners and "alice-token" in banners[0]

    def test_package_wrappers_build_isolated_apps(self, tmp_path: Path) -> None:
        from chaos_kitten import demo

        app = demo.create_app(tmp_path / "wrapped")
        assert app.test_client().get("/api/health").get_json()["status"] == "ok"
        with demo.start_lab_server(data_dir=tmp_path / "srv") as server:
            with urllib.request.urlopen(server.url + "/api/health", timeout=5) as resp:
                assert json.load(resp)["status"] == "ok"

    def test_missing_flask_raises_dependency_error(self) -> None:
        script = (
            "import sys\n"
            "sys.modules['flask'] = None\n"
            "import chaos_kitten.demo as demo\n"
            "assert demo.demo_spec_path().is_file()\n"  # the package itself works
            "from chaos_kitten.exceptions import DependencyError\n"
            "try:\n"
            "    demo.create_app()\n"
            "except DependencyError as exc:\n"
            "    print('DEPENDENCY', exc)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=REPO_ROOT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "DEPENDENCY" in proc.stdout
        assert "demo" in proc.stdout  # names the extra to install

    def test_importing_the_package_does_not_import_flask(self) -> None:
        script = (
            "import sys\n"
            "import chaos_kitten.demo\n"
            "print('flask' in sys.modules, 'chaos_kitten.config' in sys.modules)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=REPO_ROOT,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.split() == ["False", "False"]


class TestExampleShim:
    """examples/demo_api/app.py keeps `python app.py`, Docker and `flask --app` working."""

    def test_shim_is_thin(self) -> None:
        tree = ast.parse(APP_FILE.read_text(encoding="utf-8"))
        defined = [
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef | ast.ClassDef)
        ]
        assert defined == ["_ensure_package_importable"]
        source = APP_FILE.read_text(encoding="utf-8")
        assert ".route(" not in source and "sqlite3" not in source

    def test_shim_reexports_the_lab(self, lab: ModuleType) -> None:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(sys, "dont_write_bytecode", True)
            spec = importlib.util.spec_from_file_location("kitten_lab_shim", APP_FILE)
            assert spec is not None and spec.loader is not None
            shim = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(shim)
        for name in ("create_app", "start_lab_server", "main", "run_lab", "LabServer"):
            assert getattr(shim, name) is getattr(lab, name), name
        assert shim.__doc__ and "start_lab_server" in shim.__doc__

    def test_shim_runs_outside_an_installed_checkout(self, tmp_path: Path) -> None:
        # `python examples/demo_api/app.py` from a plain checkout (no install):
        # the shim falls back to the repository root on sys.path.
        script = (
            "import runpy, sys\n"
            "sys.argv = ['app.py']\n"
            "sys.path[:] = [p for p in sys.path if 'site-packages' in p or 'lib/python' in p]\n"
            f"mod = runpy.run_path({str(APP_FILE)!r}, run_name='kitten_shim')\n"
            "print(mod['create_app'].__module__)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=tmp_path,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "chaos_kitten.demo.lab"

    def test_flask_cli_discovers_the_app(self) -> None:
        # `flask --app examples/demo_api/app.py run` looks for a create_app factory
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "flask",
                "--app",
                str(APP_FILE),
                "routes",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=REPO_ROOT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "/api/search" in proc.stdout
