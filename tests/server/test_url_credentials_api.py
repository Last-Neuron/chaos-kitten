"""URL credentials through the API: sent to the target, never stored or shown.

A real scan (the real engine against an in-process fake target) is submitted
with ``user:password@`` in the target and the spec URL. The target requires
those credentials and reflects them in an error page; nothing the API returns
and nothing written to disk may contain the passwords or the Basic tokens.
The passwords are placeholders, not real secrets.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from pathlib import Path

import httpx
import pytest

from tests.server._support import SPEC_TEXT, executor_factory_for, parse_sse
from tests.server.conftest import HarnessFactory

TARGET_PASSWORD = "PLACEHOLDER-TARGET-PASS"
SPEC_PASSWORD = "PLACEHOLDER-SPEC-PASS"


def token(user: str, password: str) -> str:
    return base64.b64encode(f"{user}:{password}".encode()).decode()


ALICE = token("alice", TARGET_PASSWORD)
BOB = token("bob", SPEC_PASSWORD)
FORBIDDEN = (TARGET_PASSWORD, SPEC_PASSWORD, ALICE, BOB)


class GuardedTarget:
    """``api.test`` wants Alice, ``specs.test`` wants Bob; ``/items`` echoes both."""

    def __init__(self) -> None:
        self.auth: list[tuple[str, str, str | None]] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        sent = request.headers.get("authorization")
        self.auth.append((request.url.host, request.url.path, sent))
        if request.url.host == "specs.test":
            if sent != f"Basic {BOB}":
                return httpx.Response(401, text="spec needs Bob")
            return httpx.Response(
                200, text=SPEC_TEXT, headers={"content-type": "application/json"}
            )
        if sent != f"Basic {ALICE}":
            return httpx.Response(401, json={"error": "unauthorized"})
        if request.url.path == "/items" and "'" in request.url.params.get("q", ""):
            return httpx.Response(
                500,
                text=(
                    'sqlite3.OperationalError: unrecognized token: "\'" '
                    f"(request authorization: {sent}; password {TARGET_PASSWORD})"
                ),
                headers={"content-type": "text/plain"},
            )
        if request.url.path == "/items":
            return httpx.Response(200, json={"items": [{"id": 1}]})
        return httpx.Response(200, json={"status": "ok"})


def assert_clean(where: str, text: str) -> None:
    for secret in FORBIDDEN:
        assert secret not in text, f"{where} leaks a credential"


async def test_url_credentials_are_used_but_never_persisted_or_shown(
    make_harness: HarnessFactory, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    target = GuardedTarget()
    harness = await make_harness(
        manager_kwargs={
            "engine_factory": None,
            "executor_factory": executor_factory_for(target),
        }
    )
    created = await harness.client.post(
        "/api/v1/scans",
        json={
            "name": "userinfo",
            "target": f"http://alice:{TARGET_PASSWORD}@api.test",
            "spec_url": f"http://bob:{SPEC_PASSWORD}@specs.test/openapi.json",
            "profiles": ["sqli"],
            "intensity": "low",
            "safety": {"allowed_domains": ["api.test", "specs.test"]},
            "executor": {"rate_limit": 1000, "retry": {"max_retries": 0}},
            "llm": {"provider": "none"},
        },
    )
    assert created.status_code == 202, created.text
    assert_clean("the submit response", created.text)
    scan_id = created.json()["id"]
    events = await asyncio.wait_for(
        harness.client.get(f"/api/v1/scans/{scan_id}/events"), timeout=120
    )
    assert parse_sse(events.text)[-1].event == "scan.finished"

    # The credentials were really used, each only on its own origin.
    assert ("specs.test", "/openapi.json", f"Basic {BOB}") in target.auth
    hosts = {host: sent for host, _path, sent in target.auth}
    assert hosts == {"specs.test": f"Basic {BOB}", "api.test": f"Basic {ALICE}"}

    detail = await harness.client.get(f"/api/v1/scans/{scan_id}")
    result = detail.json()
    assert result["status"] == "completed", result.get("errors")
    assert result["target"] == "http://api.test"
    assert result["spec_source"] == "http://specs.test/openapi.json"
    assert any(f["category"] == "injection" for f in result["findings"])

    responses = {
        "events": events.text,
        "detail": detail.text,
        "list": (await harness.client.get("/api/v1/scans")).text,
        "findings": (
            await harness.client.get(f"/api/v1/scans/{scan_id}/findings")
        ).text,
    }
    for fmt in ("html", "json", "sarif", "markdown", "junit"):
        report = await harness.client.get(
            f"/api/v1/scans/{scan_id}/report", params={"format": fmt}
        )
        assert report.status_code == 200, (fmt, report.text[:200])
        responses[f"{fmt} report"] = report.text
    # The evidence kept the reflected error page, with the credentials masked.
    assert "request authorization: Basic [REDACTED]" in responses["detail"]
    for where, text in responses.items():
        assert_clean(where, text)

    files = [p for p in harness.store.path(scan_id).rglob("*") if p.is_file()]
    assert {p.name for p in files} >= {"scan.json", "config.json", "events.jsonl"}
    for path in files:
        assert_clean(str(path), path.read_text(encoding="utf-8", errors="replace"))
    assert_clean("the server log", caplog.text)
