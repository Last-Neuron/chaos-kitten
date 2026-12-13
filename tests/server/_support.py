"""Shared helpers for the server tests: a scriptable fake engine, findings and a fake target.

Nothing here opens a socket: the API is driven through ``httpx.ASGITransport``
and the real engine (in the end-to-end test) talks to :class:`FakeTarget`
through ``httpx.MockTransport``.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.store import RunStore
from chaos_kitten.http import HttpExecutor
from chaos_kitten.llm.base import LLMAssistant
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStats, ScanStatus

TARGET = "http://api.test"

OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Kitten Test API", "version": "1.2.3"},
    "paths": {
        "/health": {
            "get": {"summary": "Liveness", "responses": {"200": {"description": "ok"}}}
        },
        "/items": {
            "get": {
                "summary": "Search items",
                "parameters": [
                    {
                        "name": "q",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/me": {
            "get": {
                "summary": "Current user",
                "security": [{"bearer": []}],
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}

SPEC_TEXT = json.dumps(OPENAPI_SPEC)


def make_finding(
    rule_id: str = "sqli.error",
    *,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.FIRM,
    category: str = "injection",
    path: str = "/items",
    parameter: str = "q",
    title: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title or f"{rule_id} in {path}",
        category=category,
        severity=severity,
        confidence=confidence,
        description=f"Detected {rule_id}.",
        method="GET",
        path=path,
        parameter=parameter,
        location=ParamLocation.QUERY,
        payload="'",
        evidence=Evidence(summary="signature in response", matched=["sqlite3"]),
        remediation="Use parameterized queries.",
        cwe=["CWE-89"] if rule_id.startswith("sqli") else ["CWE-79"],
        owasp=["API8:2023"],
        profile_id=rule_id.split(".")[0],
    )


DEFAULT_FINDINGS: tuple[Finding, ...] = (
    make_finding("sqli.error"),
    make_finding(
        "xss.reflected",
        severity=Severity.MEDIUM,
        confidence=Confidence.TENTATIVE,
        category="xss",
        path="/search",
        parameter="term",
    ),
    make_finding(
        "headers.missing",
        severity=Severity.LOW,
        confidence=Confidence.CERTAIN,
        category="misconfiguration",
        path="/health",
        parameter="",
        title="Missing security headers",
    ),
)


@dataclass
class Script:
    """What a :class:`FakeEngine` does."""

    findings: tuple[Finding, ...] = DEFAULT_FINDINGS
    status: ScanStatus = ScanStatus.COMPLETED
    gate: asyncio.Event | None = None  # finish only once set (or on cancel)
    progress_events: int = 2
    api_title: str | None = "Kitten Test API"
    crash: Exception | None = None  # raised by run()


class FakeEngine:
    """Behaves like :class:`ScanEngine` towards the store and the event bus."""

    def __init__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        llm: LLMAssistant | None,
        script: Script,
    ) -> None:
        self.config = config
        self.store = store
        self.events = events
        self.scan_id = scan_id
        self.name = name
        self.llm = llm
        self.script = script
        self.cancel_called = False
        self.started = asyncio.Event()
        self._cancelled = asyncio.Event()
        events.scan_id = scan_id

    def cancel(self) -> None:
        self.cancel_called = True
        self._cancelled.set()

    async def run(self) -> ScanResult:
        if self.script.crash is not None:
            raise self.script.crash
        result = ScanResult(
            id=self.scan_id,
            name=self.name,
            status=ScanStatus.RUNNING,
            target=self.config.target.base_url,
            spec_source=self.config.target.spec,
            api_title=self.script.api_title,
        )
        await asyncio.to_thread(
            self.store.create, self.scan_id, self.config, result=result
        )
        store = self.store

        async def persist(event: ScanEvent) -> None:
            await asyncio.to_thread(store.append_event, event)

        unsubscribe = self.events.subscribe(persist)
        await self.events.emit(
            "scan.started", {"target": result.target, "endpoints": 3}
        )
        await self.events.emit("phase.started", {"phase": "active", "total": 3})
        for i in range(self.script.progress_events):
            await self.events.emit(
                "phase.progress", {"phase": "active", "done": i + 1, "total": 3}
            )
        for finding in self.script.findings:
            await asyncio.to_thread(store.append_finding, self.scan_id, finding)
            await self.events.emit(
                "finding", finding.model_dump(mode="json", exclude={"evidence"})
            )
        self.started.set()
        if self.script.gate is not None and not self._cancelled.is_set():
            gate_wait = asyncio.ensure_future(self.script.gate.wait())
            cancel_wait = asyncio.ensure_future(self._cancelled.wait())
            await asyncio.wait(
                {gate_wait, cancel_wait}, return_when=asyncio.FIRST_COMPLETED
            )
            gate_wait.cancel()
            cancel_wait.cancel()
        status = ScanStatus.CANCELLED if self.cancel_called else self.script.status
        stats = ScanStats(
            endpoints=3, requests_sent=12, findings=len(self.script.findings)
        )
        for finding in self.script.findings:
            stats.by_severity[finding.severity.value] += 1
        final = result.model_copy(
            update={
                "status": status,
                "findings": list(self.script.findings),
                "finished_at": datetime.now(timezone.utc),
                "stats": stats,
            }
        )
        await asyncio.to_thread(store.save_result, final)
        await self.events.emit(
            "scan.finished",
            {"status": status.value, "stats": stats.model_dump(mode="json")},
        )
        await self.events.drain(5.0)
        unsubscribe()
        await asyncio.to_thread(store.release, self.scan_id)
        return final


@dataclass
class FakeEngineFactory:
    """An ``EngineFactory`` producing :class:`FakeEngine`\\ s; records configs and engines."""

    script: Script = field(default_factory=Script)
    scripts: dict[int, Script] = field(default_factory=dict)  # per submission index
    engines: list[FakeEngine] = field(default_factory=list)
    configs: list[ChaosKittenConfig] = field(default_factory=list)
    fail_with: Exception | None = None

    def __call__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        llm: LLMAssistant | None,
    ) -> FakeEngine:
        if self.fail_with is not None:
            raise self.fail_with
        script = self.scripts.get(len(self.engines), self.script)
        engine = FakeEngine(
            config,
            store=store,
            events=events,
            scan_id=scan_id,
            name=name,
            llm=llm,
            script=script,
        )
        self.engines.append(engine)
        self.configs.append(config)
        return engine


def no_llm(_config: ChaosKittenConfig) -> None:
    return None


# ---------------------------------------------------------------- fake target


class FakeTarget:
    """A tiny vulnerable API: ``GET /items?q='`` leaks an SQL error."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/health":
            return _json({"status": "ok"})
        if path == "/items":
            q = request.url.params.get("q", "")
            if "'" in q:
                return httpx.Response(
                    500,
                    text='sqlite3.OperationalError: unrecognized token: "\'"',
                    headers={"content-type": "text/plain"},
                )
            return _json({"items": [{"id": 1, "name": "yarn"}]})
        if path == "/me":
            return _json({"error": "unauthorized"}, 401)
        return _json({"error": "not found"}, 404)


def _json(payload: Any, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status, text=json.dumps(payload), headers={"content-type": "application/json"}
    )


def executor_factory_for(
    target: Callable[[httpx.Request], Any],
) -> Callable[..., HttpExecutor]:
    def build(config: ChaosKittenConfig, **kwargs: Any) -> HttpExecutor:
        return HttpExecutor(config, transport=httpx.MockTransport(target), **kwargs)

    return build


# ------------------------------------------------------------------- parsing


@dataclass
class SseMessage:
    id: str | None
    event: str | None
    data: str

    def json(self) -> Any:
        return json.loads(self.data)


def parse_sse(text: str) -> list[SseMessage]:
    """Split an SSE body into messages (comments dropped)."""
    out: list[SseMessage] = []
    for block in text.split("\n\n"):
        fields: dict[str, list[str]] = {}
        for line in block.split("\n"):
            if not line or line.startswith(":"):
                continue
            name, _, value = line.partition(":")
            fields.setdefault(name, []).append(
                value[1:] if value.startswith(" ") else value
            )
        if "data" in fields:
            out.append(
                SseMessage(
                    id=fields["id"][-1] if "id" in fields else None,
                    event=fields["event"][-1] if "event" in fields else None,
                    data="\n".join(fields["data"]),
                )
            )
    return out


@dataclass
class RawResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


async def asgi_request(
    app: Callable[..., Any],
    method: str,
    raw_path: bytes,
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    body_chunks: list[bytes] | None = None,
    path: str | None = None,
) -> RawResponse:
    """Call an ASGI app with an exact (unnormalized) path and raw headers.

    httpx normalizes ``..`` segments and header values, so traversal and
    malformed-header tests talk to the app directly.
    """
    decoded = path if path is not None else raw_path.split(b"?")[0].decode("latin-1")
    query = raw_path.split(b"?", 1)[1] if b"?" in raw_path else b""
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": decoded,
        "raw_path": raw_path.split(b"?")[0],
        "query_string": query,
        "root_path": "",
        "headers": headers if headers is not None else [(b"host", b"127.0.0.1:8484")],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8484),
        "state": {},
    }
    chunks = list(body_chunks or [b""])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if chunks:
            chunk = chunks.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}
        await asyncio.sleep(3600)  # pragma: no cover - never reached in tests
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    return RawResponse(
        status=start["status"],
        headers={
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in start["headers"]
        },
        body=body,
    )


def iter_lines(path: Path) -> Iterator[dict[str, Any]]:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield json.loads(line)


__all__ = [
    "DEFAULT_FINDINGS",
    "OPENAPI_SPEC",
    "RawResponse",
    "SPEC_TEXT",
    "TARGET",
    "FakeEngine",
    "FakeEngineFactory",
    "FakeTarget",
    "Script",
    "SseMessage",
    "asgi_request",
    "executor_factory_for",
    "iter_lines",
    "make_finding",
    "no_llm",
    "parse_sse",
]
