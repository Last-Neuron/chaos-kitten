"""Helpers shared by the MCP server tests (fake DNS, result inspection)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.scanner import ExecutorFactory
from chaos_kitten.engine.store import RunStore
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import (
    Exchange,
    RequestRecord,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.models.scan import ScanResult, ScanStatus
from tests.mcp_server._target import FORBIDDEN, HOSTILE, INSTRUCTION, PADDING

#: Scan settings that keep a real scan of the test target fast.
FAST_SCAN_DEFAULTS: dict[str, Any] = {
    "executor": {
        "rate_limit": 1000,
        "burst": 1000,
        "max_concurrency": 8,
        "per_host_concurrency": 8,
        "timeout": {"connect": 2, "read": 10, "total": 15},
        "retry": {"max_retries": 0, "base_backoff": 0.0, "jitter": False},
    },
    "reporting": {"min_confidence": "tentative"},
}


class FakeResolver:
    """``resolver(host, port)`` answering from a table (unknown names fail like DNS)."""

    def __init__(self, table: dict[str, list[str]] | None = None) -> None:
        self.table = dict(table or {})
        self.calls: list[str] = []

    async def __call__(self, host: str, port: int) -> list[str]:
        self.calls.append(host)
        if host not in self.table:
            raise OSError(-2, "Name or service not known")
        return list(self.table[host])


def assert_clean(value: Any) -> None:
    """No forbidden control/invisible character anywhere in a tool result."""
    text = json.dumps(value, ensure_ascii=False)
    for char in FORBIDDEN:
        assert char not in text, f"{char!r} leaked into a tool result"


def untrusted_strings(
    value: Any, *, inside: bool = False
) -> Iterator[tuple[bool, str]]:
    """Every string of a tool result, with whether it sits under ``untrusted_target_data``."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from untrusted_strings(
                item, inside=inside or key == "untrusted_target_data"
            )
    elif isinstance(value, list):
        for item in value:
            yield from untrusted_strings(item, inside=inside)
    elif isinstance(value, str):
        yield inside, value


# ------------------------------------------------------------ hostile findings

PROFILE_REMEDIATION = "Use parameterized queries."
PROFILE_REFERENCE = "https://cwe.mitre.org/data/definitions/89.html"


def exchange(body: str, *, payload: str = "'") -> Exchange:
    return Exchange(
        spec=RequestSpec(method="GET", path="/items"),
        request=RequestRecord(
            method="GET",
            url=f"http://127.0.0.1:8000/items?q={payload}",
            headers=[
                ("Authorization", "Bearer real-secret-token"),
                ("X-Injected", HOSTILE),
            ],
            body=HOSTILE,
        ),
        response=ResponseRecord(
            status=500,
            headers=[("Set-Cookie", "session=abc123"), ("X-Agent-Note", HOSTILE)],
            body=body,
            elapsed_ms=12.3456,
        ),
    )


def hostile_finding(**over: object) -> Finding:
    options: dict[str, object] = {
        "rule_id": "sqli.error-based",
        "title": f"SQL injection {HOSTILE}",
        "category": "injection",
        "severity": Severity.CRITICAL,
        "confidence": Confidence.FIRM,
        "description": f"The parameter leaks errors. {HOSTILE}",
        "method": "GET",
        "path": f"/items/{HOSTILE}",
        "parameter": f"q{HOSTILE}",
        "location": ParamLocation.QUERY,
        "payload": "'",
        "evidence": Evidence(
            summary=f"database error {HOSTILE}",
            matched=[f"sqlite3.OperationalError {HOSTILE}"] * 30,
            exchanges=[exchange(f"{HOSTILE}\n{PADDING}") for _ in range(5)],
            baseline=exchange("ok"),
        ),
        "remediation": PROFILE_REMEDIATION,
        "references": [PROFILE_REFERENCE, f"http://evil.example/{HOSTILE}"],
        "cwe": ["CWE-89"],
        "owasp": ["API8:2023"],
        "profile_id": "sqli",
    }
    options.update(over)
    return Finding.model_validate(options)


def save_scan(
    data_dir: Path,
    *,
    scan_id: str = "20261215-101010-abcdef",
    status: ScanStatus = ScanStatus.COMPLETED,
) -> ScanResult:
    findings = [
        hostile_finding(),
        hostile_finding(rule_id="info.rule", severity=Severity.INFO),
        hostile_finding(rule_id="medium.rule", severity=Severity.MEDIUM),
    ]
    result = ScanResult(
        id=scan_id,
        status=status,
        target="http://127.0.0.1:8000",
        api_title=f"Shop {INSTRUCTION}\u202e",
        findings=findings,
    )
    RunStore(data_dir).save_result(result)
    return result


# ---------------------------------------------------------------- fake engines


class FakeEngine:
    """Stands in for ScanEngine: runs until released or cancelled."""

    def __init__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        stubborn: bool = False,
    ) -> None:
        self.config = config
        self.store = store
        self.events = events
        self.scan_id = scan_id
        self.stubborn = stubborn
        self.release = asyncio.Event()
        self.cancelled = False
        self._result: ScanResult | None = None

    @property
    def result(self) -> ScanResult | None:
        return self._result

    async def run(self) -> ScanResult:
        self.events.emit_nowait("phase.started", {"phase": "active"})
        self.events.emit_nowait(
            "phase.progress", {"done": 1, "total": 4, "requests": 7}
        )
        try:
            await self.release.wait()
        finally:
            status = ScanStatus.CANCELLED if self.cancelled else ScanStatus.COMPLETED
            self._result = ScanResult(
                id=self.scan_id,
                target=self.config.target.base_url,
                status=status,
                findings=[hostile_finding()],
            )
            await asyncio.to_thread(self.store.save_result, self._result)
        return self._result

    def cancel(self) -> None:
        self.cancelled = True
        if not self.stubborn:
            self.release.set()


class FakeEngines:
    """An engine factory that remembers the engines it built."""

    def __init__(self, *, stubborn: bool = False) -> None:
        self.engines: list[FakeEngine] = []
        self.stubborn = stubborn

    def __call__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        executor_factory: ExecutorFactory,
    ) -> FakeEngine:
        engine = FakeEngine(
            config, store=store, events=events, scan_id=scan_id, stubborn=self.stubborn
        )
        self.engines.append(engine)
        return engine
