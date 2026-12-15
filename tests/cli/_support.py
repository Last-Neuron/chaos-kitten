"""Helpers for the CLI tests: result builders, a fake scan engine, a small spec."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import ScanResult, ScanStats, ScanStatus

TARGET = "http://127.0.0.1:9"  # never contacted: the engine is faked

SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Kitten Test API", "version": "1.0.0"},
    "paths": {
        "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users/{id}": {
            "get": {
                "security": [{"bearer": []}],
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/search": {
            "get": {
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
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}


def write_spec(path: Path, spec: dict[str, Any] | None = None) -> Path:
    path.write_text(json.dumps(spec or SPEC, indent=2), encoding="utf-8")
    return path


def make_finding(
    severity: Severity = Severity.HIGH,
    *,
    rule_id: str = "sqli.error",
    title: str = "Error-based SQL injection",
    method: str | None = "GET",
    path: str | None = "/search",
    parameter: str | None = "q",
    confidence: Confidence = Confidence.FIRM,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category="injection",
        severity=severity,
        confidence=confidence,
        description="A database error appeared.",
        method=method,
        path=path,
        parameter=parameter,
        evidence=Evidence(summary="SQL error signature in the response"),
        remediation="Use parameterised queries.",
    )


def make_result(
    *,
    status: ScanStatus = ScanStatus.COMPLETED,
    findings: list[Finding] | None = None,
    errors: list[str] | None = None,
    scan_id: str = "20261213-101500-abc123",
    target: str = TARGET,
    spec_source: str | None = None,
) -> ScanResult:
    found = list(findings or [])
    by_severity = {s.value: 0 for s in Severity}
    for f in found:
        by_severity[f.severity.value] += 1
    return ScanResult(
        id=scan_id,
        status=status,
        target=target,
        spec_source=spec_source,
        api_title="Kitten Test API",
        started_at=datetime(2026, 12, 13, 10, 15, tzinfo=timezone.utc),
        finished_at=datetime(2026, 12, 13, 10, 16, tzinfo=timezone.utc),
        findings=found,
        errors=list(errors or []),
        stats=ScanStats(
            endpoints=3,
            attack_cases=12,
            requests_sent=40,
            findings=len(found),
            by_severity=by_severity,
            duration_s=1.5,
        ),
    )


@dataclass
class FakeEngineRecorder:
    """Captures what the CLI passed to the engine factory."""

    configs: list[ChaosKittenConfig] = field(default_factory=list)
    kwargs: list[dict[str, Any]] = field(default_factory=list)
    engines: list[FakeEngine] = field(default_factory=list)

    @property
    def config(self) -> ChaosKittenConfig:
        assert self.configs, "the engine was never created"
        return self.configs[-1]


class FakeEngine:
    """Emits a realistic event sequence and returns a canned result."""

    def __init__(
        self,
        config: ChaosKittenConfig,
        result: ScanResult,
        *,
        events: Any,
        raise_interrupt: bool = False,
        on_run: Callable[[FakeEngine], None] | None = None,
        **kwargs: Any,
    ) -> None:
        self.config = config
        self.scan_id = result.id
        self._result = result
        self.events = events
        self.kwargs = kwargs
        self.cancelled = False
        self.raise_interrupt = raise_interrupt
        self.on_run = on_run
        self.result: ScanResult | None = None

    async def run(self) -> ScanResult:
        bus = self.events
        await bus.emit(
            "scan.started",
            {
                "target": self.config.target.base_url,
                "endpoints": 3,
                "profiles": ["sqli", "xss"],
            },
        )
        await bus.emit("phase.started", {"phase": "discovery"})
        await bus.emit(
            "phase.finished", {"phase": "discovery", "duration_s": 0.1, "endpoints": 3}
        )
        await bus.emit("phase.started", {"phase": "active", "total": 12})
        await bus.emit(
            "phase.progress",
            {"phase": "active", "done": 6, "total": 12, "requests": 20},
        )
        for finding in self._result.findings:
            await bus.emit("finding", finding.model_dump(mode="json"))
        await bus.emit("log", {"level": "info", "message": "halfway there"})
        if self.on_run is not None:
            self.on_run(self)
        if self.raise_interrupt:
            raise KeyboardInterrupt
        await bus.emit("phase.finished", {"phase": "active", "duration_s": 1.0})
        await bus.emit(
            "scan.finished",
            {
                "status": self._result.status.value,
                "stats": self._result.stats.model_dump(),
            },
        )
        self.result = self._result
        return self._result

    def cancel(self) -> None:
        self.cancelled = True


def fake_factory(
    recorder: FakeEngineRecorder,
    result: ScanResult,
    **engine_kwargs: Any,
) -> Callable[..., FakeEngine]:
    def factory(config: ChaosKittenConfig, **kwargs: Any) -> FakeEngine:
        recorder.configs.append(config)
        recorder.kwargs.append(kwargs)
        engine = FakeEngine(config, result, events=kwargs["events"], **engine_kwargs)
        recorder.engines.append(engine)
        return engine

    return factory
