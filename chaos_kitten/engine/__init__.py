"""The scan engine: phases, events and the persistent run store.

* :class:`ScanEngine` — runs one scan and returns a :class:`~chaos_kitten.models.ScanResult`;
* :class:`EventBus` — progress events with replay (CLI progress, dashboard SSE);
* :class:`RunStore` / :class:`ScanSummary` — scan history on disk
  (``<data_dir>/scans/<id>/``);
* :func:`data_dir`, :func:`new_scan_id` — data directory and scan id helpers;
* :class:`EngineContext`, :class:`Phase` — what engine phases implement and
  receive (:mod:`chaos_kitten.engine.phases`).
"""

from __future__ import annotations

from chaos_kitten.engine.context import CaseContext, EngineContext
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.findings import FindingSet, merge_findings
from chaos_kitten.engine.paths import data_dir, is_valid_scan_id, new_scan_id
from chaos_kitten.engine.phases import Phase, default_phases, register_phase
from chaos_kitten.engine.scanner import ExecutorFactory, ScanEngine
from chaos_kitten.engine.store import (
    RunStore,
    ScanNotFoundError,
    ScanSummary,
    StoreError,
    redact_config,
)

__all__ = [
    "CaseContext",
    "EngineContext",
    "EventBus",
    "ExecutorFactory",
    "FindingSet",
    "Phase",
    "RunStore",
    "ScanEngine",
    "ScanNotFoundError",
    "ScanSummary",
    "StoreError",
    "data_dir",
    "default_phases",
    "is_valid_scan_id",
    "merge_findings",
    "new_scan_id",
    "redact_config",
    "register_phase",
]
