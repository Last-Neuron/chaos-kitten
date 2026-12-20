"""A cancel that lands while the real engine is still setting up its run directory.

The engine creates the run directory in a worker thread; a cancel arriving
during that ``await`` used to leave the reserved ``pending`` result (and no
``scan.finished`` in ``events.jsonl``) behind, so the dashboard showed a
cancelled scan as pending forever. The manager now settles such scans, and
the store never lets a late non-final save overwrite the final result.
"""

from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine import store as store_module
from chaos_kitten.engine.store import is_stale_settlement
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.server import ScanManager, ServerRunStore
from chaos_kitten.server.schemas import ScanRequest
from tests.server._support import (
    SPEC_TEXT,
    TARGET,
    FakeTarget,
    executor_factory_for,
    no_llm,
)


class SlowCreateStore(ServerRunStore):
    """Blocks the engine's ``create`` (its first setup step) until released."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.entered = threading.Event()
        self.release_create = threading.Event()

    def create(
        self,
        scan_id: str,
        config: ChaosKittenConfig,
        *,
        result: ScanResult | None = None,
    ) -> Path:
        self.entered.set()
        if not self.release_create.wait(10):  # pragma: no cover - test hang guard
            raise TimeoutError("create was never released")
        return super().create(scan_id, config, result=result)


async def test_cancel_during_engine_setup_settles_the_scan(tmp_path: Path) -> None:
    store = SlowCreateStore(tmp_path / "data")
    manager = ScanManager(
        store,
        executor_factory=executor_factory_for(FakeTarget()),
        llm_factory=no_llm,
    )
    request = ScanRequest.model_validate(
        {
            "target": TARGET,
            "spec_content": SPEC_TEXT,
            "profiles": ["sqli"],
            "intensity": "low",
            "llm": {"provider": "none"},
        }
    )
    try:
        # reserve() calls RunStore.create directly, so only the engine's own
        # create (its first setup step) waits at the gate.
        summary = await manager.submit(request)
        scan_id = summary.id
        managed = manager.get(scan_id)
        assert managed is not None
        await asyncio.wait_for(asyncio.to_thread(store.entered.wait, 10), 15)

        await manager.cancel(scan_id)
        await asyncio.wait_for(managed.done.wait(), 30)

        result = store.load_result(scan_id)
        assert result.status is ScanStatus.CANCELLED
        events = store.load_events(scan_id)
        assert events and events[-1].type == "scan.finished"
        assert events[-1].data["status"] == "cancelled"
        assert not store.is_live(scan_id)

        # The engine's blocked worker thread finishes now and writes its
        # initial "running" result: it must not resurrect the scan.
        store.release_create.set()
        for _ in range(200):
            await asyncio.sleep(0.01)
        assert store.load_result(scan_id).status is ScanStatus.CANCELLED
    finally:
        store.release_create.set()
        await manager.shutdown(timeout=5.0)


def _result(scan_id: str, status: ScanStatus) -> ScanResult:
    return ScanResult(
        id=scan_id,
        status=status,
        target=TARGET,
        started_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def test_store_never_downgrades_a_final_result(tmp_path: Path) -> None:
    store = ServerRunStore(tmp_path / "data")
    config: Any = ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}})
    scan_id = "20261201-000000-abcdef"
    store.reserve(scan_id, config, _result(scan_id, ScanStatus.PENDING))
    store.save_result(_result(scan_id, ScanStatus.RUNNING))
    assert store.load_result(scan_id).status is ScanStatus.RUNNING
    store.save_result(_result(scan_id, ScanStatus.COMPLETED))
    store.save_result(_result(scan_id, ScanStatus.RUNNING))  # late write: ignored
    assert store.load_result(scan_id).status is ScanStatus.COMPLETED
    # A deleted scan id can be used again from scratch.
    assert store.delete(scan_id)
    store.reserve(scan_id, config, _result(scan_id, ScanStatus.PENDING))
    store.save_result(_result(scan_id, ScanStatus.RUNNING))
    assert store.load_result(scan_id).status is ScanStatus.RUNNING


def test_store_drops_a_stale_settlement_after_the_final_result(tmp_path: Path) -> None:
    """Backstop for the GET-while-finishing race: a reader's "interrupted"
    INCOMPLETE that arrives after this process saved the final result is ignored."""
    store = ServerRunStore(tmp_path / "data")
    config: Any = ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}})
    scan_id = "20261201-000000-abcdee"
    store.reserve(scan_id, config, _result(scan_id, ScanStatus.RUNNING))
    store.save_result(_result(scan_id, ScanStatus.COMPLETED))
    stale = _result(scan_id, ScanStatus.INCOMPLETE).model_copy(
        update={"errors": [store_module._STALE_MESSAGE]}
    )
    assert is_stale_settlement(stale)
    store.save_result(stale)
    assert store.load_result(scan_id).status is ScanStatus.COMPLETED
    # Another INCOMPLETE (e.g. a scan that hit its time budget) is a real result.
    other = ServerRunStore(tmp_path / "other")
    other.reserve(scan_id, config, _result(scan_id, ScanStatus.RUNNING))
    other.save_result(_result(scan_id, ScanStatus.INCOMPLETE))
    assert other.load_result(scan_id).status is ScanStatus.INCOMPLETE


def test_settling_a_dead_scan_through_the_server_store_does_not_deadlock(
    tmp_path: Path,
) -> None:
    """RunStore._settle saves under the store lock; ServerRunStore shares that lock."""
    store = ServerRunStore(tmp_path / "data")
    config: Any = ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}})
    scan_id = "20261201-000000-abcded"
    store.reserve(scan_id, config, _result(scan_id, ScanStatus.RUNNING))
    store.release(scan_id)  # the owner is gone
    outcome: list[ScanStatus] = []
    worker = threading.Thread(
        target=lambda: outcome.append(store.load_result(scan_id).status)
    )
    worker.start()
    worker.join(timeout=10)
    assert not worker.is_alive()
    assert outcome == [ScanStatus.INCOMPLETE]
