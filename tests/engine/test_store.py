"""RunStore: layout, atomic writes, round trips, corrupt files, stale scans, redaction."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from chaos_kitten.engine.paths import (
    DATA_DIR_ENV,
    data_dir,
    is_valid_scan_id,
    new_scan_id,
)
from chaos_kitten.engine.store import (
    CONFIG_FILE,
    OWNER_FILE,
    SCAN_FILE,
    STALE_AFTER,
    SUMMARY_FILE,
    RunStore,
    ScanNotFoundError,
    ScanSummary,
    StoreError,
    redact_config,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import (
    EndpointCoverage,
    ScanEvent,
    ScanResult,
    ScanStats,
    ScanStatus,
)
from tests.engine._support import make_config

SECRET = "s3cr3t-token-value-123"


def _config() -> object:
    return make_config(
        target={
            "base_url": "http://api.test",
            "headers": {"X-Api-Key": SECRET, "X-Trace": "ok"},
        },
        auth={
            "identities": {
                "default": {"type": "bearer", "token": SECRET},
                "user_b": {"type": "basic", "username": "bob", "password": SECRET},
            }
        },
        executor={"proxy": f"http://user:{SECRET}@proxy.local:8080"},
    )


def _result(
    scan_id: str, *, status: ScanStatus = ScanStatus.COMPLETED, minutes: int = 0
) -> ScanResult:
    return ScanResult(
        id=scan_id,
        status=status,
        target="http://api.test",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc)
        + timedelta(minutes=minutes),
        findings=[_finding("a")],
    )


def _finding(rule: str, confidence: Confidence = Confidence.FIRM) -> Finding:
    return Finding(
        rule_id=f"test.{rule}",
        title=rule,
        category="test",
        severity=Severity.HIGH,
        confidence=confidence,
        evidence=Evidence(summary="s"),
    )


def _store(tmp_path: Path, *, alive: bool = True) -> RunStore:
    return RunStore(tmp_path / "home", pid_alive=lambda pid: alive, hostname="here")


# -------------------------------------------------------------------- paths


def test_data_dir_resolution(tmp_path: Path) -> None:
    assert data_dir(tmp_path / "x") == tmp_path / "x"
    assert data_dir(env={DATA_DIR_ENV: str(tmp_path / "env")}) == tmp_path / "env"
    assert (
        data_dir(tmp_path / "flag", env={DATA_DIR_ENV: str(tmp_path / "env")})
        == tmp_path / "flag"
    )
    assert "chaos-kitten" in str(data_dir(env={}))


def test_scan_ids() -> None:
    scan_id = new_scan_id(datetime(2026, 12, 8, 6, 53, tzinfo=timezone.utc))
    assert scan_id.startswith("20261208-065300-") and len(scan_id) == 22
    assert new_scan_id() != new_scan_id()
    assert is_valid_scan_id(scan_id)
    for bad in ("", "..", "../x", "a/b", ".hidden", "x" * 200, "a\\b"):
        assert not is_valid_scan_id(bad), bad


def test_paths_reject_traversal(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(ScanNotFoundError):
        store.path("../../etc")
    assert store.exists("../x") is False
    assert store.delete("../x") is False


# ------------------------------------------------------------- round trips


def test_create_writes_layout_and_redacted_config(tmp_path: Path) -> None:
    store = _store(tmp_path)
    directory = store.create(
        "s1", _config(), result=_result("s1", status=ScanStatus.RUNNING)
    )  # type: ignore[arg-type]
    for name in (SCAN_FILE, SUMMARY_FILE, CONFIG_FILE, OWNER_FILE):
        assert (directory / name).is_file(), name
    assert store.reports_dir("s1").is_dir()
    text = (directory / CONFIG_FILE).read_text(encoding="utf-8")
    assert SECRET not in text
    assert "X-Trace" in text and "ok" in text  # non-secret headers survive
    config = store.load_config("s1")
    assert config is not None and config["target"]["base_url"] == "http://api.test"
    if os.name == "posix":
        assert directory.stat().st_mode & 0o777 == 0o700
        assert (directory / SCAN_FILE).stat().st_mode & 0o777 == 0o600
    with pytest.raises(StoreError):
        store.create("s1", _config())  # type: ignore[arg-type]


def test_redact_config_masks_every_secret() -> None:
    redacted = json.dumps(redact_config(_config()))  # type: ignore[arg-type]
    assert SECRET not in redacted
    assert "proxy.local" in redacted


def test_result_round_trip_and_summary(tmp_path: Path) -> None:
    store = _store(tmp_path)
    result = _result("s1")
    store.create("s1", make_config(), result=result)
    store.release("s1")
    loaded = store.load_result("s1")
    assert loaded == result
    summary = store.load_summary("s1")
    assert summary == ScanSummary.from_result(result)
    assert summary.max_severity == "high"


def test_events_and_findings_append_logs(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config())
    for seq in range(1, 6):
        store.append_event(
            ScanEvent(seq=seq, scan_id="s1", type="log", data={"i": seq})
        )
    assert [e.seq for e in store.load_events("s1")] == [1, 2, 3, 4, 5]
    assert [e.seq for e in store.load_events("s1", after=3)] == [4, 5]
    store.append_finding("s1", _finding("a", Confidence.TENTATIVE))
    store.append_finding("s1", _finding("b"))
    store.append_finding("s1", _finding("a", Confidence.CERTAIN))  # later version wins
    by_rule = {f.rule_id: f for f in store.load_findings("s1")}
    assert set(by_rule) == {"test.a", "test.b"}
    assert by_rule["test.a"].confidence is Confidence.CERTAIN


def test_list_scans_newest_first_and_delete(tmp_path: Path) -> None:
    store = _store(tmp_path)
    assert store.list_scans() == []
    for minutes, scan_id in ((0, "old"), (10, "new"), (5, "mid")):
        store.create(scan_id, make_config(), result=_result(scan_id, minutes=minutes))
        store.release(scan_id)
    assert [s.id for s in store.list_scans()] == ["new", "mid", "old"]
    assert store.delete("mid") is True
    assert store.delete("mid") is False
    assert [s.id for s in store.list_scans()] == ["new", "old"]
    with pytest.raises(ScanNotFoundError):
        store.load_result("mid")


# ------------------------------------------------------- damaged directories


def test_torn_jsonl_lines_are_skipped(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config())
    store.append_event(ScanEvent(seq=1, scan_id="s1", type="log"))
    with store.events_path("s1").open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 2, "scan_id": "s1", "ty')  # crash mid-write
    store.append_finding("s1", _finding("a"))
    with store.findings_path("s1").open("a", encoding="utf-8") as fh:
        fh.write("not json\n[1, 2]\n{}\n")
    assert [e.seq for e in store.load_events("s1")] == [1]
    assert [f.rule_id for f in store.load_findings("s1")] == ["test.a"]


def test_corrupt_scan_json_is_reconstructed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config(), result=_result("s1"))
    store.release("s1")
    store.append_finding("s1", _finding("x"))
    (store.path("s1") / SCAN_FILE).write_text("{ broken", encoding="utf-8")
    result = store.load_result("s1")
    assert result.id == "s1"
    assert result.target == "http://api.test"
    assert [f.rule_id for f in result.findings] == ["test.x"]
    assert any("reconstructed" in e for e in result.errors)


def test_missing_scan_and_summary_fall_back_to_config(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config())
    store.release("s1")
    result = store.load_result("s1")
    assert result.target == "http://api.test"
    assert any("missing" in e for e in result.errors)


def test_unreadable_scan_is_skipped_in_listings(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("good", make_config(), result=_result("good"))
    store.release("good")
    bad = store.scans_dir / "bad"
    bad.mkdir()
    (bad / SCAN_FILE).write_text("garbage", encoding="utf-8")
    (store.scans_dir / "not a scan id").mkdir()
    (store.scans_dir / "stray-file").write_text("x", encoding="utf-8")
    assert [s.id for s in store.list_scans()] == ["good"]
    with pytest.raises(StoreError):
        store.load_result("bad")


def test_stale_running_scan_becomes_incomplete(tmp_path: Path) -> None:
    writer = _store(tmp_path, alive=True)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    assert writer.load_result("s1").status is ScanStatus.RUNNING  # owner alive
    assert writer.is_live("s1")

    reader = _store(tmp_path, alive=False)  # the owning process died
    summary = reader.load_summary("s1")
    assert summary.status is ScanStatus.INCOMPLETE
    result = reader.load_result("s1")
    assert result.status is ScanStatus.INCOMPLETE
    assert result.finished_at is not None
    assert any("interrupted" in e for e in result.errors)
    assert not (reader.path("s1") / OWNER_FILE).exists()
    # persisted: a later reader sees the settled state without re-settling
    assert (
        json.loads((reader.path("s1") / SCAN_FILE).read_text())["status"]
        == "incomplete"
    )


def test_running_scan_owned_by_another_host_is_left_alone(tmp_path: Path) -> None:
    other = RunStore(
        tmp_path / "home", pid_alive=lambda pid: False, hostname="elsewhere"
    )
    other.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    here = _store(tmp_path, alive=False)
    assert here.load_result("s1").status is ScanStatus.RUNNING


def test_running_scan_without_owner_file_is_stale(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    (store.path("s1") / OWNER_FILE).write_text("{not json", encoding="utf-8")
    assert store.load_result("s1").status is ScanStatus.INCOMPLETE


def test_save_result_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config(), result=_result("s1"))
    before = (store.path("s1") / SCAN_FILE).read_bytes()

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        store.save_result(_result("s1", status=ScanStatus.FAILED))
    assert (store.path("s1") / SCAN_FILE).read_bytes() == before
    leftovers = [
        p.name
        for p in store.path("s1").iterdir()
        if p.name.startswith(".") and p.name != OWNER_FILE
    ]
    assert leftovers == []


def test_env_var_selects_the_default_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(DATA_DIR_ENV, str(tmp_path / "from-env"))
    assert RunStore().root == tmp_path / "from-env"
    assert "from-env" in repr(RunStore())


def test_lone_surrogates_never_stop_the_store(tmp_path: Path) -> None:
    """Hostile targets/fuzz payloads can put lone surrogates into results."""
    store = _store(tmp_path)
    store.create("s1", make_config())
    finding = _finding("a").model_copy(update={"payload": "x\ud800y"})
    result = _result("s1").model_copy(
        update={"findings": [finding], "api_title": "T\udc00"}
    )
    store.save_result(result)
    store.append_finding("s1", finding)
    store.append_event(
        ScanEvent(seq=1, scan_id="s1", type="log", data={"msg": "m\ud801"})
    )
    loaded = store.load_result("s1")
    assert loaded.findings[0].payload == "x\\ud800y"
    assert loaded.api_title == "T\\udc00"
    assert store.load_findings("s1")[0].payload == "x\\ud800y"
    assert store.load_events("s1")[0].data == {"msg": "m\\ud801"}


# ------------------------------------------------- stale scans: findings log


def test_stale_scan_keeps_findings_logged_after_the_last_checkpoint(
    tmp_path: Path,
) -> None:
    """scan.json is a phase-boundary checkpoint; findings.jsonl is the truth.

    A scan killed mid-phase must not lose the findings logged since the last
    checkpoint, and its counts must match the merged list.
    """
    writer = _store(tmp_path)
    writer.create(
        "s1",
        make_config(reporting={"min_confidence": "firm"}),
        result=_result("s1", status=ScanStatus.RUNNING),
    )
    early = _finding("early")
    checkpoint = _result("s1", status=ScanStatus.RUNNING).model_copy(
        update={
            "findings": [early],
            "stats": ScanStats(findings=1, by_severity={"high": 1}, requests_sent=40),
            "coverage": [
                EndpointCoverage(key="GET /a", method="GET", path="/a", findings=1)
            ],
        }
    )
    writer.save_result(checkpoint)
    # Later, mid-phase: the early finding is confirmed, two new ones appear
    # (one below reporting.min_confidence), then the process is killed.
    confirmed = early.model_copy(update={"confidence": Confidence.CERTAIN})
    late = _finding("late").model_copy(
        update={"severity": Severity.CRITICAL, "method": "GET", "path": "/a"}
    )
    weak = _finding("weak", Confidence.TENTATIVE)
    for finding in (early, confirmed, late, weak):
        writer.append_finding("s1", finding)

    reader = _store(tmp_path, alive=False)  # the owning process died
    result = reader.load_result("s1")
    assert result.status is ScanStatus.INCOMPLETE
    assert [f.title for f in result.findings] == ["late", "early"]
    assert result.findings[1].confidence is Confidence.CERTAIN  # later entry wins
    assert result.stats.findings == 2
    assert result.stats.by_severity["critical"] == 1
    assert result.stats.by_severity["high"] == 1
    assert result.stats.requests_sent == 40  # other counters are kept
    assert result.coverage[0].findings == 1
    # persisted: scan.json and summary.json carry the merged state
    on_disk = json.loads((reader.path("s1") / SCAN_FILE).read_text())
    assert on_disk["status"] == "incomplete"
    assert [f["title"] for f in on_disk["findings"]] == ["late", "early"]
    assert reader.load_summary("s1").stats.findings == 2
    assert _store(tmp_path, alive=False).load_result("s1").stats.findings == 2


def test_live_scan_is_read_with_its_logged_findings(tmp_path: Path) -> None:
    writer = _store(tmp_path)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    writer.append_finding("s1", _finding("late"))
    result = writer.load_result("s1")
    assert result.status is ScanStatus.RUNNING
    assert sorted(f.title for f in result.findings) == ["a", "late"]
    # reading a live scan never rewrites it
    assert len(json.loads((writer.path("s1") / SCAN_FILE).read_text())["findings"]) == 1


def test_finished_scan_ignores_the_findings_log(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.create("s1", make_config(), result=_result("s1"))
    store.append_finding("s1", _finding("dropped-by-the-engine"))
    assert [f.title for f in store.load_result("s1").findings] == ["a"]


# ----------------------------------------------------------- owner liveness


def _reader(
    tmp_path: Path,
    *,
    alive: bool = True,
    started: str | None = "boot:100",
    host: str = "here",
    now: float | None = None,
) -> RunStore:
    return RunStore(
        tmp_path / "home",
        pid_alive=lambda pid: alive,
        hostname=host,
        process_start=lambda pid: started,
        now=(lambda: now) if now is not None else time.time,
    )


def _running(tmp_path: Path, *, host: str = "here") -> RunStore:
    writer = _reader(tmp_path, host=host)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    owner = json.loads((writer.path("s1") / OWNER_FILE).read_text())
    assert owner["pid"] == os.getpid()
    assert owner["host"] == host
    assert owner["started"] == "boot:100"
    assert len(owner["token"]) == 32
    return writer


def test_the_creating_store_always_sees_its_scan_as_live(tmp_path: Path) -> None:
    writer = _running(tmp_path)
    # even if its own pid looks dead or reused (PID 1 in a container)
    writer._pid_alive = lambda pid: False
    assert writer.is_live("s1")
    writer.release("s1")
    assert not writer.is_live("s1")


def test_reused_pid_on_the_same_host_is_not_the_owner(tmp_path: Path) -> None:
    """Docker restart: PID 1 is alive again, but it is another process."""
    _running(tmp_path)
    assert _reader(tmp_path, started="boot:100").is_live("s1")
    assert not _reader(tmp_path, started="boot:999").is_live("s1")
    assert _reader(tmp_path, started=None).is_live("s1")  # start time unknown
    result = _reader(tmp_path, started="boot:999").load_result("s1")
    assert result.status is ScanStatus.INCOMPLETE


def test_owner_without_heartbeat_is_dead_on_any_host(tmp_path: Path) -> None:
    """A container that was killed (SIGKILL, OOM) leaves its owner file behind."""
    writer = _running(tmp_path, host="container-1")
    beat = (writer.path("s1") / OWNER_FILE).stat().st_mtime
    fresh = beat + STALE_AFTER - 1
    stale = beat + STALE_AFTER + 1
    assert _reader(tmp_path, host="container-2", now=fresh).is_live("s1")
    assert not _reader(tmp_path, host="container-2", now=stale).is_live("s1")
    assert not _reader(tmp_path, now=stale).is_live("s1")  # same host, pid alive
    assert writer.is_live("s1")  # the owner itself is never fooled by its clock
    settled = _reader(tmp_path, host="container-2", now=stale).load_result("s1")
    assert settled.status is ScanStatus.INCOMPLETE
    assert not (writer.path("s1") / OWNER_FILE).exists()


def test_heartbeat_refreshes_and_restores_the_owner_file(tmp_path: Path) -> None:
    writer = _running(tmp_path, host="container-1")
    owner_file = writer.path("s1") / OWNER_FILE
    os.utime(owner_file, (1.0, 1.0))
    assert not _reader(tmp_path, host="container-2").is_live("s1")
    writer.heartbeat("s1")
    assert _reader(tmp_path, host="container-2").is_live("s1")
    # another process settled the scan while this one was suspended
    owner_file.unlink()
    writer.heartbeat("s1")
    assert _reader(tmp_path, host="container-2").is_live("s1")
    # released and deleted scans are left alone
    writer.release("s1")
    writer.heartbeat("s1")
    assert not owner_file.exists()
    writer.delete("s1")
    writer.heartbeat("s1")
    assert not writer.path("s1").exists()
    # a store that did not create the scan never writes an owner file
    other = _running(tmp_path / "other")
    stranger = RunStore(other.root, pid_alive=lambda pid: True, hostname="here")
    (other.path("s1") / OWNER_FILE).unlink()
    stranger.heartbeat("s1")
    assert not (other.path("s1") / OWNER_FILE).exists()


# ------------------------------------------------- settle vs. the engine's finish


def _finish(store: RunStore) -> None:
    """What the engine's ``_finalize`` does: save the final result, then release."""
    store.save_result(_result("s1", status=ScanStatus.COMPLETED))
    store.release("s1")


def _disk_status(store: RunStore) -> tuple[str, str]:
    scan = json.loads((store.path("s1") / SCAN_FILE).read_text())
    summary = json.loads((store.path("s1") / SUMMARY_FILE).read_text())
    return scan["status"], summary["status"]


@pytest.mark.parametrize(
    "same_store", [True, False], ids=["in-process", "other-reader"]
)
def test_scan_finishing_before_the_liveness_check_is_not_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, same_store: bool
) -> None:
    """The engine finishes after a reader read ``scan.json`` (RUNNING) but before
    the reader checked liveness: the final result is returned and kept, never
    overwritten with "interrupted"."""
    writer = _store(tmp_path)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    reader = writer if same_store else _store(tmp_path)
    real_is_live = reader.is_live
    calls: list[str] = []

    def is_live(scan_id: str) -> bool:
        if not calls:  # the interleaving: the engine finishes right now
            _finish(writer)
        calls.append(scan_id)
        return real_is_live(scan_id)

    monkeypatch.setattr(reader, "is_live", is_live)
    result = reader.load_result("s1")
    assert result.status is ScanStatus.COMPLETED
    assert result.errors == []
    assert _disk_status(writer) == ("completed", "completed")


@pytest.mark.parametrize(
    "same_store", [True, False], ids=["in-process", "other-reader"]
)
def test_scan_finishing_during_the_findings_merge_is_not_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, same_store: bool
) -> None:
    """The engine finishes while a reader merges a large ``findings.jsonl``."""
    writer = _store(tmp_path)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    writer.append_finding("s1", _finding("logged"))
    reader = writer if same_store else _store(tmp_path)
    real_merge = reader._with_logged_findings
    calls: list[str] = []

    def merge(result: ScanResult) -> ScanResult:
        if not calls:
            _finish(writer)
        calls.append(result.id)
        return real_merge(result)

    monkeypatch.setattr(reader, "_with_logged_findings", merge)
    result = reader.load_result("s1")
    assert result.status in (ScanStatus.RUNNING, ScanStatus.COMPLETED)
    assert _disk_status(writer) == ("completed", "completed")
    assert reader.load_result("s1").status is ScanStatus.COMPLETED


def test_settle_rechecks_liveness_under_the_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An owner that looked dead but is alive again (late heartbeat) is not settled."""
    writer = _store(tmp_path)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    reader = _store(tmp_path)
    answers = iter([False, True])
    monkeypatch.setattr(reader, "is_live", lambda scan_id: next(answers))
    assert reader.load_result("s1").status is ScanStatus.RUNNING
    assert _disk_status(writer) == ("running", "running")
    assert (writer.path("s1") / OWNER_FILE).exists()


def test_a_dead_owner_is_still_settled(tmp_path: Path) -> None:
    writer = _store(tmp_path)
    writer.create("s1", make_config(), result=_result("s1", status=ScanStatus.RUNNING))
    result = _store(tmp_path, alive=False).load_result("s1")
    assert result.status is ScanStatus.INCOMPLETE
    assert _disk_status(writer) == ("incomplete", "incomplete")
