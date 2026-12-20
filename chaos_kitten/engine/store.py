"""Persistent scan history: one directory per scan under the data directory.

Layout (``<data_dir>/scans/<scan_id>/``)::

    scan.json        the ScanResult (written at start as RUNNING, at every phase
                     boundary, and at the end) -- always replaced atomically
    summary.json     a small ScanSummary copy, so listing scans stays cheap
    events.jsonl     every ScanEvent, one JSON object per line (SSE replay)
    findings.jsonl   findings as they are found (crash-safe incremental log)
    audit.jsonl      the HTTP audit trail (written by the executor's audit sink)
    config.json      the scan configuration with every secret redacted
    reports/         rendered reports (written by the CLI / server)
    .owner.json      the process running the scan (removed at the end): pid, host,
                     a random run token and the process start time; its mtime
                     is the heartbeat the engine refreshes while the scan runs

Every write is either an atomic replace (temp file + ``os.replace``) or an
append of one complete line, so a crash leaves readable files: a scan whose
process died while ``RUNNING`` is reported as ``INCOMPLETE`` on load (with
every finding of ``findings.jsonl``, also those found after the last
checkpoint), and a torn last line in a ``.jsonl`` file is skipped.
Directories are created ``0700`` and files ``0600`` (scan data contains
vulnerability evidence).

Liveness (:meth:`RunStore.is_live`): the owner of a ``RUNNING`` scan is dead
when its heartbeat is older than :data:`STALE_AFTER` (on any host), or when
it ran on this host and its process is gone or was replaced (same pid, other
start time: pid reuse, or PID 1 of a restarted container).

The API is synchronous (small local file operations). Async callers should
wrap calls in :func:`asyncio.to_thread`, as :class:`~chaos_kitten.engine.ScanEngine`
does.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.paths import data_dir, is_valid_scan_id
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.http.redaction import (
    REDACTED,
    Redactor,
    is_sensitive_header,
    is_sensitive_key,
)
from chaos_kitten.models.common import Confidence, json_safe
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStats, ScanStatus
from chaos_kitten.reporting.summary import filter_findings, sort_findings
from chaos_kitten.url_credentials import mask_url_credentials

logger = logging.getLogger(__name__)

SCAN_FILE: Final = "scan.json"
SUMMARY_FILE: Final = "summary.json"
EVENTS_FILE: Final = "events.jsonl"
FINDINGS_FILE: Final = "findings.jsonl"
AUDIT_FILE: Final = "audit.jsonl"
CONFIG_FILE: Final = "config.json"
REPORTS_DIR: Final = "reports"
OWNER_FILE: Final = ".owner.json"

#: Seconds between two heartbeats (owner file mtime refreshes) of a running scan.
HEARTBEAT_INTERVAL: Final = 30.0
#: A scan whose owner file has not been refreshed for this long is not running.
STALE_AFTER: Final = 600.0

_LIVE_STATUSES: Final = frozenset({ScanStatus.PENDING, ScanStatus.RUNNING})
_STALE_MESSAGE: Final = (
    "the scan was interrupted: the process running it exited before it finished"
)
_CONFIDENCES: Final = frozenset(c.value for c in Confidence)


def is_stale_settlement(result: ScanResult) -> bool:
    """Whether ``result`` is the ``INCOMPLETE`` a reader wrote for a dead owner."""
    return result.status is ScanStatus.INCOMPLETE and _STALE_MESSAGE in result.errors


class StoreError(ChaosKittenError):
    """The run store could not read or write scan data."""


class ScanNotFoundError(StoreError):
    """No scan with the requested id exists in the run store."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanSummary(BaseModel):
    """A light description of a stored scan (``GET /api/v1/scans`` items)."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str | None = None
    status: ScanStatus = ScanStatus.PENDING
    target: str = ""
    api_title: str | None = None
    spec_source: str | None = None
    started_at: datetime = Field(default_factory=_utcnow)
    finished_at: datetime | None = None
    stats: ScanStats = Field(default_factory=ScanStats)
    max_severity: str | None = None

    @field_validator("target", "spec_source")
    @classmethod
    def _mask_url(cls, value: str | None) -> str | None:
        """Credentials in a URL's userinfo are never stored or shown."""
        return mask_url_credentials(value) if value else value

    @classmethod
    def from_result(cls, result: ScanResult) -> ScanSummary:
        top = result.max_severity()
        return cls(
            id=result.id,
            name=result.name,
            status=result.status,
            target=result.target,
            api_title=result.api_title,
            spec_source=result.spec_source,
            started_at=result.started_at,
            finished_at=result.finished_at,
            stats=result.stats.model_copy(deep=True),
            max_severity=top.value if top is not None else None,
        )


# ---------------------------------------------------------------------- redaction


def _mask_url_credentials(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if parts.username is None and parts.password is None:
        return url
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return urlunsplit(
        (parts.scheme, f"{REDACTED}@{host}", parts.path, parts.query, parts.fragment)
    )


def _mask_keys(value: Any) -> Any:
    """Mask secret-named keys, and URL credentials in every other string."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(item, str) and item and is_sensitive_key(str(key)):
                out[key] = REDACTED
            else:
                out[key] = _mask_keys(item)
        return out
    if isinstance(value, list):
        return [_mask_keys(v) for v in value]
    if isinstance(value, str):
        return mask_url_credentials(value)
    return value


def redact_config(config: ChaosKittenConfig) -> dict[str, Any]:
    """A JSON-safe dump of ``config`` with every secret masked.

    Masks ``SecretStr`` fields, sensitive target headers (``Authorization``,
    ``X-API-Key`` ...), secret-named keys anywhere (e.g. a login body's
    ``password``), credentials embedded in the proxy URL and in any other URL
    (``target.base_url``, ``target.spec``, MCP endpoints: ``user:***@host``),
    and any configured secret value wherever else it appears.
    """
    data: dict[str, Any] = config.redacted_dict()
    target = data.get("target")
    if isinstance(target, dict) and isinstance(target.get("headers"), dict):
        target["headers"] = {
            k: (REDACTED if is_sensitive_header(str(k)) else v)
            for k, v in target["headers"].items()
        }
    executor = data.get("executor")
    if isinstance(executor, dict) and isinstance(executor.get("proxy"), str):
        executor["proxy"] = _mask_url_credentials(executor["proxy"])
    llm = data.get("llm")
    if isinstance(llm, dict) and isinstance(llm.get("base_url"), str):
        llm["base_url"] = _mask_url_credentials(llm["base_url"])
    masked = _mask_keys(data)
    redacted: dict[str, Any] = Redactor.from_config(config).redact_json(masked)
    return redacted


# ---------------------------------------------------------------- file helpers


def _atomic_write(path: Path, data: bytes) -> None:
    """Replace ``path`` with ``data`` atomically (temp file in the same dir, mode 0600)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _append_line(path: Path, line: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(line if line.endswith("\n") else line + "\n")


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    """Objects from a JSON-lines file; malformed (e.g. torn) lines are skipped."""
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return
    with fh:
        for number, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                value = json.loads(raw)
            except ValueError:
                logger.warning("skipping malformed line %d of %s", number, path)
                continue
            if isinstance(value, dict):
                yield value


def _pid_alive(pid: int) -> bool:
    """Best-effort liveness test for a local process id (``True`` when unsure)."""
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":  # pragma: no cover - exercised on Windows only
        return _pid_alive_windows(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by someone else
    except OSError:
        return True
    return True


def _process_start(pid: int) -> str | None:
    """An identity for the start of process ``pid`` (``None`` where unknown).

    Linux only: the boot id plus the start time in clock ticks since boot
    (``/proc/<pid>/stat`` field 22), so a reused pid — PID 1 of a restarted
    container, or after a reboot — gets another value.
    """
    if not sys.platform.startswith("linux"):
        return None
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        # The command name (field 2) is parenthesised and may contain spaces.
        fields = stat[stat.rindex(")") + 2 :].split()
        ticks = fields[19]  # field 22 counted from 1, minus pid and comm
    except (OSError, ValueError, IndexError):
        return None
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot = ""
    return f"{boot}:{ticks}"


def _pid_alive_windows(pid: int) -> bool:  # pragma: no cover - Windows only
    # os.kill(pid, 0) would send CTRL_C_EVENT on Windows; query the process instead.
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return bool(code.value == 259)  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return True


# --------------------------------------------------------------------- RunStore


class RunStore:
    """Scan history on disk (see the module docstring for the layout).

    Args:
        root: data directory; defaults to :func:`~chaos_kitten.engine.paths.data_dir`.
        pid_alive: liveness test for the owner process of a ``RUNNING`` scan
            (injectable for tests).
        hostname: this machine's name (the processes of owner files from
            other hosts cannot be checked: only their heartbeat counts).
        process_start: start identity of a local process (see
            :func:`_process_start`; injectable for tests).
        stale_after: seconds without a heartbeat after which a scan's owner
            is considered dead.
        now: wall clock compared with the owner file's mtime (tests).
    """

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        pid_alive: Callable[[int], bool] = _pid_alive,
        hostname: str | None = None,
        process_start: Callable[[int], str | None] = _process_start,
        stale_after: float = STALE_AFTER,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.root = data_dir(root)
        self._pid_alive = pid_alive
        self._hostname = hostname if hostname is not None else socket.gethostname()
        self._process_start = process_start
        self.stale_after = stale_after
        self._now = now
        #: Serialises writes, and the "is it still running?" decision of
        #: :meth:`_settle` with them (reentrant: settling saves under it).
        self._lock = threading.RLock()
        #: Run tokens of the scans this store created (scan id → token).
        self._tokens: dict[str, str] = {}

    def __repr__(self) -> str:
        return f"RunStore(root={str(self.root)!r})"

    # ------------------------------------------------------------------ paths

    @property
    def scans_dir(self) -> Path:
        return self.root / "scans"

    def path(self, scan_id: str) -> Path:
        """Directory of ``scan_id`` (validated: no path traversal)."""
        if not is_valid_scan_id(scan_id):
            raise ScanNotFoundError(f"invalid scan id {scan_id!r}")
        return self.scans_dir / scan_id

    def audit_path(self, scan_id: str) -> Path:
        return self.path(scan_id) / AUDIT_FILE

    def events_path(self, scan_id: str) -> Path:
        return self.path(scan_id) / EVENTS_FILE

    def findings_path(self, scan_id: str) -> Path:
        return self.path(scan_id) / FINDINGS_FILE

    def config_path(self, scan_id: str) -> Path:
        return self.path(scan_id) / CONFIG_FILE

    def reports_dir(self, scan_id: str) -> Path:
        return self.path(scan_id) / REPORTS_DIR

    def exists(self, scan_id: str) -> bool:
        try:
            return self.path(scan_id).is_dir()
        except ScanNotFoundError:
            return False

    def _mkdir(self, path: Path) -> None:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)

    # ----------------------------------------------------------------- writes

    def create(
        self,
        scan_id: str,
        config: ChaosKittenConfig,
        *,
        result: ScanResult | None = None,
    ) -> Path:
        """Create the scan directory, the redacted ``config.json`` and the owner file.

        Raises:
            StoreError: if a scan with this id already exists or the directory
                cannot be created.
        """
        directory = self.path(scan_id)
        try:
            self._mkdir(self.scans_dir)
            directory.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise StoreError(f"a scan with id {scan_id!r} already exists") from exc
        except OSError as exc:
            raise StoreError(
                f"cannot create the scan directory {directory}: {exc}",
                hint="Check permissions, or choose another location with --data-dir "
                "or CHAOS_KITTEN_HOME.",
            ) from exc
        self._mkdir(directory / REPORTS_DIR)
        payload = json.dumps(
            redact_config(config), indent=2, sort_keys=True, default=str
        )
        _atomic_write(directory / CONFIG_FILE, payload.encode("utf-8"))
        token = secrets.token_hex(16)
        self._write_owner(scan_id, token)
        with self._lock:
            self._tokens[scan_id] = token
        if result is not None:
            self.save_result(result)
        return directory

    def _write_owner(self, scan_id: str, token: str) -> None:
        pid = os.getpid()
        owner = {
            "pid": pid,
            "host": self._hostname,
            "token": token,
            "started": self._process_start(pid),
            "created_at": _utcnow().isoformat(),
        }
        _atomic_write(
            self.path(scan_id) / OWNER_FILE, json.dumps(owner).encode("utf-8")
        )

    def heartbeat(self, scan_id: str) -> None:
        """Mark a scan this store created as still running (refreshes ``.owner.json``).

        The engine calls it every :data:`HEARTBEAT_INTERVAL` seconds. The owner
        file is rewritten if another process removed it meanwhile (it settled
        the scan while this one was suspended, for example). A scan that was
        released or deleted is left alone.
        """
        with self._lock:
            token = self._tokens.get(scan_id)
        if token is None:
            return
        owner_file = self.path(scan_id) / OWNER_FILE
        try:
            os.utime(owner_file)
        except FileNotFoundError:
            if owner_file.parent.is_dir():
                self._write_owner(scan_id, token)

    def save_result(self, result: ScanResult) -> None:
        """Atomically (re)write ``scan.json`` and ``summary.json``."""
        directory = self.path(result.id)
        self._mkdir(directory)
        result = json_safe(result.with_masked_urls())
        body = result.model_dump_json(indent=None).encode("utf-8")
        summary = ScanSummary.from_result(result).model_dump_json().encode("utf-8")
        with self._lock:
            _atomic_write(directory / SCAN_FILE, body)
            _atomic_write(directory / SUMMARY_FILE, summary)

    def append_event(self, event: ScanEvent) -> None:
        """Append one event to ``events.jsonl``."""
        directory = self.path(event.scan_id)
        with self._lock:
            self._mkdir(directory)
            _append_line(directory / EVENTS_FILE, json_safe(event).model_dump_json())

    def append_finding(self, scan_id: str, finding: Finding) -> None:
        """Append one finding to ``findings.jsonl``."""
        directory = self.path(scan_id)
        with self._lock:
            self._mkdir(directory)
            _append_line(
                directory / FINDINGS_FILE, json_safe(finding).model_dump_json()
            )

    def release(self, scan_id: str) -> None:
        """Mark the scan as no longer owned by a live process (removes ``.owner.json``)."""
        with self._lock:
            self._tokens.pop(scan_id, None)
        try:
            (self.path(scan_id) / OWNER_FILE).unlink(missing_ok=True)
        except OSError as exc:  # pragma: no cover - permissions
            logger.warning(
                "could not remove the owner file of scan %s: %s", scan_id, exc
            )

    def delete(self, scan_id: str) -> bool:
        """Delete a scan directory. Returns ``False`` if it did not exist."""
        try:
            directory = self.path(scan_id)
        except ScanNotFoundError:
            return False
        if not directory.is_dir():
            return False
        with self._lock:
            self._tokens.pop(scan_id, None)
        shutil.rmtree(directory)
        return True

    # ------------------------------------------------------------------ reads

    def is_live(self, scan_id: str) -> bool:
        """Whether a process may still be running the scan.

        ``True`` for a scan this store created and has not released. Otherwise
        the owner file must have a fresh heartbeat (mtime within
        :attr:`stale_after`), and an owner on this host must still exist with
        the same process start time (a reused pid is not the owner).
        """
        owner_file = self.path(scan_id) / OWNER_FILE
        try:
            owner = _read_json(owner_file)
            beat = owner_file.stat().st_mtime
        except (OSError, ValueError):
            return False
        if not isinstance(owner, dict):
            return False
        token = owner.get("token")
        with self._lock:
            mine = self._tokens.get(scan_id)
        if mine is not None and token == mine:
            return True  # this process runs it
        if self._now() - beat > self.stale_after:
            return False  # no heartbeat: the owner died (any host)
        host = owner.get("host")
        if host and host != self._hostname:
            return True  # cannot check another machine's processes
        pid = owner.get("pid")
        if not isinstance(pid, int) or not self._pid_alive(pid):
            return False
        started = owner.get("started")
        if isinstance(started, str) and started:
            current = self._process_start(pid)
            if current is not None and current != started:
                return False  # the pid now belongs to another process
        return True

    def load_result(self, scan_id: str) -> ScanResult:
        """Load a scan's result.

        A scan still marked ``RUNNING``/``PENDING`` whose process is gone is
        returned (and persisted) as ``INCOMPLETE``. A corrupt ``scan.json`` is
        reconstructed from ``summary.json`` / ``config.json`` and
        ``findings.jsonl`` when possible.

        Raises:
            ScanNotFoundError: no such scan.
            StoreError: the scan exists but nothing usable can be read.
        """
        directory = self.path(scan_id)
        if not directory.is_dir():
            raise ScanNotFoundError(f"no scan with id {scan_id!r}")
        try:
            result = ScanResult.model_validate(_read_json(directory / SCAN_FILE))
        except FileNotFoundError:
            result = self._reconstruct(scan_id, "scan.json is missing")
        except (OSError, ValueError, ValidationError) as exc:
            logger.warning("scan %s: unreadable scan.json (%s)", scan_id, exc)
            result = self._reconstruct(scan_id, "scan.json was unreadable")
        return self._settle(result)

    def load_summary(self, scan_id: str) -> ScanSummary:
        """Load a scan's summary (cheap; falls back to ``scan.json``)."""
        directory = self.path(scan_id)
        if not directory.is_dir():
            raise ScanNotFoundError(f"no scan with id {scan_id!r}")
        try:
            summary = ScanSummary.model_validate(_read_json(directory / SUMMARY_FILE))
        except (OSError, ValueError, ValidationError):
            return ScanSummary.from_result(self.load_result(scan_id))
        if summary.status in _LIVE_STATUSES and not self.is_live(scan_id):
            return ScanSummary.from_result(self.load_result(scan_id))
        return summary

    def load_events(self, scan_id: str, after: int = 0) -> list[ScanEvent]:
        """Stored events with ``seq > after`` (malformed lines skipped)."""
        out: list[ScanEvent] = []
        for raw in _iter_jsonl(self.events_path(scan_id)):
            try:
                event = ScanEvent.model_validate(raw)
            except ValidationError:
                continue
            if event.seq > after:
                out.append(event)
        return out

    def load_findings(self, scan_id: str) -> list[Finding]:
        """Findings from the incremental ``findings.jsonl`` log (deduplicated by id, last wins)."""
        by_id: dict[str, Finding] = {}
        for raw in _iter_jsonl(self.findings_path(scan_id)):
            try:
                finding = Finding.model_validate(raw)
            except ValidationError:
                continue
            by_id[finding.id] = finding
        return list(by_id.values())

    def load_config(self, scan_id: str) -> dict[str, Any] | None:
        """The redacted configuration the scan ran with (``None`` if unreadable)."""
        try:
            value = _read_json(self.config_path(scan_id))
        except (OSError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    def list_scans(self) -> list[ScanSummary]:
        """Summaries of every stored scan, newest first (unreadable entries skipped)."""
        if not self.scans_dir.is_dir():
            return []
        summaries: list[ScanSummary] = []
        for entry in self.scans_dir.iterdir():
            if not entry.is_dir() or not is_valid_scan_id(entry.name):
                continue
            try:
                summaries.append(self.load_summary(entry.name))
            except StoreError as exc:
                logger.warning("skipping unreadable scan %s: %s", entry.name, exc)
            except OSError as exc:  # pragma: no cover - races with deletion
                logger.warning("skipping scan %s: %s", entry.name, exc)
        summaries.sort(key=lambda s: (s.started_at, s.id), reverse=True)
        return summaries

    # -------------------------------------------------------------- internals

    def _reconstruct(self, scan_id: str, why: str) -> ScanResult:
        directory = self.path(scan_id)
        base: dict[str, Any] = {}
        try:
            summary = _read_json(directory / SUMMARY_FILE)
            if isinstance(summary, dict):
                base = {k: v for k, v in summary.items() if k != "max_severity"}
        except (OSError, ValueError):
            pass
        if not base.get("target"):
            config = self.load_config(scan_id)
            target = config.get("target") if isinstance(config, dict) else None
            if isinstance(target, dict) and isinstance(target.get("base_url"), str):
                base["target"] = target["base_url"]
        if not base.get("target"):
            raise StoreError(
                f"scan {scan_id!r} has no readable result, summary or config"
            )
        base["id"] = scan_id
        if "started_at" not in base:
            try:
                base["started_at"] = datetime.fromtimestamp(
                    directory.stat().st_mtime, tz=timezone.utc
                )
            except OSError:  # pragma: no cover
                pass
        try:
            result = ScanResult.model_validate(base)
        except ValidationError as exc:
            raise StoreError(
                f"scan {scan_id!r} cannot be reconstructed: {exc}"
            ) from exc
        return result.model_copy(
            update={
                "findings": self.load_findings(scan_id),
                "errors": [
                    *result.errors,
                    f"{why}; the result was reconstructed from findings.jsonl",
                ],
            }
        )

    def _with_logged_findings(self, result: ScanResult) -> ScanResult:
        """``result`` with the findings of ``findings.jsonl`` merged in.

        ``scan.json`` of a running scan is only checkpointed at phase
        boundaries; ``findings.jsonl`` has every finding as it was found (and
        every later update of it). The union by id prefers the log's (later)
        entry, keeps ``reporting.min_confidence`` and recomputes the counts.
        """
        logged = self.load_findings(result.id)
        if not logged:
            return result
        by_id = {f.id: f for f in result.findings}
        for finding in logged:
            by_id[finding.id] = finding
        config = self.load_config(result.id) or {}
        reporting = config.get("reporting")
        threshold = (
            reporting.get("min_confidence") if isinstance(reporting, dict) else None
        )
        if threshold not in _CONFIDENCES:
            threshold = None
        findings = sort_findings(filter_findings(by_id.values(), threshold))
        stats = result.stats.model_copy(deep=True)
        stats.findings = len(findings)
        stats.by_severity = dict.fromkeys(stats.by_severity, 0)
        for finding in findings:
            level = finding.severity.value
            stats.by_severity[level] = stats.by_severity.get(level, 0) + 1
        per_endpoint: dict[str, int] = {}
        for finding in findings:
            if finding.method and finding.path:
                key = f"{finding.method.upper()} {finding.path}"
                per_endpoint[key] = per_endpoint.get(key, 0) + 1
        coverage = [
            record.model_copy(update={"findings": per_endpoint.get(record.key, 0)})
            for record in result.coverage
        ]
        return result.model_copy(
            update={"findings": findings, "stats": stats, "coverage": coverage}
        )

    def _settle(self, result: ScanResult) -> ScanResult:
        """Bring a RUNNING/PENDING result up to date with ``findings.jsonl``.

        A live one is only returned with the logged findings. A stale one (its
        owner is gone) becomes ``INCOMPLETE`` and is persisted (best-effort).

        Liveness is checked *before* the (possibly slow) merge, and checked
        again under the store lock right before ``INCOMPLETE`` is written,
        together with a fresh read of the stored status: the engine may have
        saved its final result and released the scan since ``result`` was
        read, and that final result must never be overwritten. (The engine
        saves the final result before it releases the scan, so a release
        seen here means the final result is already on disk.)
        """
        if result.status not in _LIVE_STATUSES:
            return result
        if self.is_live(result.id):
            return self._with_logged_findings(result)
        merged = self._with_logged_findings(result)
        with self._lock:
            if self.is_live(result.id):  # pragma: no cover - a new owner appeared
                return merged
            stored = self._stored_status(result.id)
            if stored is None or stored in _LIVE_STATUSES:
                settled = merged.model_copy(
                    update={
                        "status": ScanStatus.INCOMPLETE,
                        "finished_at": result.finished_at or _utcnow(),
                        "errors": [*result.errors, _STALE_MESSAGE],
                    }
                )
                try:
                    self.save_result(settled)
                    self.release(result.id)
                except OSError as exc:  # read-only data dir: still report it right
                    logger.warning(
                        "could not persist the settled state of scan %s: %s",
                        result.id,
                        exc,
                    )
                return settled
        # The scan finished while it was being read: a final result never
        # changes again, so it is read outside the lock.
        try:
            final = ScanResult.model_validate(
                _read_json(self.path(result.id) / SCAN_FILE)
            )
        except (OSError, ValueError, ValidationError) as exc:
            logger.warning(
                "scan %s: cannot re-read its final result (%s)", result.id, exc
            )
            return merged
        return final if final.status not in _LIVE_STATUSES else merged

    def _stored_status(self, scan_id: str) -> ScanStatus | None:
        """The status currently on disk (``summary.json``, else ``scan.json``)."""
        directory = self.path(scan_id)
        for name in (SUMMARY_FILE, SCAN_FILE):
            try:
                data = _read_json(directory / name)
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                try:
                    return ScanStatus(data.get("status"))
                except ValueError:
                    continue
        return None


__all__ = [
    "AUDIT_FILE",
    "CONFIG_FILE",
    "EVENTS_FILE",
    "FINDINGS_FILE",
    "HEARTBEAT_INTERVAL",
    "OWNER_FILE",
    "REPORTS_DIR",
    "SCAN_FILE",
    "STALE_AFTER",
    "SUMMARY_FILE",
    "RunStore",
    "ScanNotFoundError",
    "ScanSummary",
    "StoreError",
    "is_stale_settlement",
    "redact_config",
]
