"""The MCP lock file: which tool definitions a person approved.

An MCP server can change what a tool says or accepts after it was reviewed (a
"rug pull"), and the model reads the new text without anyone looking at it
again. ``chaos-kitten mcp-lock`` records the definitions as they are now;
:func:`compare_tools` and :func:`compare_instructions` tell later listings
apart from that record.

The file is JSON meant to be committed and reviewed: one entry per server and
tool, with the readable definition next to a SHA-256 of all of it. The digest
decides whether something changed; the readable part says what. Hidden
characters are written as ``\\uXXXX`` escapes, so a diff shows them.

Everything a server sends is hostile here: texts and schemas kept for reading
are bounded, and a definition that cannot be hashed never counts as unchanged.
No network access happens in this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

from chaos_kitten.exceptions import ConfigError

LOCK_VERSION: Final = 1
DEFAULT_LOCK_FILE: Final = "chaos-kitten.mcp-lock.json"
MAX_LOCK_BYTES: Final = 32 * 1024 * 1024

#: The parts of a ``tools/list`` entry a model or client acts on.
TOOL_FIELDS: Final = (
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
)
_MAX_TEXT: Final = 4_000
_MAX_DEPTH: Final = 24
_MAX_NODES: Final = 2_000
_COMMENT: Final = (
    "MCP tool definitions approved for this project. Written by "
    "'chaos-kitten mcp-lock'; review changes to this file like code."
)

ChangeKind = Literal["changed", "added", "removed"]


@dataclass(frozen=True)
class LockChange:
    """One difference between the lock file and what a server serves now."""

    kind: ChangeKind
    tool: str | None
    """The tool's name; ``None`` for the server's instructions."""
    fields: tuple[str, ...] = ()
    before: Mapping[str, Any] = field(default_factory=dict)
    after: Mapping[str, Any] = field(default_factory=dict)


def _digest(value: Any) -> str | None:
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _readable(value: Any, depth: int, budget: list[int]) -> Any:
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_DEPTH:
        return "..."
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key in sorted(value, key=str):
            if budget[0] <= 0:
                break
            out[str(key)[:200]] = _readable(value[key], depth + 1, budget)
        return out
    if isinstance(value, list):
        return [_readable(v, depth + 1, budget) for v in value[: max(budget[0], 0)]]
    if isinstance(value, str):
        return value if len(value) <= _MAX_TEXT else value[:_MAX_TEXT] + "..."
    return value


def tool_entry(raw: Mapping[str, Any]) -> dict[str, Any]:
    """The lock entry of a raw ``tools/list`` item.

    ``sha256`` is ``None`` when the definition cannot be hashed.
    """
    definition = {key: raw[key] for key in TOOL_FIELDS if raw.get(key) is not None}
    entry: dict[str, Any] = {"sha256": _digest(definition)}
    for key, value in definition.items():
        entry[key] = _readable(value, 0, [_MAX_NODES])
    return entry


def instructions_entry(text: str | None) -> dict[str, Any] | None:
    """The lock entry of a server's ``instructions`` (``None`` without any)."""
    if not text or not text.strip():
        return None
    return {"sha256": _digest(text), "text": _readable(text, 0, [_MAX_NODES])}


def server_entry(
    tools: Iterable[Any],
    *,
    server_info: Mapping[str, Any] | None = None,
    instructions: str | None = None,
) -> dict[str, Any]:
    """The lock entry of one MCP server (the first of duplicate tools wins)."""
    entries: dict[str, Any] = {}
    for raw in tools:
        name = raw.get("name") if isinstance(raw, Mapping) else None
        if isinstance(name, str) and name not in entries:
            entries[name] = tool_entry(raw)
    info = {
        key: str((server_info or {})[key])[:200]
        for key in ("name", "version")
        if isinstance((server_info or {}).get(key), str)
    }
    out: dict[str, Any] = {"server": info}
    guidance = instructions_entry(instructions)
    if guidance is not None:
        out["instructions"] = guidance
    out["tools"] = dict(sorted(entries.items()))
    return out


# ------------------------------------------------------------------- comparing


def _differs(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    digest = after.get("sha256")
    return digest is None or before.get("sha256") != digest


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def compare_tools(locked: Mapping[str, Any], tools: Iterable[Any]) -> list[LockChange]:
    """Changed and added tools of a listing (or of one page of it).

    Removed tools cannot be told from one page; see :func:`removed_tools`.
    """
    known = _mapping(locked.get("tools"))
    changes: list[LockChange] = []
    seen: set[str] = set()
    for raw in tools:
        name = raw.get("name") if isinstance(raw, Mapping) else None
        if not isinstance(name, str) or name in seen:
            continue
        seen.add(name)
        after = tool_entry(raw)
        if name not in known:
            changes.append(LockChange("added", name, after=after))
            continue
        before = _mapping(known[name])
        if _differs(before, after):
            fields = tuple(k for k in TOOL_FIELDS if before.get(k) != after.get(k))
            changes.append(LockChange("changed", name, fields, before, after))
    return changes


def removed_tools(locked: Mapping[str, Any], names: Iterable[str]) -> list[LockChange]:
    """Tools of the lock file that a complete listing no longer has."""
    present = set(names)
    return [
        LockChange("removed", name, before=_mapping(entry))
        for name, entry in _mapping(locked.get("tools")).items()
        if name not in present
    ]


def compare_instructions(
    locked: Mapping[str, Any], instructions: str | None
) -> LockChange | None:
    """The change of the server's ``instructions``, if any."""
    before = _mapping(locked.get("instructions"))
    after = instructions_entry(instructions) or {}
    if not before and not after:
        return None
    if not after:
        return LockChange("removed", None, ("instructions",), before, after)
    if not before:
        return LockChange("added", None, ("instructions",), before, after)
    if _differs(before, after):
        return LockChange("changed", None, ("instructions",), before, after)
    return None


# ------------------------------------------------------------------------ file


def _invalid(path: Path, why: str) -> ConfigError:
    return ConfigError(
        f"cannot use the MCP lock file {str(path)!r}: {why}",
        hint="Write it again with 'chaos-kitten mcp-lock' and review the result.",
    )


def load_lock(path: str | Path) -> dict[str, dict[str, Any]]:
    """``{endpoint: server entry}`` of a lock file.

    Raises:
        ConfigError: the file is missing, too large or not a lock file.
    """
    file = Path(path).expanduser()
    try:
        if file.stat().st_size > MAX_LOCK_BYTES:
            raise _invalid(file, "it is too large")
        data = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise _invalid(file, exc.strerror or str(exc)) from exc
    except (ValueError, RecursionError) as exc:
        raise _invalid(file, "it is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("lockfileVersion") != LOCK_VERSION:
        raise _invalid(file, f"lockfileVersion must be {LOCK_VERSION}")
    servers = data.get("servers")
    if not isinstance(servers, dict) or not all(
        isinstance(s, dict)
        and isinstance(s.get("tools"), dict)
        and all(isinstance(t, dict) for t in s["tools"].values())
        for s in servers.values()
    ):
        raise _invalid(file, "its servers and tools are not JSON objects")
    return servers


def render_lock(servers: Mapping[str, Mapping[str, Any]]) -> str:
    """The text of a lock file (stable order, ASCII only)."""
    data = {
        "$comment": _COMMENT,
        "lockfileVersion": LOCK_VERSION,
        "servers": {key: servers[key] for key in sorted(servers)},
    }
    return json.dumps(data, indent=2, ensure_ascii=True) + "\n"


def write_lock(path: str | Path, servers: Mapping[str, Mapping[str, Any]]) -> Path:
    """Write the lock file, replacing it in one step.

    Raises:
        ConfigError: the file cannot be written.
    """
    file = Path(path).expanduser()
    tmp: str | None = None
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=file.parent, delete=False
        ) as handle:
            tmp = handle.name
            handle.write(render_lock(servers))
        # Temporary files are private; the lock file is meant to be shared.
        os.chmod(tmp, 0o644)
        os.replace(tmp, file)
    except OSError as exc:
        if tmp is not None:
            Path(tmp).unlink(missing_ok=True)
        raise ConfigError(
            f"cannot write the MCP lock file {str(file)!r}: {exc.strerror or exc}"
        ) from exc
    return file


__all__ = [
    "DEFAULT_LOCK_FILE",
    "LOCK_VERSION",
    "TOOL_FIELDS",
    "LockChange",
    "compare_instructions",
    "compare_tools",
    "instructions_entry",
    "load_lock",
    "removed_tools",
    "render_lock",
    "server_entry",
    "tool_entry",
    "write_lock",
]
