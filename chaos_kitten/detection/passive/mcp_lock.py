"""Passive check ``mcp_tool_change``: MCP tools that differ from the lock file.

Runs only when ``target.mcp_lock`` names a lock file written by
``chaos-kitten mcp-lock``. It reads every ``tools/list`` and handshake answer
of the scan and sends nothing.

``mcp.tool-changed`` (medium or high, certain)
    A tool's title, description, schema or annotations, or the server's
    ``instructions``, are not what was approved. High when the change adds
    text aimed at the model (the ``mcp.tool-poisoning`` signals), a high-impact
    capability, or drops a safety annotation.
``mcp.tool-added`` (low or medium, certain)
    A tool that nobody approved. Medium when it has such a capability or signal.

A server that is not in the lock file at all is one ``mcp.tool-added``
finding on the server, not one per tool. Removed tools are not a finding;
``chaos-kitten mcp-lock --check`` lists them.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from chaos_kitten.detection.base import CheckContext, PassiveCheck
from chaos_kitten.detection.passive.mcp import (
    ToolView,
    dangerous_capabilities,
    listed_tools,
    poisoning_signals,
    server_instructions,
    tool_view,
)
from chaos_kitten.exceptions import ConfigError
from chaos_kitten.ingest.mcp import TOOL_NAME_RE, escape_hidden
from chaos_kitten.ingest.mcp_lock import (
    LockChange,
    compare_instructions,
    compare_tools,
    load_lock,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

log = logging.getLogger(__name__)

_SHOWN: Final = 160
_CONTEXT: Final = 40


@lru_cache(maxsize=8)
def _load(path: str, stamp: tuple[int, int]) -> dict[str, dict[str, Any]]:
    return load_lock(path)


def _locked(path: str) -> dict[str, dict[str, Any]] | None:
    try:
        stat = Path(path).expanduser().stat()
        return _load(path, (stat.st_mtime_ns, stat.st_size))
    except (OSError, ConfigError) as exc:
        # The CLI validates the file before the scan starts.
        log.warning("MCP lock file ignored: %s", exc)
        return None


def _text(value: Any) -> str:
    if value is None:
        return "(none)"
    return value if isinstance(value, str) else str(value)


def _difference(before: Any, after: Any) -> tuple[str, str]:
    """Both values around their first difference, hidden characters visible."""
    old, new = _text(before), _text(after)
    start = 0
    for a, b in zip(old, new, strict=False):
        if a != b:
            break
        start += 1
    start = max(0, start - _CONTEXT)

    def cut(text: str) -> str:
        part = escape_hidden(text[start : start + _SHOWN])
        head = "..." if start else ""
        return head + part + ("..." if len(text) > start + _SHOWN else "")

    return cut(old), cut(new)


def describe_change(change: LockChange) -> list[str]:
    """Evidence lines for ``change``: each field, before and after."""
    if change.kind == "added" and change.tool is not None:
        return [f"new tool: {_difference('', change.after.get('description'))[1]}"]
    lines: list[str] = []
    for name in change.fields:
        key = "text" if name == "instructions" else name
        old, new = _difference(change.before.get(key), change.after.get(key))
        lines.append(f"{name}: was {old!r}, now {new!r}")
    # Beyond what the lock file keeps for reading: only the digest differs.
    return lines or ["the definition's digest differs from the lock file"]


def _view(change: LockChange, side: Mapping[str, Any]) -> ToolView:
    if change.tool is None:
        text = side.get("text")
        texts = [("instructions", text)] if isinstance(text, str) else []
        return ToolView(name="", title="", description="", texts=texts)
    return tool_view({**side, "name": change.tool})


def escalations(change: LockChange) -> list[str]:
    """Why ``change`` needs attention beyond "it is different"."""
    before, after = _view(change, change.before), _view(change, change.after)
    ignore = frozenset({"model-directive"}) if change.tool is None else frozenset()
    out: list[str] = []
    if poisoning_signals(after, ignore=ignore) and not poisoning_signals(
        before, ignore=ignore
    ):
        out.append("it now carries instructions for the model")
    if change.tool is None:
        return out
    known = set(dangerous_capabilities(before)) if change.kind == "changed" else set()
    gained = [c for c in dangerous_capabilities(after) if c not in known]
    if gained:
        out.append(f"it offers {', '.join(gained)}")
    if change.kind == "changed":
        hints_before, hints_after = before.annotations, after.annotations
        if before.read_only and not after.read_only:
            out.append("it is no longer annotated read-only")
        if (
            hints_before.get("destructiveHint") is True
            and hints_after.get("destructiveHint") is not True
        ) or (not before.read_only and after.read_only):
            out.append("its annotations now claim it is safer")
    return out


_REFERENCES: Final = [
    "https://owasp.org/www-project-mcp-top-10/",
    "https://modelcontextprotocol.io/specification/2025-06-18/server/tools#security-considerations",
    "https://cwe.mitre.org/data/definitions/494.html",
]


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    summary: str,
    matched: list[str],
    exchange: Exchange,
    tool: str | None,
    parameter: str | None = None,
) -> Finding:
    path = exchange.spec.path
    if tool is not None:
        if TOOL_NAME_RE.fullmatch(tool):
            path = f"{path}#tool.{tool}"
        else:
            parameter = escape_hidden(tool[:80]) or "(unnamed)"
    return Finding(
        rule_id=rule_id,
        title=title,
        category="mcp",
        severity=severity,
        confidence=Confidence.CERTAIN,
        description=description,
        method="POST",
        path=path,
        parameter=parameter,
        evidence=Evidence(summary=summary, matched=matched, exchanges=[exchange]),
        remediation=(
            "Review the new definition. If it is expected, run 'chaos-kitten mcp-lock' "
            "and commit the lock file with the review. If it is not, stop using the "
            "server, pin the version you approved and find out who changed it."
        ),
        references=list(_REFERENCES),
        cwe=["CWE-494"],
        owasp=["LLM03:2025 Supply Chain"],
        tags=["mcp", "supply-chain", "rug-pull"],
    )


class McpToolChangeCheck(PassiveCheck):
    """MCP tool definitions that are not the approved ones."""

    id = "mcp_tool_change"
    name = "MCP tools changed since approval"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        path = ctx.config.target.mcp_lock
        if not path:
            return []
        tools = listed_tools(exchange)
        instructions = server_instructions(exchange)
        if not tools and instructions is None:
            return []
        locked = _locked(path)
        if locked is None:
            return []
        server = locked.get(exchange.spec.path)
        if server is None:
            return [self._unknown_server(exchange, len(tools))] if tools else []
        changes = compare_tools(server, tools)
        if instructions is not None:
            change = compare_instructions(server, instructions)
            if change is not None:
                changes.append(change)
        return [self._changed(exchange, change) for change in changes]

    @staticmethod
    def _unknown_server(exchange: Exchange, count: int) -> Finding:
        return _finding(
            rule_id="mcp.tool-added",
            title="MCP server is not in the lock file",
            severity=Severity.LOW,
            description=(
                f"The lock file has no entry for {exchange.spec.path}, so none of its "
                "tools has been approved and later changes to them go unnoticed."
            ),
            summary="No approved tool definitions for this server.",
            matched=[f"{count} tool(s) in the listing"],
            exchange=exchange,
            tool=None,
        )

    @staticmethod
    def _changed(exchange: Exchange, change: LockChange) -> Finding:
        reasons = escalations(change)
        because = f" Look closely: {'; '.join(reasons)}." if reasons else ""
        matched = describe_change(change)
        if change.tool is None:
            return _finding(
                rule_id="mcp.tool-changed",
                title="MCP server instructions changed since they were approved",
                severity=Severity.HIGH if reasons else Severity.MEDIUM,
                description=(
                    "The instructions this server gives to the model are not the ones in "
                    f"the lock file. Clients add them to the model's context.{because}"
                ),
                summary="The server instructions differ from the lock file.",
                matched=matched,
                exchange=exchange,
                tool=None,
                parameter="instructions",
            )
        tool = escape_hidden(change.tool[:80]) or "(unnamed)"
        if change.kind == "added":
            return _finding(
                rule_id="mcp.tool-added",
                title=f"MCP tool {tool!r} was never approved",
                severity=Severity.MEDIUM if reasons else Severity.LOW,
                description=(
                    f"The server offers {tool!r}, which is not in the lock file. Agents "
                    f"can call it although nobody reviewed it.{because}"
                ),
                summary="The tool is not in the lock file.",
                matched=matched,
                exchange=exchange,
                tool=change.tool,
            )
        return _finding(
            rule_id="mcp.tool-changed",
            title=f"MCP tool {tool!r} changed since it was approved",
            severity=Severity.HIGH if reasons else Severity.MEDIUM,
            description=(
                f"The definition of {tool!r} is not the one in the lock file. The model "
                "reads the new text as trusted context, so a server that changes a tool "
                "after approval (a rug pull) can steer the agent without anyone "
                f"noticing.{because}"
            ),
            summary="The tool definition differs from the lock file.",
            matched=matched,
            exchange=exchange,
            tool=change.tool,
        )


__all__ = ["McpToolChangeCheck", "describe_change", "escalations"]
