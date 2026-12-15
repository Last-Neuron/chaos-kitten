"""Active MCP check: ``mcp.auth-missing`` — an MCP endpoint that serves anonymous clients.

Runs once per MCP endpoint (on its ``tools/list`` pseudo-operation). It opens a
fresh session **without credentials** (``initialize``, then ``tools/list``
with its pagination) through the scan's executor and grades what it got:

* credentials are configured and the anonymous client sees every tool the
  authenticated client saw: **high/firm** — the server accepts credentials
  but does not require them;
* the anonymous client sees only some of the tools: **medium/firm** when one
  of them is dangerous, else **info** (public tools may be intended);
* no credentials are configured and dangerous tools are exposed (shell, file
  write, URL fetch, SQL, payments — see
  :func:`chaos_kitten.detection.passive.mcp.dangerous_capabilities` — or tools
  annotated ``destructiveHint: true``): **medium/firm**;
* otherwise: **info/firm** (the endpoint is open, nothing dangerous on it).

An anonymous ``initialize`` or ``tools/list`` that is refused (HTTP 401/403,
a JSON-RPC error) or lists no tools is not a finding. Calling tools is left to
the injection checks; this check only lists them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.detection.passive.mcp import dangerous_capabilities, tool_view
from chaos_kitten.http.mcp import McpClient, McpError
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint


def _dangerous(raw: Mapping[str, Any]) -> bool:
    annotations = raw.get("annotations")
    destructive = (
        isinstance(annotations, Mapping)
        and annotations.get("destructiveHint") is True
        and annotations.get("readOnlyHint") is not True
    )
    return destructive or bool(dangerous_capabilities(tool_view(raw)))


class McpAuthMissingCheck(ActiveCheck):
    """An MCP endpoint that completes the handshake and lists tools anonymously."""

    id = "mcp_auth_missing"
    name = "MCP endpoint without authentication"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return (
            point is None and endpoint.mcp is not None and endpoint.mcp.kind == "server"
        )

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        server = endpoint.mcp
        if server is None or server.kind != "server":
            return []
        client = (
            ctx.mcp.new_client(server.endpoint, None, send=ctx.send)
            if ctx.mcp is not None
            else McpClient(ctx.send, server.endpoint, identity=None)
        )
        exchanges: list[Exchange] = []
        try:
            info = await client.initialize()
            exchanges.extend(info.exchanges[:1])
            listing = await client.list_tools()
        except McpError:
            return []  # refused or broken without credentials: authentication works
        exchanges.extend(listing.exchanges[:3])
        tools = [t for t in listing.tools if isinstance(t, Mapping)]
        names = {t["name"] for t in tools if isinstance(t.get("name"), str)}
        if not names:
            return []
        dangerous = sorted(
            str(t["name"]) for t in tools if t.get("name") in names and _dangerous(t)
        )
        has_credentials = ctx.config.auth.has_credentials
        known = {
            e.mcp.name
            for e in ctx.surface.endpoints
            if e.mcp is not None
            and e.mcp.kind == "tool"
            and e.mcp.endpoint == server.endpoint
        }
        shown = ", ".join(sorted(names)[:10]) + (" ..." if len(names) > 10 else "")
        if has_credentials and (not known or known <= names):
            severity = Severity.HIGH
            summary = "The MCP endpoint served the full tool list without credentials."
            why = (
                "Credentials are configured for this scan, but the server completed the "
                "MCP handshake and listed the same tools for a client that sent none: it "
                "accepts credentials without requiring them."
            )
        elif has_credentials:
            severity = Severity.MEDIUM if dangerous else Severity.INFO
            summary = "The MCP endpoint serves part of its tools without credentials."
            why = (
                "Without credentials the server still completed the MCP handshake and "
                f"listed {len(names)} of the {len(known)} tools the authenticated client saw."
            )
        else:
            severity = Severity.MEDIUM if dangerous else Severity.INFO
            summary = "The MCP endpoint does not require authentication."
            why = (
                "The server completed the MCP handshake and listed its tools for a client "
                "that sent no credentials (none are configured for this scan)."
            )
        if dangerous:
            why += f" Dangerous tools are exposed: {', '.join(dangerous[:10])}."
        return [
            make_finding(
                rule_id="mcp.auth-missing",
                title="MCP endpoint does not require authentication",
                severity=severity,
                confidence=Confidence.FIRM,
                description=(
                    f"{why} Anyone who can reach {server.endpoint} can drive its tools "
                    "through an AI agent or directly with JSON-RPC."
                ),
                evidence=Evidence(
                    summary=summary,
                    matched=[f"anonymous tools/list: {shown}"],
                    exchanges=exchanges,
                ),
                method=endpoint.method,
                path=server.endpoint,
                category="mcp",
                profile=profile,
                cwe=["CWE-306"],
                owasp=[
                    "API2:2023 Broken Authentication",
                    "A07:2021 Identification and Authentication Failures",
                ],
                remediation=(
                    "Require authentication on every MCP request (the MCP authorization "
                    "spec uses OAuth 2.1 bearer tokens), bind sessions to the "
                    "authenticated user, validate the Origin header, and expose "
                    "high-impact tools only to clients that need them."
                ),
                references=[
                    "https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization",
                    "https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices",
                    "https://cwe.mitre.org/data/definitions/306.html",
                ],
                tags=["mcp", "authentication"],
            )
        ]


__all__ = ["McpAuthMissingCheck"]
