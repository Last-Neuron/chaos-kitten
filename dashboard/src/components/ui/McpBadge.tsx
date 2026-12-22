import { Plug, Wrench } from "lucide-react";

import type { McpRef } from "../../api/types";
import { cn } from "../../lib/cn";
import { Badge } from "./Badge";
import { MethodBadge } from "./MethodBadge";

/** `tool read_file`: the MCP tool an endpoint or finding is about. */
export function McpToolBadge({ tool, className }: { tool: string; className?: string }) {
  return (
    <Badge tone="brand" className={cn("max-w-full min-w-0", className)} title={`MCP tool ${tool}`}>
      <Wrench className="size-3 shrink-0" aria-hidden />
      <span className="font-normal opacity-75">tool</span>
      <span className="truncate font-mono">{tool}</span>
    </Badge>
  );
}

/** `MCP server`: the JSON-RPC endpoint itself (initialize, tools/list). */
export function McpServerBadge({ className }: { className?: string }) {
  return (
    <Badge tone="info" className={className} title="Model Context Protocol server (JSON-RPC over HTTP)">
      <Plug className="size-3 shrink-0" aria-hidden />
      MCP server
    </Badge>
  );
}

/**
 * Method + path of an endpoint; MCP tools read `POST /mcp · tool read_file`
 * and MCP servers get an "MCP server" badge.
 */
export function EndpointLabel({
  method,
  path,
  mcp,
  className,
  pathClassName,
}: {
  method: string | null | undefined;
  path: string;
  mcp?: Pick<McpRef, "kind" | "tool"> | null;
  className?: string;
  pathClassName?: string;
}) {
  return (
    <div className={cn("flex min-w-0 items-center gap-2", className)}>
      <MethodBadge method={method} />
      <span className={cn("min-w-0 truncate font-mono text-body-2-regular", pathClassName)}>{path}</span>
      {mcp?.kind === "tool" && mcp.tool ? (
        <>
          <span className="text-subtle" aria-hidden>
            ·
          </span>
          <McpToolBadge tool={mcp.tool} />
        </>
      ) : null}
      {mcp?.kind === "server" ? <McpServerBadge /> : null}
    </div>
  );
}
