import { Lock, TriangleAlert } from "lucide-react";

import type { SpecPreview, SpecPreviewEndpoint } from "../../api/types";
import { maskUrlCredentials } from "../../lib/format";
import { Badge } from "../ui/Badge";
import { EndpointLabel } from "../ui/McpBadge";

const FORMAT_LABELS: Record<string, string> = {
  "openapi-2.0": "Swagger 2.0",
  "openapi-3.0": "OpenAPI 3.0",
  "openapi-3.1": "OpenAPI 3.1",
  "postman-2.1": "Postman 2.1",
  graphql: "GraphQL",
  mcp: "MCP",
};

/** What a scan does with an MCP tool: calls it (read-only), or skips it unless destructive mode is on. */
function McpToolNotes({ endpoint }: { endpoint: SpecPreviewEndpoint }) {
  const mcp = endpoint.mcp;
  if (!mcp) return null;
  if (mcp.kind === "server") {
    const details = [mcp.server, mcp.protocol_version ? `protocol ${mcp.protocol_version}` : null].filter(Boolean).join(" · ");
    return details ? <span className="truncate text-xs text-subtle">{details}</span> : null;
  }
  if (mcp.may_change_state) {
    return (
      <Badge tone="warning" title="The tool may change state: a safe scan lists it but never calls it (allow destructive tests to call it).">
        skipped in safe mode
      </Badge>
    );
  }
  return mcp.read_only ? (
    <Badge tone="success" title="The server annotates the tool as read-only">
      read-only
    </Badge>
  ) : null;
}

export function SpecPreviewPanel({ preview }: { preview: SpecPreview }) {
  const secured = preview.endpoints.filter((e) => e.requires_auth).length;
  const tools = preview.endpoints.filter((e) => e.mcp?.kind === "tool").length;
  const servers = preview.endpoints.filter((e) => e.mcp?.kind === "server").length;
  return (
    <div className="overflow-hidden rounded-xl border border-line">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-line bg-surface-2/60 px-4 py-3">
        <h3 className="text-sm font-semibold">
          {preview.title ?? "Untitled API"}
          {preview.version ? <span className="ml-1.5 font-normal text-subtle">v{preview.version}</span> : null}
        </h3>
        <Badge tone="brand">{FORMAT_LABELS[preview.spec_format] ?? preview.spec_format}</Badge>
        <span className="text-[13px] text-muted">
          {preview.endpoints.length} endpoint{preview.endpoints.length === 1 ? "" : "s"}
          {servers ? ` · ${tools} MCP tool${tools === 1 ? "" : "s"} on ${servers} server${servers === 1 ? "" : "s"}` : ""} · {secured} require auth
        </span>
        {preview.servers.length ? (
          <span className="truncate font-mono text-xs text-subtle sm:ml-auto">{preview.servers.map((s) => maskUrlCredentials(s)).join(", ")}</span>
        ) : null}
        {preview.source ? (
          <p className="w-full truncate text-xs text-subtle">
            Read from <span className="font-mono text-muted">{maskUrlCredentials(preview.source)}</span>
          </p>
        ) : null}
      </div>
      {preview.warnings.length ? (
        <ul className="space-y-1 border-b border-line bg-warn/8 px-4 py-2.5 text-[13px] text-muted">
          {preview.warnings.map((w) => (
            <li key={w} className="flex items-start gap-2">
              <TriangleAlert className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden />
              {maskUrlCredentials(w)}
            </li>
          ))}
        </ul>
      ) : null}
      <div className="max-h-80 overflow-auto">
        <table className="w-full text-left text-[13px]">
          <caption className="sr-only">Endpoints found in the spec and on the MCP servers</caption>
          <thead className="sticky top-0 bg-surface text-xs text-subtle">
            <tr className="border-b border-line">
              <th scope="col" className="py-2 pr-2 pl-4 font-medium">
                Endpoint
              </th>
              <th scope="col" className="hidden px-2 py-2 font-medium md:table-cell">
                Summary
              </th>
              <th scope="col" className="py-2 pr-4 pl-2 font-medium">
                Parameters
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {preview.endpoints.map((e) => (
              <tr key={e.key}>
                <td className="py-2 pr-2 pl-4">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <EndpointLabel method={e.method} path={e.path} mcp={e.mcp ?? null} />
                    {e.requires_auth ? <Lock className="size-3.5 text-subtle" aria-label="Requires authentication" /> : null}
                    <McpToolNotes endpoint={e} />
                  </div>
                </td>
                <td className="hidden max-w-64 truncate px-2 py-2 text-muted md:table-cell">{e.mcp?.title ?? e.summary ?? "—"}</td>
                <td className="py-2 pr-4 pl-2">
                  <div className="flex flex-wrap gap-1">
                    {e.parameters.length === 0 ? <span className="text-subtle">—</span> : null}
                    {e.parameters.map((p) => (
                      <Badge
                        key={`${p.location}:${p.name}`}
                        mono
                        title={`${e.mcp ? "tool argument" : p.location}${p.required ? " · required" : ""}`}
                      >
                        <span className="text-subtle">{e.mcp ? "arg" : p.location}:</span>
                        {p.name}
                        {p.required ? <span className="text-danger">*</span> : null}
                      </Badge>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
