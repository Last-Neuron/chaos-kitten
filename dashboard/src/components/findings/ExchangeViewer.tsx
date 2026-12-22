import { Braces, Clock, TriangleAlert } from "lucide-react";
import { useState } from "react";

import type { Exchange } from "../../api/types";
import { cn } from "../../lib/cn";
import { formatBytes } from "../../lib/format";
import { exchangeLabel, formatRequest, formatResponse, statusTone } from "../../lib/http";
import { jsonRpcRequest, listedTool, toolOutput } from "../../lib/mcp";
import { Badge } from "../ui/Badge";
import { CodeBlock } from "../ui/CodeBlock";

const ERROR_LABELS: Record<string, string> = {
  timeout: "Timed out",
  connect: "Connection failed",
  tls: "TLS error",
  protocol: "Protocol error",
  proxy: "Proxy error",
  too_many_redirects: "Too many redirects",
  rate_limited: "Rate limited",
  scope_blocked: "Blocked by scope policy",
  safety_blocked: "Blocked by safety policy",
  budget_exhausted: "Request budget exhausted",
  invalid_request: "Invalid request",
  dry_run: "Dry run (not sent)",
  cancelled: "Cancelled",
};

/**
 * Request + response of one recorded exchange, with matched strings
 * highlighted. MCP (JSON-RPC) exchanges also show the decoded tool output
 * (what an agent's model would read) and, for `tools/list` evidence, the
 * listed tool the finding is about.
 */
export function ExchangeViewer({
  exchange,
  title,
  highlight,
  baseline,
  tool = null,
}: {
  exchange: Exchange;
  title: string;
  highlight: readonly string[];
  baseline?: Exchange | null;
  /** The MCP tool the finding is about (picks the `tools/list` entry to show). */
  tool?: string | null;
}) {
  const [pretty, setPretty] = useState(true);
  const [showBaseline, setShowBaseline] = useState(false);
  const res = exchange.response;
  const rpc = jsonRpcRequest(exchange);
  const output = rpc ? toolOutput(exchange) : null;
  const listed = rpc ? listedTool(exchange, tool) : null;
  const prettyToggle = (
    <button
      type="button"
      aria-pressed={pretty}
      onClick={() => {
        setPretty((p) => !p);
      }}
      className={cn(
        "inline-flex items-center gap-1 rounded-md px-2 py-1 text-caption-1-regular font-medium transition-colors hover:bg-surface-3 hover:text-fg",
        pretty ? "text-fg" : "text-muted",
      )}
      title="Pretty-print JSON bodies (and JSON in Server-Sent Events)"
    >
      <Braces className="size-3.5" aria-hidden />
      <span className="hidden sm:inline">Pretty</span>
    </button>
  );
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="text-body-2-regular font-semibold text-fg">{title}</h4>
        <span className="min-w-0 truncate font-mono text-caption-1-regular text-subtle">{exchangeLabel(exchange)}</span>
        {rpc ? (
          <Badge tone="brand" mono title="JSON-RPC method (Model Context Protocol)">
            {rpc.method}
            {rpc.tool ? <span className="font-sans font-normal opacity-80">{rpc.tool}</span> : null}
          </Badge>
        ) : null}
        {output?.sse ? (
          <Badge tone="info" title="The server answered with a Server-Sent-Events stream">
            SSE
          </Badge>
        ) : null}
        <div className="ml-auto flex items-center gap-2">
          {res ? (
            <>
              <Badge tone={statusTone(res.status)} mono>
                {res.status} {res.reason}
              </Badge>
              <span className="inline-flex items-center gap-1 text-caption-1-regular text-subtle tabular-nums">
                <Clock className="size-3" aria-hidden />
                {Math.round(res.elapsed_ms)} ms · {formatBytes(res.body_size)}
              </span>
            </>
          ) : null}
          {exchange.spec.identity === null ? <Badge tone="warning">no credentials</Badge> : null}
          {exchange.spec.identity && exchange.spec.identity !== "default" ? <Badge tone="info">as {exchange.spec.identity}</Badge> : null}
        </div>
      </div>
      {exchange.request ? (
        <CodeBlock
          label="Request"
          code={formatRequest(exchange.request, { pretty })}
          highlight={highlight}
          maxHeight="16rem"
          actions={prettyToggle}
          copyLabel="Copy request"
        />
      ) : null}
      {output && (output.text || output.structured) ? (
        <div className="space-y-2">
          <CodeBlock
            label={
              <span className="inline-flex items-center gap-2">
                {output.rpcError ? "JSON-RPC error" : "Tool output (decoded)"}
                {output.isError ? <Badge tone="warning">{output.rpcError ? output.rpcError.split(":")[0] : "isError"}</Badge> : null}
              </span>
            }
            code={output.text || "(no text content)"}
            highlight={highlight}
            maxHeight="16rem"
            copyLabel="Copy tool output"
          />
          {output.structured ? (
            <CodeBlock label="Structured content" code={output.structured} highlight={highlight} maxHeight="12rem" copyLabel="Copy structured content" />
          ) : null}
        </div>
      ) : null}
      {listed ? <CodeBlock label="Tool as listed by tools/list" code={listed} highlight={highlight} maxHeight="16rem" copyLabel="Copy tool" /> : null}
      {res ? (
        <CodeBlock label="Response" code={formatResponse(res, { pretty })} highlight={highlight} maxHeight="22rem" copyLabel="Copy response" />
      ) : (
        <div className="flex items-start gap-2 rounded-xl bg-warn/8 px-3.5 py-3 text-body-regular">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <div>
            <p className="font-medium">{ERROR_LABELS[exchange.error_kind] ?? "No response"}</p>
            {exchange.error ? <p className="mt-0.5 text-body-2-regular text-muted">{exchange.error}</p> : null}
          </div>
        </div>
      )}
      {baseline?.response ? (
        <div>
          <button
            type="button"
            aria-expanded={showBaseline}
            onClick={() => {
              setShowBaseline((v) => !v);
            }}
            className="link text-body-2-regular"
          >
            {showBaseline ? "Hide" : "Compare with"} the benign baseline response ({baseline.response.status})
          </button>
          {showBaseline ? (
            <CodeBlock
              className="mt-2"
              label="Baseline response (benign request)"
              code={formatResponse(baseline.response, { pretty })}
              highlight={highlight}
              maxHeight="16rem"
              copyLabel="Copy baseline"
            />
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
