import { Plug, Plus, X } from "lucide-react";
import { useId, useRef } from "react";

import { MAX_MCP_ENDPOINTS, type ScanFormErrors } from "../../lib/scanForm";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";

/**
 * The repeatable "MCP servers" field of the New scan form
 * (`target.mcp_endpoints`): one input per Streamable HTTP endpoint.
 */
export function McpEndpointsField({
  values,
  onChange,
  errors,
  autoSpec,
}: {
  values: readonly string[];
  onChange: (values: string[]) => void;
  errors: ScanFormErrors;
  /** The spec is auto-discovered: with MCP servers set, only they are scanned. */
  autoSpec: boolean;
}) {
  const id = useId();
  const listRef = useRef<HTMLUListElement>(null);
  const filled = values.filter((v) => v.trim()).length;
  const full = values.length >= MAX_MCP_ENDPOINTS;
  const focusRow = (index: number) => {
    // After React commits the new row.
    setTimeout(() => {
      listRef.current?.querySelectorAll<HTMLInputElement>("input")[index]?.focus();
    }, 0);
  };
  const add = (value = "") => {
    if (full) return;
    onChange([...values, value]);
    focusRow(values.length);
  };
  const remove = (index: number) => {
    onChange(values.filter((_, i) => i !== index));
    if (values.length > 1) focusRow(Math.max(0, index - 1));
  };
  const groupError = errors.mcpEndpoints;

  return (
    <div role="group" aria-labelledby={`${id}-title`} aria-describedby={`${id}-help`} className="space-y-3 border-t border-line pt-5">
      <div className="flex flex-wrap items-center gap-2">
        <Plug className="size-4 text-fg" aria-hidden />
        <h3 id={`${id}-title`} className="text-body-regular font-semibold">
          MCP servers
        </h3>
        <Badge tone="neutral">Optional</Badge>
      </div>
      <p id={`${id}-help`} className="text-body-2-regular text-muted">
        Model Context Protocol servers the target exposes to AI agents (Streamable HTTP: JSON-RPC over <span className="font-mono">POST</span>
        , e.g. <span className="font-mono text-fg">/mcp</span>). The kitten lists their tools with the default identity, checks tool
        descriptions for hidden instructions and attacks every tool argument. Tools that may change state are listed but only called in
        destructive mode.
      </p>
      {values.length ? (
        <ul ref={listRef} className="space-y-2">
          {values.map((value, i) => {
            const error = errors[`mcpEndpoints.${i}`];
            const errorId = `${id}-err-${i}`;
            return (
              // Rows have no identity beyond their position (like the server's list).
              <li key={i}>
                <div className="flex items-center gap-2">
                  <input
                    aria-label={`MCP server ${i + 1}`}
                    aria-invalid={error ? true : undefined}
                    aria-describedby={error ? errorId : undefined}
                    spellCheck={false}
                    autoComplete="off"
                    className="field-input font-mono"
                    value={value}
                    onChange={(e) => {
                      onChange(values.map((v, j) => (j === i ? e.target.value : v)));
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        // Enter adds the next row instead of submitting the form.
                        e.preventDefault();
                        if (value.trim()) add();
                      }
                    }}
                    placeholder="/mcp"
                  />
                  <Button
                    size="icon"
                    variant="ghost"
                    aria-label={`Remove MCP server ${i + 1}${value.trim() ? ` (${value.trim()})` : ""}`}
                    onClick={() => {
                      remove(i);
                    }}
                  >
                    <X className="size-4" aria-hidden />
                  </Button>
                </div>
                {error ? (
                  <p id={errorId} className="mt-1 text-body-2-regular font-medium text-danger">
                    {error}
                  </p>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          icon={<Plus className="size-4" aria-hidden />}
          disabled={full}
          onClick={() => {
            add();
          }}
        >
          Add MCP server
        </Button>
        {values.length === 0 ? (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              add("/mcp");
            }}
          >
            Add <span className="font-mono">/mcp</span>
          </Button>
        ) : null}
        <span className="text-caption-1-regular text-subtle">
          A path on the target (/mcp) or an absolute http(s) URL on an allowed domain · up to {MAX_MCP_ENDPOINTS}
        </span>
      </div>
      {groupError ? (
        <p role="alert" className="text-body-2-regular font-medium text-danger">
          {groupError}
        </p>
      ) : null}
      {autoSpec && filled > 0 ? (
        <p className="rounded-xl bg-warn/8 px-4 py-3 text-body-2-regular text-muted">
          <span className="font-medium text-fg">Only the MCP servers are scanned.</span> With MCP servers and no spec, the kitten does not look for a
          spec on the target. To scan the REST API as well, give its spec above (From URL, Upload file or Paste).
        </p>
      ) : null}
    </div>
  );
}
