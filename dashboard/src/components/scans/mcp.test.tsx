import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { agenticMcpCoverage, mcpPreview, rpcExchange } from "../../api/mock/agentic";
import { makeFinding } from "../../test/fixtures";
import { ExchangeViewer } from "../findings/ExchangeViewer";
import { FindingsTable } from "../findings/FindingsTable";
import { EndpointsPanel } from "./EndpointsPanel";
import { SpecPreviewPanel } from "./SpecPreviewPanel";

describe("MCP surface", () => {
  it("previews MCP servers and tools with what a safe scan does with them", () => {
    const listed = mcpPreview(["/mcp"], { authenticated: false });
    render(
      <SpecPreviewPanel
        preview={{ title: "Vulnerable Kitten Lab", version: null, spec_format: "mcp", servers: ["/mcp"], endpoints: listed.endpoints, warnings: [], source: null }}
      />,
    );
    expect(screen.getByText("MCP")).toBeInTheDocument();
    expect(screen.getByText(/8 endpoints · 7 MCP tools on 1 server/)).toBeInTheDocument();
    expect(screen.getByText(/Vulnerable Kitten Lab 1\.0\.0 · protocol 2025-06-18/)).toBeInTheDocument();
    const purge = screen.getByTitle("MCP tool purge_notes").closest("tr");
    expect(purge && within(purge).getByText("skipped in safe mode")).toBeInTheDocument();
    const lookup = screen.getByTitle("MCP tool lookup_order").closest("tr");
    expect(lookup && within(lookup).getByText("read-only")).toBeInTheDocument();
    expect(lookup && within(lookup).getByTitle("tool argument · required")).toHaveTextContent("arg:order_id");
  });

  it("labels coverage rows and finds a tool's findings by its name", () => {
    const onShow = vi.fn();
    const rows = agenticMcpCoverage(["/mcp"], { authenticated: true }).map((c) => (c.mcp?.tool === "read_file" ? { ...c, findings: 2 } : c));
    render(<EndpointsPanel coverage={rows} onShowFindings={onShow} />);
    screen.getByRole("button", { name: "Show 2 findings for POST /mcp tool read_file" }).click();
    expect(onShow).toHaveBeenCalledWith(expect.objectContaining({ key: "POST /mcp#tool.read_file" }));
    expect(screen.getByText("MCP server")).toBeInTheDocument();
  });

  it("shows the tool and argument of MCP findings in the findings table", () => {
    const at = Date.UTC(2026, 11, 14);
    const ex = rpcExchange({
      base: "http://localhost:5000",
      endpoint: "/mcp",
      id: 3,
      method: "tools/call",
      params: { name: "lookup_order", arguments: { order_id: "'" } },
      answer: { jsonrpc: "2.0", id: 3, result: { content: [{ type: "text", text: "Database error" }], isError: true } },
      tool: "lookup_order",
      at,
      seed: "t",
    });
    const finding = makeFinding({
      method: "POST",
      path: "/mcp#tool.lookup_order",
      parameter: "params.arguments.order_id",
      location: "body",
      evidence: { summary: "", matched: ["Database error"], exchanges: [ex], baseline: null },
    });
    render(<FindingsTable findings={[finding]} sort={{ key: "severity", dir: "desc" }} onSort={vi.fn()} onOpen={vi.fn()} selectedId={null} />);
    expect(screen.getByTitle("MCP tool lookup_order")).toBeInTheDocument();
    expect(screen.getByTitle("params.arguments.order_id")).toHaveTextContent("argument order_id");
    // The tool is a badge; the path shows the server only.
    expect(screen.getAllByText("/mcp").length).toBeGreaterThan(0);
    expect(screen.queryByText(/#tool\./)).not.toBeInTheDocument();

    render(<ExchangeViewer exchange={ex} title="Attack exchange" highlight={["Database error"]} tool="lookup_order" />);
    expect(screen.getByTitle("JSON-RPC method (Model Context Protocol)")).toHaveTextContent("tools/calllookup_order");
    expect(screen.getByText("isError")).toBeInTheDocument();
    expect(screen.getByText("Tool output (decoded)")).toBeInTheDocument();
  });
});
