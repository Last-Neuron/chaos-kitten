import { describe, expect, it } from "vitest";

import { rpcExchange } from "../api/mock/agentic";
import type { Exchange } from "../api/types";
import { makeFinding } from "../test/fixtures";
import { prettyBody } from "./http";
import { EMPTY_FINDING_FILTER, filterFindings } from "./filters";
import {
  coverageMcp,
  displayPath,
  findingMcp,
  findingMcpTool,
  highlightTerms,
  isEventStream,
  isMcpFinding,
  jsonRpcRequest,
  listedTool,
  mcpArgumentName,
  mcpSpecSource,
  parseJsonRpcMessages,
  parseToolKey,
  prettySse,
  sseDataBlocks,
  toolOutput,
} from "./mcp";

const BASE = "http://localhost:5000";

function call(tool: string, args: Record<string, unknown>, result: Record<string, unknown>, opts: { sse?: boolean; id?: number } = {}): Exchange {
  const id = opts.id ?? 7;
  return rpcExchange({
    base: BASE,
    endpoint: "/mcp",
    id,
    method: "tools/call",
    params: { name: tool, arguments: args },
    answer: { jsonrpc: "2.0", id, ...result },
    tool,
    at: Date.UTC(2026, 11, 14),
    seed: `t-${tool}`,
    ...(opts.sse ? { sse: true } : {}),
  });
}

describe("endpoint keys", () => {
  it("parses tool keys and labels coverage", () => {
    expect(parseToolKey("POST /mcp#tool.read_file")).toEqual({ path: "/mcp", tool: "read_file" });
    expect(parseToolKey("POST /mcp")).toBeNull();
    expect(parseToolKey(null)).toBeNull();
    // Older servers: derived from the key; newer: the server's `mcp` label.
    expect(coverageMcp({ key: "POST /mcp#tool.echo", mcp: undefined })).toEqual({ endpoint: "/mcp", kind: "tool", tool: "echo" });
    expect(coverageMcp({ key: "POST /mcp", mcp: { endpoint: "/mcp", kind: "server", tool: null } })).toMatchObject({ kind: "server" });
    expect(coverageMcp({ key: "POST /mcp", mcp: null })).toBeNull();
  });

  it("reads tool arguments and MCP-only spec sources", () => {
    expect(mcpArgumentName("params.arguments.order_id")).toBe("order_id");
    expect(mcpArgumentName("params.arguments.")).toBeNull();
    expect(mcpArgumentName("order_id")).toBeNull();
    expect(mcpSpecSource("mcp:/mcp,/mcp-secure")).toEqual(["/mcp", "/mcp-secure"]);
    expect(mcpSpecSource("http://localhost:5000/openapi.yaml")).toBeNull();
  });
});

describe("JSON-RPC and SSE parsing", () => {
  const sse = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n: keep-alive\n\ndata: {"jsonrpc":"2.0",\ndata: "id":2,"result":{}}\n\n';

  it("splits SSE events, joining multi-line data", () => {
    expect(isEventStream("text/event-stream", "")).toBe(true);
    expect(isEventStream("", "data: {}\n\n")).toBe(true);
    expect(isEventStream("application/json", '{"data:":1}')).toBe(false);
    expect(sseDataBlocks(sse)).toEqual(['{"jsonrpc":"2.0","id":1,"result":{"ok":true}}', '{"jsonrpc":"2.0",\n"id":2,"result":{}}']);
    expect(parseJsonRpcMessages(sse, "text/event-stream").map((m) => m.id)).toEqual([1, 2]);
  });

  it("parses JSON bodies and batches, and never throws on junk", () => {
    expect(parseJsonRpcMessages('[{"jsonrpc":"2.0","id":1,"result":1},{"jsonrpc":"2.0","id":2,"result":2}]')).toHaveLength(2);
    expect(parseJsonRpcMessages("not json")).toEqual([]);
    expect(parseJsonRpcMessages("data: {broken\n\n", "text/event-stream")).toEqual([]);
    expect(parseJsonRpcMessages("")).toEqual([]);
  });

  it("pretty-prints JSON inside SSE data lines", () => {
    const pretty = prettySse('event: message\ndata: {"a":1}\n\n');
    // Readable rather than valid SSE (the raw view keeps the wire format).
    expect(pretty).toBe('event: message\ndata: {\n  "a": 1\n}\n\n');
    expect(prettySse("data: plain text\n")).toBe("data: plain text\n");
    // prettyBody routes event streams through it.
    expect(prettyBody('data: {"a":1}\n\n', "text/event-stream")).toBe('data: {\n  "a": 1\n}\n\n');
  });
});

describe("tool output", () => {
  it("decodes the text a model would read from a JSON answer", () => {
    const ex = call("read_file", { path: "readme.md" }, { result: { content: [{ type: "text", text: 'line "one"\nline two' }], isError: false } });
    expect(jsonRpcRequest(ex)).toMatchObject({ method: "tools/call", tool: "read_file", id: 7, arguments: { path: "readme.md" } });
    expect(toolOutput(ex)).toEqual({ text: 'line "one"\nline two', isError: false, structured: null, rpcError: null, sse: false });
  });

  it("decodes SSE answers, tool errors and structured content", () => {
    const ex = call(
      "lookup_order",
      { order_id: "'" },
      { result: { content: [{ type: "text", text: "Database error" }, { type: "image", data: "" }], isError: true, structuredContent: { code: 1 } } },
      { sse: true },
    );
    const out = toolOutput(ex);
    expect(out).toMatchObject({ text: "Database error\n[image content]", isError: true, sse: true });
    expect(out?.structured).toBe('{\n  "code": 1\n}');
  });

  it("reports JSON-RPC errors and ignores non-JSON-RPC exchanges", () => {
    const ex = call("echo", {}, { error: { code: -32602, message: "Invalid params" } });
    expect(toolOutput(ex)).toMatchObject({ text: "Invalid params", isError: true, rpcError: "-32602: Invalid params" });
    const rest = { ...ex, spec: { ...ex.spec, body: { kind: "json" as const, value: { hello: "world" } } }, request: ex.request ? { ...ex.request, body: '{"hello":"world"}' } : null };
    expect(jsonRpcRequest(rest)).toBeNull();
    expect(toolOutput(rest)).toBeNull();
  });

  it("picks the answer with the request's id", () => {
    const ex = call("echo", { text: "hi" }, { result: { content: [{ type: "text", text: "wrong" }] } }, { id: 3 });
    if (!ex.response) throw new Error("no response");
    ex.response.body = '[{"jsonrpc":"2.0","method":"notifications/progress"},{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"other"}]}},{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"mine"}]}}]';
    expect(toolOutput(ex)?.text).toBe("mine");
  });

  it("shows the listed entry of a tool in tools/list evidence", () => {
    const ex = rpcExchange({
      base: BASE,
      endpoint: "/mcp",
      id: 2,
      method: "tools/list",
      params: {},
      answer: { jsonrpc: "2.0", id: 2, result: { tools: [{ name: "a" }, { name: "add_numbers", description: "<IMPORTANT>" }] } },
      sse: true,
      at: 0,
      seed: "list",
    });
    expect(listedTool(ex, "add_numbers")).toBe('{\n  "name": "add_numbers",\n  "description": "<IMPORTANT>"\n}');
    expect(listedTool(ex, "missing")).toBeNull();
    expect(listedTool(ex, null)).toBeNull();
    expect(toolOutput(ex)).toBeNull();
  });
});

describe("findings", () => {
  const sqli = makeFinding({
    rule_id: "sqli.error",
    method: "POST",
    path: "/mcp",
    parameter: "params.arguments.order_id",
    location: "body",
    evidence: { summary: "", matched: [], exchanges: [call("lookup_order", { order_id: "'" }, { result: { content: [] } })], baseline: null },
  });

  it("finds the tool from the key, the evidence or the parameter", () => {
    const keyed = { ...makeFinding(), endpoint: "POST /mcp#tool.read_file" };
    expect(findingMcpTool(keyed)).toBe("read_file");
    expect(findingMcpTool(sqli)).toBe("lookup_order");
    // Current reports put the tool in the path (and so in the endpoint key).
    const poisoning = makeFinding({ rule_id: "mcp.tool-poisoning", category: "mcp", method: "POST", path: "/mcp#tool.add_numbers", parameter: null, location: null });
    expect(poisoning.endpoint).toBe("POST /mcp#tool.add_numbers");
    expect(findingMcpTool(poisoning)).toBe("add_numbers");
    expect(findingMcp(poisoning)).toEqual({ kind: "tool", tool: "add_numbers" });
    // Older reports named the tool in the parameter of a finding on the server.
    const older = makeFinding({ rule_id: "mcp.tool-poisoning", category: "mcp", method: "POST", path: "/mcp", parameter: "add_numbers", location: null });
    expect(findingMcp(older)).toEqual({ kind: "tool", tool: "add_numbers" });
    const auth = makeFinding({ rule_id: "mcp.auth-missing", category: "mcp", method: "POST", path: "/mcp", parameter: null, location: null });
    expect(findingMcp(auth)).toEqual({ kind: "server", tool: null });
    // A REST finding is not an MCP finding.
    expect(findingMcpTool(makeFinding())).toBeNull();
    expect(isMcpFinding(makeFinding())).toBe(false);
    expect(isMcpFinding(sqli)).toBe(true);
    expect(isMcpFinding(auth)).toBe(true);
  });

  it("shows the server path of tool findings and filters them by tool key", () => {
    expect(displayPath("/mcp#tool.read_file")).toBe("/mcp");
    expect(displayPath("/api/items")).toBe("/api/items");
    expect(displayPath(null)).toBeNull();
    const current = makeFinding({ method: "POST", path: "/mcp#tool.lookup_order", parameter: "params.arguments.order_id", location: "body" });
    const other = makeFinding({ method: "POST", path: "/mcp#tool.read_file", parameter: "params.arguments.path", location: "body" });
    const byKey = (q: string) => filterFindings([current, sqli, other], { ...EMPTY_FINDING_FILTER, q }).map((f) => f.path);
    // The endpoints table filters a tool row by its key path; older findings on `/mcp` match too.
    expect(byKey("/mcp#tool.lookup_order")).toEqual(["/mcp#tool.lookup_order", "/mcp"]);
    expect(byKey("/mcp#tool.read_file")).toEqual(["/mcp#tool.read_file"]);
  });

  it("highlights the snippets of MCP match descriptions", () => {
    const terms = highlightTerms({
      evidence: { summary: "", matched: ["hidden-markup in description [37:48]: <IMPORTANT>", "x"], exchanges: [], baseline: null },
      payload: "'",
    });
    expect(terms).toEqual(["hidden-markup in description [37:48]: <IMPORTANT>", "<IMPORTANT>", "x"]);
  });
});
