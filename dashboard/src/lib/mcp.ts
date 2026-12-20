/**
 * MCP (Model Context Protocol) helpers: which endpoint or finding is an MCP
 * server or tool, and how to read JSON-RPC traffic (JSON or Server-Sent
 * Events) recorded as evidence.
 *
 * Everything here reads untrusted text from the scanned server: parsing is
 * bounded and never throws, and results are rendered as text only.
 */
import type { EndpointCoverage, Exchange, Finding, McpRef } from "../api/types";

/** `POST /mcp#tool.read_file` → `{ path: "/mcp", tool: "read_file" }` (as `ingest/mcp.py` builds keys). */
export function parseToolKey(key: string | null | undefined): { path: string; tool: string } | null {
  const m = /^POST (\S+)#tool\.(\S.*)$/.exec(key ?? "");
  return m ? { path: m[1] ?? "", tool: m[2] ?? "" } : null;
}

/**
 * The path to show for a finding: findings on an MCP tool carry the tool in
 * their path (`/mcp#tool.read_file`, so `endpoint` is the coverage key); the
 * tool is shown as a badge, so only `/mcp` is kept here.
 */
export function displayPath(path: string | null | undefined): string | null {
  if (path === null || path === undefined) return null;
  const at = path.indexOf("#tool.");
  return at > 0 ? path.slice(0, at) : path;
}

/**
 * The MCP label of a coverage entry: the server's `mcp` field, else (older
 * servers) derived from a tool key. A bare `POST /mcp` without `mcp` cannot
 * be told apart from a REST operation, so it stays unlabelled.
 */
export function coverageMcp(entry: Pick<EndpointCoverage, "key" | "mcp">): McpRef | null {
  if (entry.mcp) return entry.mcp;
  const parsed = parseToolKey(entry.key);
  return parsed ? { endpoint: parsed.path, kind: "tool", tool: parsed.tool } : null;
}

const ARGUMENT_PREFIX = "params.arguments.";

/** `params.arguments.order_id` → `order_id` (the tool argument an MCP finding is about). */
export function mcpArgumentName(parameter: string | null | undefined): string | null {
  if (!parameter?.startsWith(ARGUMENT_PREFIX)) return null;
  return parameter.slice(ARGUMENT_PREFIX.length) || null;
}

// ------------------------------------------------------------- JSON-RPC parsing

type JsonObject = Record<string, unknown>;

const MAX_PARSE_CHARS = 2_000_000;
const MAX_MESSAGES = 200;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function tryJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

function collect(value: unknown, out: JsonObject[]): void {
  if (Array.isArray(value)) {
    for (const item of value) if (isObject(item) && out.length < MAX_MESSAGES) out.push(item);
  } else if (isObject(value) && out.length < MAX_MESSAGES) {
    out.push(value);
  }
}

/** True for a `text/event-stream` content type, or a body that looks like SSE. */
export function isEventStream(contentType: string, body: string): boolean {
  if (contentType.includes("text/event-stream")) return true;
  return /^(?::[^\n]*\r?\n|event:|data:|id:)/.test(body.trimStart().slice(0, 64)) && !/^\s*[[{]/.test(body);
}

/** The `data:` payloads of an SSE stream, one string per event. */
export function sseDataBlocks(body: string): string[] {
  const out: string[] = [];
  let data: string[] = [];
  const flush = () => {
    if (data.length) out.push(data.join("\n"));
    data = [];
  };
  for (const line of body.slice(0, MAX_PARSE_CHARS).split(/\r\n|\r|\n/)) {
    if (line === "") flush();
    else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
    if (out.length >= MAX_MESSAGES) break;
  }
  flush();
  return out;
}

/** JSON-RPC messages in a response body: plain JSON (object or batch) or SSE `data:` lines. */
export function parseJsonRpcMessages(body: string, contentType = ""): JsonObject[] {
  const out: JsonObject[] = [];
  if (!body.trim()) return out;
  if (isEventStream(contentType, body)) {
    for (const block of sseDataBlocks(body)) collect(tryJson(block), out);
    return out;
  }
  if (body.length <= MAX_PARSE_CHARS) collect(tryJson(body), out);
  return out;
}

/** Pretty-print every JSON `data:` payload of an SSE stream for reading (other lines unchanged; the raw view keeps the wire format). */
export function prettySse(body: string): string {
  const lines = body.split(/\r\n|\r|\n/);
  const out: string[] = [];
  let data: string[] = [];
  const flush = () => {
    if (!data.length) return;
    const joined = data.join("\n");
    const parsed = tryJson(joined);
    if (parsed !== undefined && typeof parsed === "object" && parsed !== null) {
      out.push(...`data: ${JSON.stringify(parsed, null, 2)}`.split("\n"));
    } else {
      out.push(...data.map((d) => `data: ${d}`));
    }
    data = [];
  };
  for (const line of lines) {
    if (line.startsWith("data:")) {
      data.push(line.slice(5).replace(/^ /, ""));
      continue;
    }
    flush();
    out.push(line);
  }
  flush();
  return out.join("\n");
}

function header(headers: [string, string][], name: string): string {
  const lname = name.toLowerCase();
  return headers.find(([k]) => k.toLowerCase() === lname)?.[1] ?? "";
}

export interface JsonRpcCall {
  method: string;
  id: string | number | null;
  /** `params.name` of a `tools/call`. */
  tool: string | null;
  /** `params.arguments` of a `tools/call`. */
  arguments: unknown;
  params: unknown;
}

/** The JSON-RPC request an exchange sent (`null` for anything else). */
export function jsonRpcRequest(ex: Exchange): JsonRpcCall | null {
  let value: unknown = ex.spec.body?.kind === "json" ? ex.spec.body.value : undefined;
  if (!isObject(value) && ex.request?.body) value = tryJson(ex.request.body);
  if (!isObject(value) || value.jsonrpc !== "2.0" || typeof value.method !== "string") return null;
  const params = value.params;
  const id = typeof value.id === "string" || typeof value.id === "number" ? value.id : null;
  const tool = value.method === "tools/call" && isObject(params) && typeof params.name === "string" ? params.name : null;
  return {
    method: value.method,
    id,
    tool,
    arguments: value.method === "tools/call" && isObject(params) ? params.arguments : undefined,
    params,
  };
}

/** The answer to `call` among `messages` (by id; else the only response). */
function findAnswer(messages: JsonObject[], call: JsonRpcCall | null): JsonObject | null {
  const responses = messages.filter((m) => "result" in m || "error" in m);
  if (call?.id !== null && call?.id !== undefined) {
    const match = responses.find((m) => m.id === call.id || String(m.id) === String(call.id));
    if (match) return match;
  }
  return responses.length === 1 ? (responses[0] ?? null) : (responses[responses.length - 1] ?? null);
}

export interface ToolOutput {
  /** The text a model would read: `result.content[].text` joined, else the error message. */
  text: string;
  /** `result.isError` (a tool-level error) or a JSON-RPC `error`. */
  isError: boolean;
  /** `result.structuredContent`, pretty-printed. */
  structured: string | null;
  /** The JSON-RPC `error` (`code: message`), if any. */
  rpcError: string | null;
  /** The response was a Server-Sent-Events stream. */
  sse: boolean;
}

const MAX_OUTPUT_CHARS = 100_000;

function contentText(item: unknown): string | null {
  if (!isObject(item)) return null;
  if (typeof item.text === "string") return item.text;
  if (isObject(item.resource) && typeof item.resource.text === "string") return item.resource.text;
  if (typeof item.type === "string" && item.type !== "text") return `[${item.type} content]`;
  return null;
}

/**
 * The decoded output of an MCP `tools/call` (or any JSON-RPC answer) recorded
 * in `ex`: what injection signatures were matched against, without JSON
 * escaping. `null` when the exchange is not JSON-RPC.
 */
export function toolOutput(ex: Exchange): ToolOutput | null {
  const res = ex.response;
  const call = jsonRpcRequest(ex);
  if (!res || !call) return null;
  const contentType = header(res.headers, "content-type").toLowerCase();
  const answer = findAnswer(parseJsonRpcMessages(res.body, contentType), call);
  if (!answer) return null;
  const sse = isEventStream(contentType, res.body);
  if (isObject(answer.error)) {
    const code = answer.error.code;
    const message = typeof answer.error.message === "string" ? answer.error.message : JSON.stringify(answer.error);
    const codeText = typeof code === "number" || typeof code === "string" ? String(code) : "error";
    return { text: message, isError: true, structured: null, rpcError: `${codeText}: ${message}`, sse };
  }
  const result = answer.result;
  if (!isObject(result)) return null;
  const parts = Array.isArray(result.content) ? result.content.map(contentText).filter((t): t is string => t !== null) : [];
  const structured = "structuredContent" in result && result.structuredContent !== undefined ? JSON.stringify(result.structuredContent, null, 2) : null;
  if (!parts.length && structured === null && call.method !== "tools/call") return null;
  return {
    text: parts.join("\n").slice(0, MAX_OUTPUT_CHARS),
    isError: result.isError === true,
    structured: structured?.slice(0, MAX_OUTPUT_CHARS) ?? null,
    rpcError: null,
    sse,
  };
}

/** The `tools/list` entry named `tool` in a listing response, pretty-printed (for poisoning evidence). */
export function listedTool(ex: Exchange, tool: string | null): string | null {
  const res = ex.response;
  const call = jsonRpcRequest(ex);
  if (!res || !tool || call?.method !== "tools/list") return null;
  const answer = findAnswer(parseJsonRpcMessages(res.body, header(res.headers, "content-type").toLowerCase()), call);
  const tools: unknown[] = isObject(answer?.result) && Array.isArray(answer.result.tools) ? (answer.result.tools as unknown[]) : [];
  const entry = tools.find((t) => isObject(t) && t.name === tool);
  return entry === undefined ? null : JSON.stringify(entry, null, 2);
}

// ------------------------------------------------------------------- findings

function exchangesOf(f: Finding): Exchange[] {
  return [...f.evidence.exchanges, ...(f.evidence.baseline ? [f.evidence.baseline] : [])];
}

/**
 * The MCP tool a finding is about, from (in order) its endpoint key
 * (`POST /mcp#tool.x`), the `tools/call` its evidence sent, the endpoint
 * tag the scanner put on the request, or (for MCP checks on `tools/list`
 * evidence) its parameter. `null` for endpoint-wide or non-MCP findings.
 */
export function findingMcpTool(f: Finding): string | null {
  const fromKey = parseToolKey(f.endpoint)?.tool ?? parseToolKey(`POST ${f.path ?? ""}`)?.tool;
  if (fromKey) return fromKey;
  for (const ex of exchangesOf(f)) {
    const call = jsonRpcRequest(ex);
    if (call?.tool) return call.tool;
    const tagged = parseToolKey(ex.spec.tags.endpoint)?.tool;
    if (tagged) return tagged;
  }
  if (f.category === "mcp" && f.parameter && !f.location && /^[A-Za-z0-9_][A-Za-z0-9_.\-/:@]{0,127}$/.test(f.parameter)) {
    return f.parameter;
  }
  return null;
}

/** The MCP label of a finding: the tool it is about, else the server for MCP checks without a tool. */
export function findingMcp(f: Finding): Pick<McpRef, "kind" | "tool"> | null {
  const tool = findingMcpTool(f);
  if (tool) return { kind: "tool", tool };
  // An argument finding whose tool is unknown (live, evidence not loaded yet) gets no server badge.
  if (f.category === "mcp" && !mcpArgumentName(f.parameter)) return { kind: "server", tool: null };
  return null;
}

/** True when a finding concerns an MCP server or one of its tools. */
export function isMcpFinding(f: Finding): boolean {
  if (f.category === "mcp" || parseToolKey(f.endpoint) || mcpArgumentName(f.parameter)) return true;
  return exchangesOf(f).some((ex) => Boolean(ex.spec.tags.mcp_endpoint) || Boolean(ex.spec.tags.mcp) || jsonRpcRequest(ex) !== null);
}

/**
 * Extra strings to highlight for a finding: MCP checks report matches as
 * `label in field [12:20]: snippet`, and the snippet is what appears in the text.
 */
export function highlightTerms(f: Pick<Finding, "evidence" | "payload">): string[] {
  const out = new Set<string>();
  for (const m of f.evidence.matched) {
    out.add(m);
    const snippet = /\[\d+:\d+\]: (.+)$/.exec(m)?.[1];
    if (snippet && snippet.trim().length >= 3) out.add(snippet.trim());
  }
  if (f.payload && f.payload.length >= 3) out.add(f.payload);
  return [...out];
}

/** `"mcp:/mcp,/mcp-secure"` (an MCP-only scan's spec source) → `["/mcp", "/mcp-secure"]`. */
export function mcpSpecSource(source: string | null | undefined): string[] | null {
  if (!source?.startsWith("mcp:")) return null;
  return source
    .slice(4)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}
