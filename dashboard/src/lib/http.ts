import type { Exchange, HeaderList, RequestRecord, ResponseRecord } from "../api/types";
import { isEventStream, prettySse } from "./mcp";

function headerValue(headers: HeaderList, name: string): string | null {
  const lname = name.toLowerCase();
  return headers.find(([k]) => k.toLowerCase() === lname)?.[1] ?? null;
}

export function contentTypeOf(headers: HeaderList): string {
  return (headerValue(headers, "content-type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
}

/**
 * Pretty-print JSON bodies and the JSON `data:` lines of Server-Sent-Events
 * streams (MCP Streamable HTTP answers); anything else is returned unchanged.
 */
export function prettyBody(body: string, contentType: string): string {
  if (contentType.includes("text/event-stream") || (isEventStream(contentType, body) && body.includes("data:"))) return prettySse(body);
  const looksJson = contentType.includes("json") || /^\s*[[{]/.test(body);
  if (!looksJson || !body.trim()) return body;
  try {
    return JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    return body;
  }
}

function pathAndQuery(url: string): { target: string; host: string } {
  try {
    const u = new URL(url);
    return { target: `${u.pathname}${u.search}`, host: u.host };
  } catch {
    return { target: url, host: "" };
  }
}

/** Raw HTTP/1.1-style request text (credentials already redacted server-side). */
export function formatRequest(req: RequestRecord, opts: { pretty?: boolean } = {}): string {
  const { target, host } = pathAndQuery(req.url);
  const lines = [`${req.method} ${target} HTTP/1.1`];
  if (host && !req.headers.some(([k]) => k.toLowerCase() === "host")) lines.push(`Host: ${host}`);
  for (const [k, v] of req.headers) lines.push(`${k}: ${v}`);
  let text = lines.join("\n");
  if (req.body) {
    const body = opts.pretty ? prettyBody(req.body, contentTypeOf(req.headers)) : req.body;
    text += `\n\n${body}`;
    if (req.body_truncated) text += "\n… [body truncated]";
  }
  return text;
}

export function formatResponse(res: ResponseRecord, opts: { pretty?: boolean } = {}): string {
  const lines = [`${res.http_version} ${res.status}${res.reason ? ` ${res.reason}` : ""}`];
  for (const [k, v] of res.headers) lines.push(`${k}: ${v}`);
  let text = lines.join("\n");
  if (res.body) {
    const body = opts.pretty ? prettyBody(res.body, contentTypeOf(res.headers)) : res.body;
    text += `\n\n${body}`;
    if (res.body_truncated) text += `\n… [body truncated — ${res.body_size} bytes total]`;
  }
  return text;
}

export function statusTone(status: number | null | undefined): "success" | "warning" | "danger" | "neutral" {
  if (status === null || status === undefined) return "neutral";
  if (status >= 500) return "danger";
  if (status >= 400) return "warning";
  if (status >= 200 && status < 400) return "success";
  return "neutral";
}

export function exchangeLabel(ex: Exchange): string {
  const method = ex.request?.method ?? ex.spec.method;
  const target = ex.request ? pathAndQuery(ex.request.url).target : ex.spec.path;
  return `${method} ${target}`;
}
