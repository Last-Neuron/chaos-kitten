import type { Exchange } from "../api/types";

/** POSIX single-quote, like Python's shlex.quote. */
export function shellQuote(value: string): string {
  if (value === "") return "''";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'"'"'`)}'`;
}

const SKIP_HEADERS = new Set(["content-length", "host", "connection", "accept-encoding", "user-agent"]);

/**
 * Build a reproducible curl command from a recorded exchange. Used when the
 * server did not ship a `poc`. Redacted credentials become `$TOKEN`.
 */
export function curlFromExchange(ex: Exchange): string | null {
  const req = ex.request;
  if (!req) return null;
  const parts = ["curl", "-i", "-X", req.method, shellQuote(req.url)];
  for (const [k, v] of req.headers) {
    if (SKIP_HEADERS.has(k.toLowerCase())) continue;
    const value = k.toLowerCase() === "authorization" && /redacted/i.test(v) ? "Bearer $TOKEN" : v;
    parts.push("-H", shellQuote(`${k}: ${value}`));
  }
  if (req.body) parts.push("--data-raw", shellQuote(req.body));
  return parts.join(" ");
}
