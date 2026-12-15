import { describe, expect, it, vi } from "vitest";

import { ApiClient, filenameFromDisposition, reportFilename } from "./client";
import { ApiError, errorFromResponse, errorMessage, fieldErrors } from "./errors";

type Call = { url: string; init: RequestInit | undefined };

function fakeFetch(respond: (call: Call) => Response | Promise<Response>) {
  const calls: Call[] = [];
  const fn = vi.fn((url: string, init?: RequestInit) => {
    const call = { url, init };
    calls.push(call);
    return Promise.resolve(respond(call));
  });
  return { fn, calls };
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

function header(call: Call | undefined, name: string): string | null {
  return new Headers(call?.init?.headers).get(name);
}

describe("ApiClient URLs", () => {
  it("prefixes /api/v1, trims the base URL and drops empty query values", () => {
    const api = new ApiClient({ baseUrl: "http://127.0.0.1:8484///" });
    expect(api.url("/scans", { status: "running", q: "", limit: 25, target: undefined, x: null, flag: false })).toBe(
      "http://127.0.0.1:8484/api/v1/scans?status=running&limit=25&flag=false",
    );
    expect(api.url("/health")).toBe("http://127.0.0.1:8484/api/v1/health");
  });

  it("encodes ids in paths", async () => {
    const { fn, calls } = fakeFetch(() => json({}));
    const api = new ApiClient({ fetch: fn });
    await api.getFinding("a/b", "f 1");
    expect(calls[0]?.url).toBe("/api/v1/scans/a%2Fb/findings/f%201");
  });

  it("never puts the token on the event-stream URL", () => {
    const api = new ApiClient({ getToken: () => "s3cret" });
    expect(api.eventsUrl("s 1")).toBe("/api/v1/scans/s%201/events");
  });
});

describe("ApiClient.streamEvents", () => {
  const sse = (text: string) =>
    new Response(text, { status: 200, headers: { "Content-Type": "text/event-stream" } });

  it("follows events with fetch() and sends the token as a bearer header", async () => {
    let token: string | null = "t1";
    const body = `retry: 3000\n\nid: 1\nevent: log\ndata: ${JSON.stringify({
      seq: 1,
      scan_id: "s1",
      type: "log",
      ts: "2026-12-13T10:00:00Z",
      data: { level: "info", message: "hi" },
    })}\n\nid: 2\nevent: scan.finished\ndata: ${JSON.stringify({
      seq: 2,
      scan_id: "s1",
      type: "scan.finished",
      ts: "2026-12-13T10:00:01Z",
      data: { status: "completed", stats: {} },
    })}\n\n`;
    const { fn, calls } = fakeFetch(() => sse(body));
    const api = new ApiClient({ fetch: fn, getToken: () => token });
    const seen: number[] = [];
    const statuses: string[] = [];
    api.streamEvents("s1", { onEvent: (e) => seen.push(e.seq), onStatus: (s) => statuses.push(s) });
    await vi.waitFor(() => {
      expect(statuses.at(-1)).toBe("closed");
    });
    expect(seen).toEqual([1, 2]);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("/api/v1/scans/s1/events");
    expect(calls[0]?.url).not.toContain("token");
    expect(header(calls[0], "Authorization")).toBe("Bearer t1");
    token = null;
  });

  it("calls onUnauthorized when the event stream answers 401", async () => {
    const { fn } = fakeFetch(() => json({ error: { code: "unauthorized", message: "A valid API token is required." } }, 401));
    const onUnauthorized = vi.fn();
    const api = new ApiClient({ fetch: fn, getToken: () => "wrong", onUnauthorized });
    const statuses: string[] = [];
    api.streamEvents("s1", { onEvent: () => undefined, onStatus: (s) => statuses.push(s) });
    await vi.waitFor(() => {
      expect(onUnauthorized).toHaveBeenCalledTimes(1);
    });
    expect(statuses.at(-1)).toBe("error");
  });
});

describe("ApiClient requests", () => {
  it("sends JSON with a bearer token read on every request", async () => {
    let token: string | null = "t1";
    const { fn, calls } = fakeFetch(() => json({ id: "scan-1", status: "pending" }, 202));
    const api = new ApiClient({ fetch: fn, getToken: () => token });

    const created = await api.createScan({ target: "http://localhost:5000", spec_url: "http://localhost:5000/openapi.yaml" });
    expect(created).toEqual({ id: "scan-1", status: "pending" });
    expect(calls[0]?.init?.method).toBe("POST");
    expect(header(calls[0], "Authorization")).toBe("Bearer t1");
    expect(header(calls[0], "Content-Type")).toBe("application/json");
    expect(JSON.parse(calls[0]?.init?.body as string)).toEqual({
      target: "http://localhost:5000",
      spec_url: "http://localhost:5000/openapi.yaml",
    });

    token = null;
    await api.health();
    expect(header(calls[1], "Authorization")).toBeNull();
    expect(header(calls[1], "Content-Type")).toBeNull();
  });

  it("serialises list params into the query string", async () => {
    const { fn, calls } = fakeFetch(() => json({ items: [], total: 0, limit: 25, offset: 0 }));
    const api = new ApiClient({ fetch: fn });
    await api.listScans({ status: "running", limit: 25, offset: 50 });
    expect(calls[0]?.url).toBe("/api/v1/scans?status=running&limit=25&offset=50");
  });

  it("resolves 204 No Content as undefined", async () => {
    const { fn } = fakeFetch(() => new Response(null, { status: 204 }));
    await expect(new ApiClient({ fetch: fn }).deleteScan("s1")).resolves.toBeUndefined();
  });

  it("turns the server error envelope into an ApiError", async () => {
    const { fn } = fakeFetch(() =>
      json({ error: { code: "conflict", message: "Scan is still running.", details: { status: "running" } } }, 409),
    );
    const error = await new ApiClient({ fetch: fn }).deleteScan("s1").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 409, code: "conflict", message: "Scan is still running.", details: { status: "running" } });
  });

  it("calls onUnauthorized on 401 and still rejects", async () => {
    const onUnauthorized = vi.fn();
    const { fn } = fakeFetch(() => json({ error: { code: "unauthorized", message: "Missing or invalid API token." } }, 401));
    const api = new ApiClient({ fetch: fn, onUnauthorized });
    const error = await api.info().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).isUnauthorized).toBe(true);
    expect(onUnauthorized).toHaveBeenCalledOnce();
    expect(onUnauthorized).toHaveBeenCalledWith(error);
  });

  it("maps fetch failures to a network ApiError (status 0)", async () => {
    const api = new ApiClient({ fetch: () => Promise.reject(new TypeError("Failed to fetch")) });
    const error = await api.health().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 0, code: "network" });
    expect((error as ApiError).isNetwork).toBe(true);
  });

  it("rethrows aborts untouched", async () => {
    const abort = new DOMException("The operation was aborted.", "AbortError");
    const api = new ApiClient({ fetch: () => Promise.reject(abort) });
    await expect(api.health()).rejects.toBe(abort);
  });

  it("rejects a 200 that is not JSON (e.g. an SPA fallback page)", async () => {
    const { fn } = fakeFetch(() => new Response("<!doctype html><html></html>", { status: 200 }));
    await expect(new ApiClient({ fetch: fn }).info()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("downloads reports with the Content-Disposition filename, or a fallback", async () => {
    const { fn, calls } = fakeFetch(({ url }) =>
      url.includes("format=sarif")
        ? new Response("{}", { headers: { "Content-Disposition": 'attachment; filename="chaos-kitten-report.sarif"' } })
        : new Response("# report"),
    );
    const api = new ApiClient({ fetch: fn, getToken: () => "tok" });
    const sarif = await api.downloadReport("s1", "sarif");
    expect(sarif.filename).toBe("chaos-kitten-report.sarif");
    expect(header(calls[0], "Accept")).toBe("*/*");
    expect(header(calls[0], "Authorization")).toBe("Bearer tok");

    const md = await api.downloadReport("s1", "markdown", { inline: true });
    expect(calls[1]?.url).toBe("/api/v1/scans/s1/report?format=markdown&inline=1");
    expect(md.filename).toBe("chaos-kitten-s1.md");
    expect(await md.blob.text()).toBe("# report");
  });
});

describe("errorFromResponse", () => {
  it("handles FastAPI's default 422 detail list", () => {
    const err = errorFromResponse(
      422,
      "Unprocessable Entity",
      JSON.stringify({ detail: [{ loc: ["body", "safety", "max_requests"], msg: "must be > 0" }] }),
    );
    expect(err.code).toBe("validation_error");
    expect(err.isValidation).toBe(true);
    expect(fieldErrors(err)).toEqual({ "safety.max_requests": "must be > 0" });
  });

  it("uses a string detail as the message", () => {
    expect(errorFromResponse(404, "Not Found", JSON.stringify({ detail: "Scan not found" })).message).toBe("Scan not found");
  });

  it("falls back to a friendly message for HTML error pages", () => {
    const err = errorFromResponse(502, "Bad Gateway", "<html>nginx</html>");
    expect(err.code).toBe("internal");
    expect(err.message).toMatch(/internal error \(502 Bad Gateway\)/);
    expect(errorFromResponse(401, "", "").message).toMatch(/requires an API token/);
  });

  it("maps statuses without an envelope like the server does; 403 never asks for a token", () => {
    const forbidden = errorFromResponse(403, "Forbidden", "<html>denied</html>");
    expect(forbidden.code).toBe("forbidden");
    expect(forbidden.isUnauthorized).toBe(false);
    expect(errorFromResponse(413, "", "").code).toBe("payload_too_large");
    expect(errorFromResponse(429, "", "").code).toBe("too_many_requests");
    expect(errorFromResponse(503, "", "").code).toBe("unavailable");
    expect(errorFromResponse(401, "", "").isUnauthorized).toBe(true);
  });

  it("flattens envelope details objects into field errors", () => {
    const err = errorFromResponse(
      422,
      "",
      JSON.stringify({ error: { code: "validation_error", message: "Invalid scan request.", details: { target: "Not a URL", n: 3 } } }),
    );
    expect(fieldErrors(err)).toEqual({ target: "Not a URL" });
    expect(fieldErrors(new Error("x"))).toEqual({});
  });

  it("errorMessage copes with anything thrown", () => {
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
    expect(errorMessage(42)).toBe("Something went wrong.");
  });
});

describe("filenames", () => {
  it("parses Content-Disposition, preferring filename*", () => {
    expect(filenameFromDisposition('attachment; filename="chaos-kitten-report.html"')).toBe("chaos-kitten-report.html");
    expect(filenameFromDisposition("attachment; filename=report.json")).toBe("report.json");
    expect(filenameFromDisposition("attachment; filename=\"x.md\"; filename*=UTF-8''k%C3%A4tzchen.md")).toBe("kätzchen.md");
    expect(filenameFromDisposition("inline")).toBeNull();
    expect(filenameFromDisposition(null)).toBeNull();
  });

  it("builds fallback report names with the right extension", () => {
    expect(reportFilename("abc", "junit")).toBe("chaos-kitten-abc.junit.xml");
    expect(reportFilename("abc", "markdown")).toBe("chaos-kitten-abc.md");
    expect(reportFilename("abc", "sarif")).toBe("chaos-kitten-abc.sarif");
  });
});
