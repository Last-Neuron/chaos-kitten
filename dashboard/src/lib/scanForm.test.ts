import { describe, expect, it } from "vitest";

import { ApiError, fieldErrors } from "../api/errors";
import { curlFromExchange, shellQuote } from "./curl";
import { splitHighlights } from "./highlight";
import {
  buildPreviewRequest,
  buildScanRequest,
  destructivePhrase,
  formFieldFor,
  initialScanForm,
  MAX_MCP_ENDPOINTS,
  mcpEndpointProblem,
  SERVER_FIELD_MAP,
  validateScanForm,
  type ScanFormState,
} from "./scanForm";

function validForm(overrides: Partial<ScanFormState> = {}): ScanFormState {
  return {
    ...initialScanForm(["sql-injection", "xss-reflected"]),
    target: "http://localhost:5000/",
    specMode: "url",
    specUrl: "http://localhost:5000/openapi.yaml",
    ...overrides,
  };
}

describe("validateScanForm", () => {
  it("accepts a minimal valid form", () => {
    expect(validateScanForm(validForm())).toEqual({});
  });

  it("explains what is missing (the spec is optional)", () => {
    const errors = validateScanForm(initialScanForm([]));
    expect(Object.keys(errors).sort()).toEqual(["profiles", "target"]);
    expect(errors.target).toMatch(/pounce/);
  });

  it("defaults to auto-discovery, which needs no spec", () => {
    const form = initialScanForm(["sql-injection"]);
    expect(form.specMode).toBe("auto");
    expect(validateScanForm({ ...form, target: "http://127.0.0.1:5000" })).toEqual({});
  });

  it("requires a spec URL once the user picks the URL mode", () => {
    expect(validateScanForm(validForm({ specUrl: "" })).specUrl).toMatch(/Enter the URL/);
    expect(validateScanForm(validForm({ specUrl: "file:///etc/passwd" })).specUrl).toMatch(/absolute http/);
  });

  it("rejects non-http URLs and bad limits/domains", () => {
    const errors = validateScanForm(
      validForm({ target: "ftp://example.com", maxRequests: "1.5", allowedDomains: "api.example.com, not a domain!" }),
    );
    expect(errors.target).toMatch(/absolute http\(s\) URL/);
    expect(errors.maxRequests).toBeDefined();
    expect(errors.allowedDomains).toMatch(/“not”|“a”|“domain!”/);
    expect(validateScanForm(validForm({ allowedDomains: "*.example.com localhost:8080" }))).toEqual({});
  });

  it("requires spec content for upload and paste modes", () => {
    expect(validateScanForm(validForm({ specMode: "paste" })).specContent).toMatch(/Paste/);
    expect(validateScanForm(validForm({ specMode: "upload" })).specContent).toMatch(/Choose/);
    expect(validateScanForm(validForm({ specMode: "paste", specContent: "openapi: 3.0.0" }))).toEqual({});
  });

  it("requires typing the target host to enable destructive mode", () => {
    expect(destructivePhrase("http://localhost:5000/api")).toBe("localhost:5000");
    expect(validateScanForm(validForm({ destructive: true })).destructiveConfirm).toMatch(/localhost:5000/);
    expect(validateScanForm(validForm({ destructive: true, destructiveConfirm: " localhost:5000 " }))).toEqual({});
  });

  it("validates both identities", () => {
    const errors = validateScanForm(
      validForm({
        auth: { ...initialScanForm().auth, kind: "basic", username: "alice" },
        secondIdentity: true,
        authB: { ...initialScanForm().authB, kind: "bearer", token: "" },
      }),
    );
    expect(Object.keys(errors).sort()).toEqual(["auth.password", "authB.token"]);
  });
});

describe("buildScanRequest", () => {
  it("produces the POST /api/v1/scans body", () => {
    const req = buildScanRequest(
      validForm({
        name: "  Demo lab ",
        intensity: "high",
        dryRun: true,
        maxRequests: "500",
        allowedDomains: "cdn.example.com",
        auth: { ...initialScanForm().auth, kind: "bearer", token: "Bearer alice-token" },
        secondIdentity: true,
        authB: { ...initialScanForm().authB, kind: "bearer", token: "bob-token" },
        fuzz: true,
        goal: "Find ways to read other users' orders",
      }),
      { llmAvailable: false },
    );
    expect(req).toEqual({
      target: "http://localhost:5000",
      name: "Demo lab",
      spec_url: "http://localhost:5000/openapi.yaml",
      profiles: ["sql-injection", "xss-reflected"],
      intensity: "high",
      safety: { destructive_mode: false, dry_run: true, max_requests: 500, allowed_domains: ["cdn.example.com"] },
      auth: { identities: { default: { type: "bearer", token: "alice-token" }, user_b: { type: "bearer", token: "bob-token" } } },
      scan: { fuzz: true, stateful: false, race: false, passive_checks: true },
    });
  });

  it("sends spec_content for pasted specs and the goal only when an LLM is available", () => {
    const req = buildScanRequest(validForm({ specMode: "paste", specContent: "openapi: 3.0.0", goal: "be sneaky", maxRequests: "" }), {
      llmAvailable: true,
    });
    expect(req.spec_content).toBe("openapi: 3.0.0");
    expect(req.spec_url).toBeUndefined();
    expect(req.safety?.max_requests).toBeUndefined();
    expect(req.auth).toBeUndefined();
    expect(req.scan?.goal).toBe("be sneaky");
  });

  it("sends no spec at all in auto mode, so the engine probes the target", () => {
    const req = buildScanRequest(validForm({ specMode: "auto", specContent: "stale", specUrl: "http://localhost:5000/old.yaml" }));
    expect(req).not.toHaveProperty("spec_url");
    expect(req).not.toHaveProperty("spec_content");
    expect(req.target).toBe("http://localhost:5000");
  });

  it("maps server validation paths back onto form fields", () => {
    const error = new ApiError(422, "validation_error", "Invalid", [
      { loc: ["body", "safety", "max_requests"], msg: "too big" },
      { loc: ["body", "target"], msg: "unreachable" },
    ]);
    const mapped = Object.fromEntries(Object.entries(fieldErrors(error)).map(([k, v]) => [SERVER_FIELD_MAP[k] ?? k, v]));
    expect(mapped).toEqual({ maxRequests: "too big", target: "unreachable" });
  });
});

describe("buildPreviewRequest", () => {
  it("previews auto-discovery with base_url only", () => {
    expect(buildPreviewRequest(validForm({ specMode: "auto" }))).toEqual({ base_url: "http://localhost:5000" });
    expect(buildPreviewRequest(validForm({ specMode: "auto", target: "" }))).toBeNull();
    expect(buildPreviewRequest(validForm({ specMode: "auto", target: "not a url" }))).toBeNull();
  });

  it("sends the spec URL or content, with the target as base_url when it is valid", () => {
    expect(buildPreviewRequest(validForm())).toEqual({ spec_url: "http://localhost:5000/openapi.yaml", base_url: "http://localhost:5000" });
    expect(buildPreviewRequest(validForm({ specUrl: "nope" }))).toBeNull();
    expect(buildPreviewRequest(validForm({ specMode: "paste", specContent: "openapi: 3.0.0", target: "" }))).toEqual({
      spec_content: "openapi: 3.0.0",
    });
    expect(buildPreviewRequest(validForm({ specMode: "upload", specContent: "  " }))).toBeNull();
  });
});

describe("MCP servers", () => {
  it("accepts paths and absolute http(s) URLs, like the server", () => {
    expect(mcpEndpointProblem("/mcp")).toBeNull();
    expect(mcpEndpointProblem(" /api/v1/mcp ")).toBeNull();
    expect(mcpEndpointProblem("https://agents.example.com/mcp")).toBeNull();
    for (const bad of ["mcp", "//evil.test/mcp", "/mcp#tool.x", "/m cp", "ftp://api.test/mcp", "/{tenant}/mcp", "/mcp\\x", ""]) {
      expect(mcpEndpointProblem(bad), bad).not.toBeNull();
    }
    expect(mcpEndpointProblem("/" + "a".repeat(2048))).toMatch(/2048/);
  });

  it("validates rows: empty rows are ignored, duplicates and out-of-scope hosts are not", () => {
    expect(validateScanForm(validForm({ mcpEndpoints: ["/mcp", "  ", "/mcp-secure"] }))).toEqual({});
    expect(validateScanForm(validForm({ mcpEndpoints: ["/mcp", "/mcp"] }))).toEqual({ "mcpEndpoints.1": "/mcp is listed twice." });
    expect(validateScanForm(validForm({ mcpEndpoints: ["mcp"] }))["mcpEndpoints.0"]).toMatch(/path on the target/);
    // Absolute URLs must be on the target host or an allowed domain.
    expect(validateScanForm(validForm({ mcpEndpoints: ["http://localhost:9000/mcp"] }))).toEqual({});
    expect(validateScanForm(validForm({ mcpEndpoints: ["https://agents.example.com/mcp"] }))["mcpEndpoints.0"]).toMatch(/Extra allowed domains/);
    expect(validateScanForm(validForm({ mcpEndpoints: ["https://agents.example.com/mcp"], allowedDomains: "*.example.com" }))).toEqual({});
    expect(validateScanForm(validForm({ mcpEndpoints: ["https://agents.example.com/mcp"], allowedDomains: "agents.example.com" }))).toEqual({});
    const many = Array.from({ length: MAX_MCP_ENDPOINTS + 1 }, (_, i) => `/mcp${String(i)}`);
    expect(validateScanForm(validForm({ mcpEndpoints: many })).mcpEndpoints).toMatch(/At most 20/);
  });

  it("sends mcp_endpoints with the scan, trimmed and without empty rows", () => {
    expect(buildScanRequest(validForm({ mcpEndpoints: [" /mcp ", "", "/mcp-secure"] })).mcp_endpoints).toEqual(["/mcp", "/mcp-secure"]);
    expect(buildScanRequest(validForm())).not.toHaveProperty("mcp_endpoints");
    // MCP-only: no spec is sent in auto mode.
    const mcpOnly = buildScanRequest(validForm({ specMode: "auto", mcpEndpoints: ["/mcp"] }));
    expect(mcpOnly).not.toHaveProperty("spec_url");
    expect(mcpOnly.mcp_endpoints).toEqual(["/mcp"]);
  });

  it("previews MCP endpoints with the default identity and the allowed domains", () => {
    const form = validForm({
      specMode: "auto",
      mcpEndpoints: ["/mcp", "https://agents.example.com/mcp"],
      allowedDomains: "agents.example.com",
      auth: { ...initialScanForm().auth, kind: "bearer", token: "Bearer test-token-not-a-secret" },
      secondIdentity: true,
      authB: { ...initialScanForm().auth, kind: "bearer", token: "other" },
    });
    expect(buildPreviewRequest(form)).toEqual({
      base_url: "http://localhost:5000",
      mcp_endpoints: ["/mcp", "https://agents.example.com/mcp"],
      auth: { identities: { default: { type: "bearer", token: "test-token-not-a-secret" } } },
      allowed_domains: ["agents.example.com"],
    });
    // A spec preview merges the MCP tools; without a target there is nothing to list them on.
    expect(buildPreviewRequest(validForm({ mcpEndpoints: ["/mcp"] }))).toEqual({
      spec_url: "http://localhost:5000/openapi.yaml",
      base_url: "http://localhost:5000",
      mcp_endpoints: ["/mcp"],
    });
    expect(buildPreviewRequest(validForm({ specMode: "paste", specContent: "openapi: 3.0.0", target: "", mcpEndpoints: ["/mcp"] }))).toEqual({
      spec_content: "openapi: 3.0.0",
    });
  });

  it("maps server errors on mcp_endpoints (and their items) to the field", () => {
    expect(formFieldFor("mcp_endpoints")).toBe("mcpEndpoints");
    expect(formFieldFor("mcp_endpoints.3")).toBe("mcpEndpoints");
    expect(formFieldFor("safety.max_requests")).toBe("maxRequests");
    expect(formFieldFor("scan.unknown")).toBeUndefined();
  });
});

describe("curl and highlight helpers", () => {
  it("quotes like shlex.quote", () => {
    expect(shellQuote("simple")).toBe("simple");
    expect(shellQuote("it's")).toBe(`'it'"'"'s'`);
    expect(shellQuote("")).toBe("''");
  });

  it("builds a curl command from an exchange", () => {
    const cmd = curlFromExchange({
      request: {
        method: "POST",
        url: "http://localhost:5000/api/login",
        headers: [
          ["Content-Type", "application/json"],
          ["Authorization", "Bearer [REDACTED]"],
          ["Host", "localhost:5000"],
        ],
        body: `{"username":"'","password":"x"}`,
      },
    } as Parameters<typeof curlFromExchange>[0]);
    expect(cmd).toContain("curl");
    expect(cmd).toContain("-X POST");
    expect(cmd).toContain("http://localhost:5000/api/login");
    expect(cmd).toContain(`'Content-Type: application/json'`);
    expect(cmd).toContain(`'Authorization: Bearer $TOKEN'`);
    expect(cmd).not.toContain("Host:");
    expect(cmd).toContain(`--data-raw '{"username":"'"'"'","password":"x"}'`);
  });

  it("splits text around matched terms, case-insensitively", () => {
    const segments = splitHighlights("Error: sqlite3.OperationalError near ''", ["operationalerror"]);
    expect(segments.filter((s) => s.match).map((s) => s.text)).toEqual(["OperationalError"]);
    expect(segments.map((s) => s.text).join("")).toBe("Error: sqlite3.OperationalError near ''");
  });
});
