import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { PROFILES } from "../api/mock/profiles";
import { tokenStore } from "../api/token";
import { renderApp } from "../test/render";

/**
 * Integration tests: the real routes, providers and API client against the
 * in-browser mock backend (the same one `npm run dev:mock` uses).
 */
describe("dashboard pages (mock backend)", () => {
  it("Overview lists recent scans and severity totals", async () => {
    renderApp("/");
    expect(await screen.findByRole("heading", { name: "Recent scans" })).toBeInTheDocument();
    expect(await screen.findAllByText("Demo lab — full scan")).not.toHaveLength(0);
    expect(screen.getByRole("heading", { name: "Findings by severity" })).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: /New scan/ }).length).toBeGreaterThan(0);
  });

  it("Every section is one step away, on wide screens and on phones", async () => {
    const user = userEvent.setup();
    const { router } = renderApp("/");
    await screen.findByRole("heading", { name: "Recent scans" });
    // jsdom applies no media queries, so the top bar and the phone dock are both here.
    const navs = screen.getAllByRole("navigation", { name: "Main" });
    expect(navs).toHaveLength(2);
    for (const nav of navs) {
      expect(within(nav).getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
      for (const name of [/^Scans/, /^(Attack )?[Pp]rofiles/, "Settings"]) expect(within(nav).getByRole("link", { name })).toBeInTheDocument();
    }
    const tools = screen.getByRole("complementary", { name: "Tools" });
    expect(within(tools).getByRole("link", { name: /Documentation/ })).toHaveAttribute("href", expect.stringContaining("/docs"));
    expect(within(tools).getByRole("link", { name: /GitHub/ })).toBeInTheDocument();

    await user.click(within(navs[0]!).getByRole("link", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "Server" })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/settings");
  });

  it("Severity tiles filter the findings table", async () => {
    const user = userEvent.setup();
    renderApp("/scans");
    await user.click(await screen.findByRole("link", { name: "Demo lab — full scan" }));
    const table = await screen.findByRole("table");
    const tile = within(screen.getByRole("group", { name: "Filter findings by severity" })).getByRole("button", { name: /Critical/ });
    const count = Number(/\d+/.exec(tile.textContent)?.[0]);
    expect(within(table).getAllByRole("row").length).toBeGreaterThan(count + 1);
    await user.click(tile);
    expect(tile).toHaveAttribute("aria-pressed", "true");
    await waitFor(() => {
      expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(count + 1);
    });
  });

  it("Scan detail shows findings and opens the evidence drawer", async () => {
    const user = userEvent.setup();
    const { router } = renderApp("/scans");
    await user.click(await screen.findByRole("link", { name: "Demo lab — full scan" }));

    const row = await screen.findByRole("button", { name: "SQL injection in POST /api/login (username)" });
    await user.click(row);

    const drawer = await screen.findByRole("dialog", { name: "SQL injection in POST /api/login (username)" });
    expect(within(drawer).getByRole("heading", { name: "What the kitten found" })).toBeInTheDocument();
    expect(within(drawer).getByText("CWE-89")).toBeInTheDocument();
    expect(router.state.location.search).toMatch(/finding=/);

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(router.state.location.search).not.toMatch(/finding=/);
  });

  it("New scan validates, then launches against the demo lab", async () => {
    const user = userEvent.setup();
    const { router } = renderApp("/scans/new");
    const launch = await screen.findByRole("button", { name: /Launch scan/ });
    // Wait until profiles are seeded from the server.
    await screen.findByText(/selected ·/);

    await user.click(launch);
    const summary = await screen.findByRole("alert");
    expect(summary).toHaveTextContent(/Fix 1 problem first/);
    expect(summary).toHaveTextContent(/Where should the kitten pounce/);
    expect(screen.getByLabelText(/Target URL/)).toHaveAttribute("aria-invalid", "true");

    await user.click(screen.getByRole("button", { name: "Use the demo lab" }));
    expect(screen.getByLabelText(/Target URL/)).toHaveValue("http://127.0.0.1:5000");
    // The spec is optional: "Auto-discover" previews what the engine will find on the target.
    expect(screen.getByRole("radio", { name: /Auto-discover/ })).toBeChecked();
    await user.click(screen.getByRole("button", { name: /Preview endpoints/ }));
    expect(await screen.findByText(/Read from/)).toHaveTextContent("http://127.0.0.1:5000/openapi.yaml");
    await user.click(launch);

    await waitFor(() => {
      expect(router.state.location.pathname).toMatch(/^\/scans\/(?!new)[^/]+$/);
    });
    expect(await screen.findByText(/Scan launched/)).toBeInTheDocument();
  });

  it("Scan detail labels MCP tools and decodes JSON-RPC evidence", async () => {
    const user = userEvent.setup();
    renderApp("/scans");
    await user.click(await screen.findByRole("link", { name: "Demo lab — full scan" }));

    // A tool-argument finding: POST /mcp · tool read_file, argument path, decoded SSE tool output.
    await user.click(await screen.findByRole("button", { name: "Path traversal / local file disclosure" }));
    let drawer = await screen.findByRole("dialog", { name: "Path traversal / local file disclosure" });
    expect(within(drawer).getByTitle("MCP tool read_file")).toBeInTheDocument();
    expect(within(drawer).getByTitle("params.arguments.path")).toHaveTextContent("argument path");
    expect(within(drawer).getAllByText("Tool output (decoded)").length).toBeGreaterThan(0);
    expect(within(drawer).getAllByText("SSE").length).toBeGreaterThan(0);
    // The match is highlighted in the decoded output and in the raw SSE response.
    expect(within(drawer).getAllByText("root:x:0:0:", { selector: "mark" }).length).toBeGreaterThanOrEqual(2);
    expect(within(drawer).getByText(/Mcp-Session-Id/, { selector: "p *, p" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Tool poisoning: the listed tool, and LLM Top 10 chips linking to the risk pages.
    await user.click(screen.getByRole("button", { name: "MCP tool 'add_numbers' carries hidden instructions for the model" }));
    drawer = await screen.findByRole("dialog", { name: /add_numbers/ });
    expect(within(drawer).getByText("Tool as listed by tools/list")).toBeInTheDocument();
    expect(within(drawer).getByText("MCP")).toBeInTheDocument();
    const llm01 = within(drawer).getByRole("link", { name: /LLM01:2025\s*Prompt Injection/ });
    expect(llm01).toHaveAttribute("href", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/");
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Endpoints: one row per MCP server and tool; state-changing tools are skipped in safe mode.
    await user.click(screen.getByRole("tab", { name: /Endpoints/ }));
    const table = await screen.findByRole("table", { name: "Endpoint coverage" });
    expect(within(table).getByTitle("MCP tool read_file")).toBeInTheDocument();
    expect(within(table).getAllByText("MCP server").length).toBe(2);
    expect(within(table).getByText(/Skipped — mcp tool may change state/)).toBeInTheDocument();
    const search = screen.getByRole("searchbox", { name: "Filter endpoints" });
    await user.type(search, "purge_notes");
    expect(within(table).getAllByRole("row")).toHaveLength(3); // header, purge_notes, total

    // A tool row's findings button filters the findings by the tool's key.
    await user.clear(search);
    await user.type(search, "read_file");
    await user.click(within(table).getByRole("button", { name: /^Show \d+ findings? for POST \/mcp tool read_file$/ }));
    expect(await screen.findByRole("searchbox", { name: /Search findings/ })).toHaveValue("/mcp#tool.read_file");
    expect(screen.getByRole("button", { name: "Path traversal / local file disclosure" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "MCP endpoint does not require authentication" })).not.toBeInTheDocument();
  });

  it("New scan lists MCP tools and launches an MCP-only scan", async () => {
    const user = userEvent.setup();
    const { router } = renderApp("/scans/new");
    const launch = await screen.findByRole("button", { name: /Launch scan/ });
    await screen.findByText(/selected ·/);
    await user.click(screen.getByRole("button", { name: "Use the demo lab" }));

    await user.click(screen.getByRole("button", { name: /Add \/mcp/ }));
    expect(screen.getByRole("textbox", { name: "MCP server 1" })).toHaveValue("/mcp");
    await user.click(screen.getByRole("button", { name: "Add MCP server" }));
    await user.type(screen.getByRole("textbox", { name: "MCP server 2" }), "mcp-secure");
    expect(screen.getByText(/Only the MCP servers are scanned/)).toBeInTheDocument();

    // Invalid rows block the preview and the launch.
    expect(screen.getByRole("button", { name: /Preview endpoints/ })).toBeDisabled();
    await user.click(launch);
    expect(await screen.findByText(/Use a path on the target \(\/mcp\)/, { selector: "li p, p" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "MCP server 2" })).toHaveAttribute("aria-invalid", "true");

    await user.clear(screen.getByRole("textbox", { name: "MCP server 2" }));
    await user.type(screen.getByRole("textbox", { name: "MCP server 2" }), "/mcp-secure");
    await user.click(screen.getByRole("button", { name: /Preview endpoints/ }));
    // No credentials: /mcp-secure refuses to list its tools; /mcp lists seven.
    expect(await screen.findByText(/\/mcp-secure: MCP initialize was refused with HTTP 401/)).toBeInTheDocument();
    expect(screen.getByText(/7 MCP tools on 1 server/)).toBeInTheDocument();
    expect(screen.getByText("skipped in safe mode")).toBeInTheDocument();

    await user.click(launch);
    await waitFor(() => {
      expect(router.state.location.pathname).toMatch(/^\/scans\/(?!new)[^/]+$/);
    });
    expect(await screen.findByText("/mcp, /mcp-secure")).toBeInTheDocument();
  });

  it("asks for an API token on 401 and retries with it", async () => {
    const user = userEvent.setup();
    renderApp("/settings", { authToken: "purr-secret" });

    const dialog = await screen.findByRole("dialog", { name: "This kitten is guarded" });
    await user.type(within(dialog).getByLabelText(/API token/), "purr-secret");
    await user.click(within(dialog).getByRole("button", { name: "Unlock dashboard" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(tokenStore.get()).toBe("purr-secret");
    // The mock lists the real built-in profiles (21 at 1.0).
    expect(await screen.findByText(`${String(PROFILES.length)} loaded`)).toBeInTheDocument();
  });

  it("accepts the whole #token= link printed by chaos-kitten serve", async () => {
    const user = userEvent.setup();
    renderApp("/settings", { authToken: "purr-secret" });
    const dialog = await screen.findByRole("dialog", { name: "This kitten is guarded" });
    await user.type(within(dialog).getByLabelText(/API token/), "http://127.0.0.1:8484/#token=purr-secret");
    await user.click(within(dialog).getByRole("button", { name: "Unlock dashboard" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(tokenStore.get()).toBe("purr-secret");
  });

  it("signs in when the printed #token= link is opened in a tab that shows the prompt", async () => {
    renderApp("/settings", { authToken: "purr-secret" });
    await screen.findByRole("dialog", { name: "This kitten is guarded" });
    expect((await screen.findAllByText("Locked — token needed")).length).toBeGreaterThan(0);

    // Pasting the link into the address bar of this tab only changes the fragment.
    window.history.replaceState(null, "", "/settings#token=purr-secret");
    window.dispatchEvent(new HashChangeEvent("hashchange"));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(tokenStore.get()).toBe("purr-secret");
    expect(window.location.hash).toBe("");
    expect((await screen.findAllByText("Connected")).length).toBeGreaterThan(0);
  });

  it("explains a failed scan from its failure kind", async () => {
    renderApp("/scans");
    const link = await screen.findByRole("link", { name: /Payments API \(staging\)/ });
    const user = userEvent.setup();
    await user.click(link);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("Authentication failed")).toBeInTheDocument();
    expect(within(alert).getByText(/login for identity 'default' failed: HTTP 401/)).toBeInTheDocument();
  });
});
