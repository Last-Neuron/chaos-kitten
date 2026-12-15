import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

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
    expect(await screen.findByText("26 loaded")).toBeInTheDocument();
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
