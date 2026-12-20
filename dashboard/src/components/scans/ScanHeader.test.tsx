import { render, screen } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { RouterProvider } from "react-router/dom";
import { describe, expect, it, vi } from "vitest";

import { blankResult } from "../../api/mock/simulation";
import { initialLiveState } from "../../lib/progress";
import { ScanHeader } from "./ScanHeader";

// Placeholder credentials, not real secrets.
const PASSWORD = "PLACEHOLDER-TARGET-PASS";

describe("ScanHeader", () => {
  it("masks credentials in the target and spec URLs", async () => {
    const scan = {
      ...blankResult({
        id: "20260101-000000-abcdef",
        name: "userinfo",
        target: `http://alice:${PASSWORD}@api.test`,
        spec_source: `https://bob:${PASSWORD}@specs.test/openapi.json`,
        api_title: null,
        profiles: [],
        started: Date.parse("2026-01-01T00:00:00Z"),
        coverage: [],
      }),
      status: "completed" as const,
      finished_at: "2026-01-01T00:01:00Z",
    };
    const live = { ...initialLiveState(), finished: { status: scan.status, stats: scan.stats } };
    const router = createMemoryRouter(
      [{ path: "*", element: <ScanHeader scan={scan} live={live} connection="idle" onCancel={vi.fn()} onDelete={vi.fn()} /> }],
      { initialEntries: ["/"] },
    );
    const { container } = render(<RouterProvider router={router} />);
    expect(await screen.findByText("http://alice:***@api.test")).toBeInTheDocument();
    expect(screen.getByText("https://bob:***@specs.test/openapi.json")).toBeInTheDocument();
    expect(container.innerHTML).not.toContain(PASSWORD);
  });
});
