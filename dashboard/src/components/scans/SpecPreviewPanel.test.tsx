import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SpecPreviewPanel } from "./SpecPreviewPanel";

// Placeholder credentials, not real secrets.
const PASSWORD = "PLACEHOLDER-SPEC-PASS";
const KEY = "sk_test_PLACEHOLDER";

describe("SpecPreviewPanel", () => {
  it("masks credentials in the servers, warnings and source", () => {
    const { container } = render(
      <SpecPreviewPanel
        preview={{
          title: "Userinfo API",
          version: "1",
          spec_format: "openapi-3.0",
          servers: [`http://alice:${PASSWORD}@api.test/v1`, `https://${KEY}:@other.test`],
          endpoints: [],
          warnings: [`server http://alice:${PASSWORD}@api.test/v1 is not the target`],
          source: `http://alice:${PASSWORD}@api.test/openapi.json`,
        }}
      />,
    );
    expect(screen.getByText("http://alice:***@api.test/v1, https://***@other.test")).toBeInTheDocument();
    expect(screen.getByText("server http://alice:***@api.test/v1 is not the target")).toBeInTheDocument();
    expect(screen.getByText("http://alice:***@api.test/openapi.json")).toBeInTheDocument();
    expect(container.innerHTML).not.toContain(PASSWORD);
    expect(container.innerHTML).not.toContain(KEY);
  });
});
