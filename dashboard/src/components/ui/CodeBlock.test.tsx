import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { MAX_HIGHLIGHTS } from "../../lib/highlight";
import { CodeBlock } from "./CodeBlock";

describe("CodeBlock with a hostile, very large body", () => {
  it("caps highlights and collapses the body behind 'Show full body'", async () => {
    const user = userEvent.setup();
    const body = "<p>ck1337</p>".repeat(20_000) + "THE-END";
    const { container } = render(<CodeBlock label="Response" code={body} highlight={["ck1337"]} />);

    expect(screen.getByText(`${MAX_HIGHLIGHTS}+ matches`)).toBeInTheDocument();
    expect(container.querySelectorAll("mark")).toHaveLength(MAX_HIGHLIGHTS);
    expect(container.querySelector("code")?.textContent).not.toContain("THE-END");
    expect(screen.getByText(/Showing a preview/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Show full body" }));
    expect(container.querySelector("code")?.textContent).toBe(body);
    expect(container.querySelectorAll("mark")).toHaveLength(MAX_HIGHLIGHTS);
    expect(screen.queryByRole("button", { name: "Show full body" })).not.toBeInTheDocument();
  });

  it("shows small bodies whole with an exact match count", () => {
    const { container } = render(<CodeBlock code="error near ck1337 and ck1337" highlight={["ck1337"]} />);
    expect(screen.getByText("2 matches")).toBeInTheDocument();
    expect(container.querySelectorAll("mark")).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Show full body" })).not.toBeInTheDocument();
  });
});
