import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { SeverityStrip } from "./SeverityStrip";

const counts = { critical: 5, high: 1204, medium: 0, low: 4, info: 2 };

describe("SeverityStrip", () => {
  it("names every severity with its count, worst first, and says which ones filter", () => {
    render(<SeverityStrip counts={counts} selected={["high"]} onToggle={vi.fn()} />);
    const tiles = screen.getAllByRole("button");
    expect(tiles.map((t) => t.textContent)).toEqual(["Critical5", "High1,204", "Medium0", "Low4", "Info2"]);
    expect(tiles.map((t) => t.getAttribute("aria-pressed"))).toEqual(["false", "true", "false", "false", "false"]);
  });

  it("toggles from the mouse and from the keyboard", async () => {
    const user = userEvent.setup();
    const onToggle = vi.fn();
    render(<SeverityStrip counts={counts} selected={[]} onToggle={onToggle} />);
    await user.click(screen.getByRole("button", { name: /Critical/ }));
    await user.tab();
    await user.keyboard("{Enter}");
    expect(onToggle.mock.calls).toEqual([["critical"], ["high"]]);
  });
});
