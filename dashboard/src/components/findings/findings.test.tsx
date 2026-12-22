import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import type { Finding } from "../../api/types";
import { DEFAULT_FINDING_SORT, EMPTY_FINDING_FILTER, filterFindings, sortFindings, type FindingFilter, type FindingSort } from "../../lib/filters";
import { makeFinding } from "../../test/fixtures";
import { FindingFilters } from "./FindingFilters";
import { FindingsTable } from "./FindingsTable";

const findings: Finding[] = [
  makeFinding({ rule_id: "headers.missing", title: "Missing security headers", severity: "low", confidence: "firm", category: "misconfiguration", method: "GET", path: "/" }),
  makeFinding(),
  makeFinding({
    rule_id: "xss.reflected",
    title: "Reflected XSS in GET /api/greet (name)",
    severity: "high",
    category: "xss",
    method: "GET",
    path: "/api/greet",
    parameter: "name",
    location: "query",
    cwe: ["CWE-79"],
  }),
];

/** Wire the table and filters together the way ScanDetailPage does. */
function Harness({ onOpen }: { onOpen: (f: Finding) => void }) {
  const [sort, setSort] = useState<FindingSort>(DEFAULT_FINDING_SORT);
  const [filter, setFilter] = useState<FindingFilter>(EMPTY_FINDING_FILTER);
  const visible = sortFindings(filterFindings(findings, filter), sort);
  return (
    <>
      <FindingFilters findings={findings} filter={filter} onChange={setFilter} resultCount={visible.length} />
      <FindingsTable findings={visible} sort={sort} onSort={setSort} onOpen={onOpen} selectedId={null} />
    </>
  );
}

const rowTitles = () =>
  within(screen.getByRole("table"))
    .getAllByRole("row")
    .slice(1)
    .map((row) => within(row).getByRole("button").textContent);

describe("FindingsTable + FindingFilters", () => {
  it("sorts by severity by default and toggles direction from the header", async () => {
    const user = userEvent.setup();
    render(<Harness onOpen={vi.fn()} />);
    expect(rowTitles()).toEqual(["SQL injection in POST /api/login (username)", "Reflected XSS in GET /api/greet (name)", "Missing security headers"]);
    const severityHeader = screen.getByRole("columnheader", { name: /Severity/ });
    expect(severityHeader).toHaveAttribute("aria-sort", "descending");

    await user.click(within(severityHeader).getByRole("button"));
    expect(severityHeader).toHaveAttribute("aria-sort", "ascending");
    expect(rowTitles()[0]).toBe("Missing security headers");

    const titleHeader = screen.getByRole("columnheader", { name: /Finding/ });
    await user.click(within(titleHeader).getByRole("button"));
    expect(titleHeader).toHaveAttribute("aria-sort", "ascending");
    expect(severityHeader).toHaveAttribute("aria-sort", "none");
    expect(rowTitles()).toEqual(["Missing security headers", "Reflected XSS in GET /api/greet (name)", "SQL injection in POST /api/login (username)"]);
  });

  it("opens a finding when its row is activated", async () => {
    const user = userEvent.setup();
    const onOpen = vi.fn();
    render(<Harness onOpen={onOpen} />);
    await user.click(screen.getByRole("button", { name: "Reflected XSS in GET /api/greet (name)" }));
    expect(onOpen).toHaveBeenCalledWith(findings[2]);
  });

  it("filters by severity chip, search and category, and clears", async () => {
    const user = userEvent.setup();
    render(<Harness onOpen={vi.fn()} />);
    const critical = screen.getByRole("button", { name: /Critical\s*1/ });
    await user.click(critical);
    expect(critical).toHaveAttribute("aria-pressed", "true");
    expect(rowTitles()).toEqual(["SQL injection in POST /api/login (username)"]);
    expect(screen.getByText((_, el) => el?.getAttribute("aria-live") === "polite" && el.textContent === "1 of 3 findings")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Clear filters/ }));
    expect(rowTitles()).toHaveLength(3);

    await user.type(screen.getByRole("searchbox", { name: "Search findings" }), "cwe-79");
    expect(rowTitles()).toEqual(["Reflected XSS in GET /api/greet (name)"]);
    await user.clear(screen.getByRole("searchbox", { name: "Search findings" }));

    await user.selectOptions(screen.getByRole("combobox", { name: "Category" }), "misconfiguration");
    expect(rowTitles()).toEqual(["Missing security headers"]);
  });

  it("keeps up with a scan that has a thousand findings", async () => {
    const user = userEvent.setup();
    const many = Array.from({ length: 1000 }, (_, i) =>
      makeFinding({ title: `Finding ${i}`, severity: i % 2 ? "low" : "critical", path: `/api/items/${i}` }),
    );
    const onOpen = vi.fn();
    render(<FindingsTable findings={many} sort={DEFAULT_FINDING_SORT} onSort={vi.fn()} onOpen={onOpen} selectedId={null} />);
    const table = screen.getByRole("table");
    expect(table.querySelectorAll("tbody tr")).toHaveLength(1000);
    await user.click(within(table).getByText("Finding 999"));
    expect(onOpen).toHaveBeenCalledWith(expect.objectContaining({ title: "Finding 999" }));
  });
});
