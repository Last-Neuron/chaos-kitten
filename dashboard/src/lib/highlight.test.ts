import { describe, expect, it } from "vitest";

import { countMatches, LARGE_TEXT_CHARS, MAX_HIGHLIGHTS, previewText, splitHighlights } from "./highlight";

describe("splitHighlights", () => {
  it("marks at most MAX_HIGHLIGHTS matches and keeps the whole text", () => {
    const text = "<b>ck1337</b> ".repeat(5_000);
    const segments = splitHighlights(text, ["ck1337"]);
    expect(segments.filter((s) => s.match)).toHaveLength(MAX_HIGHLIGHTS);
    expect(segments.map((s) => s.text).join("")).toBe(text);
    expect(segments.length).toBeLessThanOrEqual(2 * MAX_HIGHLIGHTS + 1);
  });

  it("counts matches up to a cap", () => {
    const text = "x ck1337 ".repeat(1_000);
    expect(countMatches(text, ["CK1337"])).toBe(1_000);
    expect(countMatches(text, ["ck1337"], MAX_HIGHLIGHTS + 1)).toBe(MAX_HIGHLIGHTS + 1);
    expect(countMatches(text, [" "])).toBe(0);
  });
});

describe("previewText", () => {
  it("returns small texts whole", () => {
    expect(previewText("short", ["x"])).toEqual({ text: "short", omitted: 0 });
  });

  it("keeps the head and a window around a match beyond it", () => {
    const text = "HEAD" + "a".repeat(500_000) + "<svg/onload=ck1337>" + "z".repeat(500_000);
    const preview = previewText(text, ["ck1337"]);
    expect(preview.text.startsWith("HEAD")).toBe(true);
    expect(preview.text).toContain("<svg/onload=ck1337>");
    expect(preview.text.length).toBeLessThan(LARGE_TEXT_CHARS);
    expect(preview.omitted).toBeGreaterThan(900_000);
  });

  it("shows the head only when the first match is in it", () => {
    const text = "ck1337 " + "a".repeat(LARGE_TEXT_CHARS * 2);
    const preview = previewText(text, ["ck1337"]);
    expect(preview.text).toMatch(/more characters\]$/);
    expect(preview.text.length).toBeLessThan(LARGE_TEXT_CHARS);
  });
});
