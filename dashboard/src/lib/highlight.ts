export interface Segment {
  text: string;
  match: boolean;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Split `text` into plain and matched segments for every occurrence of any
 * of `terms` (case-insensitive, longest term wins when terms overlap).
 * Empty terms are ignored; at most 50 terms are used.
 */
export function splitHighlights(text: string, terms: readonly string[]): Segment[] {
  const unique = [...new Set(terms.map((t) => t.trim()).filter((t) => t.length > 0))]
    .sort((a, b) => b.length - a.length)
    .slice(0, 50);
  if (!text || unique.length === 0) return text ? [{ text, match: false }] : [];
  const pattern = new RegExp(unique.map(escapeRegExp).join("|"), "gi");
  const out: Segment[] = [];
  let last = 0;
  for (const m of text.matchAll(pattern)) {
    const start = m.index;
    if (start > last) out.push({ text: text.slice(last, start), match: false });
    out.push({ text: m[0], match: true });
    last = start + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), match: false });
  return out;
}

export function countMatches(text: string, terms: readonly string[]): number {
  return splitHighlights(text, terms).filter((s) => s.match).length;
}
