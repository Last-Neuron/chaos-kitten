export interface Segment {
  text: string;
  match: boolean;
}

/** Most matches marked in one text; later occurrences stay plain text. */
export const MAX_HIGHLIGHTS = 200;

/** Texts longer than this are shown as a preview until the user asks for all of it. */
export const LARGE_TEXT_CHARS = 100_000;
/** Characters of the head shown in a preview. */
const PREVIEW_HEAD = 40_000;
/** Characters shown around the first match in a preview. */
const PREVIEW_WINDOW = 8_000;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function termPattern(terms: readonly string[]): RegExp | null {
  const unique = [...new Set(terms.map((t) => t.trim()).filter((t) => t.length > 0))]
    .sort((a, b) => b.length - a.length)
    .slice(0, 50);
  return unique.length ? new RegExp(unique.map(escapeRegExp).join("|"), "gi") : null;
}

/**
 * Split `text` into plain and matched segments for the occurrences of any of
 * `terms` (case-insensitive, longest term wins when terms overlap). Empty terms
 * are ignored; at most 50 terms are used and at most `limit` matches are marked
 * (a hostile body can repeat a payload tens of thousands of times).
 */
export function splitHighlights(text: string, terms: readonly string[], limit = MAX_HIGHLIGHTS): Segment[] {
  const pattern = termPattern(terms);
  if (!text || !pattern) return text ? [{ text, match: false }] : [];
  const out: Segment[] = [];
  let last = 0;
  let count = 0;
  for (const m of text.matchAll(pattern)) {
    if (count >= limit) break;
    count += 1;
    const start = m.index;
    if (start > last) out.push({ text: text.slice(last, start), match: false });
    out.push({ text: m[0], match: true });
    last = start + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), match: false });
  return out;
}

/** Occurrences of `terms` in `text`, counted up to `cap`. */
export function countMatches(text: string, terms: readonly string[], cap = 10_000): number {
  const pattern = termPattern(terms);
  if (!text || !pattern) return 0;
  let count = 0;
  while (count < cap && pattern.exec(text) !== null) count += 1;
  return count;
}

export interface Preview {
  text: string;
  /** Characters of `text`'s source left out of the preview (0 when nothing was cut). */
  omitted: number;
}

/**
 * A preview of a very large text: its head plus a window around the first
 * match of `terms` when that lies beyond the head. Texts up to `limit`
 * characters are returned whole.
 */
export function previewText(text: string, terms: readonly string[], limit = LARGE_TEXT_CHARS): Preview {
  if (text.length <= limit) return { text, omitted: 0 };
  const head = text.slice(0, PREVIEW_HEAD);
  const first = termPattern(terms)?.exec(text) ?? null;
  if (!first || first.index + first[0].length <= PREVIEW_HEAD) {
    const omitted = text.length - head.length;
    return { text: `${head}\n… [${omitted.toLocaleString("en-US")} more characters]`, omitted };
  }
  const at = first.index;
  const start = Math.max(PREVIEW_HEAD, at - PREVIEW_WINDOW / 2);
  const end = Math.min(text.length, at + first[0].length + PREVIEW_WINDOW / 2);
  const gap = start - PREVIEW_HEAD;
  const tail = text.length - end;
  let out = head;
  if (gap > 0) out += `\n… [${gap.toLocaleString("en-US")} characters] …\n`;
  out += text.slice(start, end);
  if (tail > 0) out += `\n… [${tail.toLocaleString("en-US")} more characters]`;
  return { text: out, omitted: gap + tail };
}
