import { COMMANDS } from "@/lib/site";

type Tone = "dim" | "fg" | "brand" | "ok" | "crit" | "high" | "path";
type Segment = readonly [text: string, tone?: Tone];
type Line = readonly Segment[];

const toneClass: Record<Tone, string> = {
  dim: "text-zinc-400",
  fg: "text-zinc-100",
  brand: "text-zinc-100",
  ok: "text-emerald-400",
  crit: "text-[#ff6b8b] font-semibold",
  high: "text-[#ff9a45] font-semibold",
  path: "text-sky-300",
};

/**
 * The end of a real `chaos-kitten scan --demo` run against the bundled lab
 * (1.0.0, 2026-12-20), shortened to the first five findings: the same
 * transcript as the README's Quickstart. Re-run the scan and update both if
 * the output changes.
 */
type Row = { sev: "CRITICAL" | "HIGH"; confidence: "certain" | "firm"; rule: string; endpoint: string };

const FINDINGS: readonly Row[] = [
  { sev: "CRITICAL", confidence: "certain", rule: "command_injection.marker", endpoint: "POST /mcp · tool run_diagnostics [host]" },
  { sev: "CRITICAL", confidence: "firm", rule: "sqli.error", endpoint: "POST /api/login [username]" },
  { sev: "HIGH", confidence: "certain", rule: "prompt_injection.instruction-override", endpoint: "POST /api/assistant/chat [message]" },
  { sev: "HIGH", confidence: "firm", rule: "bola.cross_user", endpoint: "GET /api/users/{user_id} [user_id]" },
  { sev: "HIGH", confidence: "firm", rule: "mcp.tool-poisoning", endpoint: "POST /mcp · tool add_numbers" },
];

const sevTone: Record<Row["sev"], Tone> = { CRITICAL: "crit", HIGH: "high" };

const LINES: readonly Line[] = [
  [["╭─ ", "dim"], ["=^..^=", "brand"], [" ──────────────────────────────────────────────────", "dim"]],
  [["│ ", "dim"], ["Scan 20261220-120538-5930c2  ", "fg"], ["completed", "ok"], ["  in 27.8s", "fg"]],
  [["│ ", "dim"], ["target   ", "dim"], ["http://127.0.0.1:5000", "path"], ["  (Vulnerable Kitten Lab)", "fg"]],
  [["│ ", "dim"], ["coverage ", "dim"], ["38 endpoint(s), 238 attack case(s), 1403 request(s) sent, 0 blocked, 0 failed", "fg"]],
  [["│ ", "dim"], ["findings ", "dim"], ["25  ", "fg"], ["4 critical", "crit"], [" · ", "dim"], ["12 high", "high"], [" · 5 medium · 2 low · 2 info", "fg"]],
  [["╰──────────────────────────────────────────────────────────", "dim"]],
  [[" Severity   Confidence   Rule                                    Endpoint", "dim"]],
  ...FINDINGS.map(
    (row): Line => [
      [" " + row.sev.padEnd(11), sevTone[row.sev]],
      [row.confidence.padEnd(13), "dim"],
      [row.rule.padEnd(40), "fg"],
      [row.endpoint, "path"],
    ],
  ),
  [[" ...", "dim"]],
];

const TEXT_ALTERNATIVE =
  "Terminal output of chaos-kitten scan --demo against the bundled Vulnerable Kitten Lab: the scan completed in 27.8 seconds, " +
  "covered 38 endpoints with 238 attack cases and 1,403 requests, and reported 25 findings (4 critical, 12 high, 5 medium, 2 low, 2 info). " +
  "The first findings are OS command injection in the MCP tool run_diagnostics, SQL injection in POST /api/login, prompt injection in " +
  "POST /api/assistant/chat, cross-user BOLA in GET /api/users/{user_id} and a poisoned MCP tool, add_numbers.";

export function Terminal({ className = "" }: { className?: string }) {
  return (
    <figure className={`relative ${className}`}>
      <div className="overflow-hidden rounded-[22px] border border-white/10 bg-terminal shadow-[0_30px_60px_-30px_rgb(28_34_51/0.7)]">
        <div className="flex items-center gap-2 border-b border-white/10 bg-white/[0.03] px-4 py-3" aria-hidden="true">
          <span className="size-3 rounded-full bg-[#ff5f57]" />
          <span className="size-3 rounded-full bg-[#febc2e]" />
          <span className="size-3 rounded-full bg-[#28c840]" />
          <span className="ml-3 font-mono text-xs text-zinc-400">terminal 2</span>
        </div>
        <div aria-hidden="true" className="overflow-x-auto px-5 py-4 font-mono text-[11.5px] leading-[1.65] text-zinc-300">
          <p className="whitespace-pre">
            <span className="text-zinc-400">$ </span>
            <span className="text-zinc-100">{COMMANDS.scanDemo}</span>
          </p>
          {LINES.map((line, index) => (
            <p key={index} className="min-h-[1.65em] whitespace-pre">
              {line.map(([text, tone = "fg"], segment) => (
                <span key={segment} className={toneClass[tone]}>
                  {text}
                </span>
              ))}
            </p>
          ))}
        </div>
        <p className="sr-only">{TEXT_ALTERNATIVE}</p>
      </div>
      <figcaption className="mt-3 text-center text-xs text-subtle">
        Our run of <code className="font-mono">{COMMANDS.scanDemo}</code> against the bundled lab, shortened.
      </figcaption>
    </figure>
  );
}
