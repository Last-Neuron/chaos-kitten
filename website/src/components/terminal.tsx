import { COMMANDS, VERSION } from "@/lib/site";

type Tone = "dim" | "fg" | "brand" | "ok" | "high" | "med" | "low" | "path";
type Segment = readonly [text: string, tone?: Tone];
type Line = readonly Segment[];

const toneClass: Record<Tone, string> = {
  dim: "text-zinc-500",
  fg: "text-zinc-100",
  brand: "text-violet-300",
  ok: "text-emerald-400",
  high: "text-[#ff9a45] font-semibold",
  med: "text-[#f5c518] font-semibold",
  low: "text-[#6ea8fe] font-semibold",
  path: "text-sky-300",
};

/**
 * Illustrative transcript of `chaos-kitten scan --demo` against the bundled
 * Vulnerable Kitten Lab. It mirrors the CLI's phases (discovery → baseline →
 * active → finalize) and the lab's seeded vulnerabilities; it is not a
 * recording, so exact counts and layout differ between versions.
 */
type Row = { sev: "HIGH" | "MED" | "LOW"; confidence: "certain" | "firm" | "tentative"; title: string; endpoint: string };

const FINDINGS: readonly Row[] = [
  { sev: "HIGH", confidence: "certain", title: "Path traversal", endpoint: "GET  /api/files" },
  { sev: "HIGH", confidence: "firm", title: "SQL injection (error-based)", endpoint: "POST /api/login" },
  { sev: "HIGH", confidence: "firm", title: "Missing authentication", endpoint: "GET  /api/admin/users" },
  { sev: "HIGH", confidence: "firm", title: "Mass assignment (role)", endpoint: "POST /api/register" },
  { sev: "MED", confidence: "firm", title: "BOLA on user records", endpoint: "GET  /api/users/{user_id}" },
];

const sevTone: Record<Row["sev"], Tone> = { HIGH: "high", MED: "med", LOW: "low" };

const LINES: readonly Line[] = [
  [["🐾 Chaos Kitten ", "brand"], [VERSION, "dim"], ["  ·  Vulnerable Kitten Lab (bundled demo)", "dim"]],
  [["   target  ", "dim"], ["http://127.0.0.1:5000", "path"], ["  scope locked · non-destructive", "dim"]],
  [["   spec    ", "dim"], ["OpenAPI 3.0.3 · 16 endpoints · 2 identities", "fg"]],
  [],
  [["✓ ", "ok"], ["discovery ", "fg"], ["16 endpoints, 2 identities", "dim"]],
  [["✓ ", "ok"], ["baseline  ", "fg"], ["one benign request per endpoint", "dim"]],
  [["✓ ", "ok"], ["active    ", "fg"], ["targeted attacks, diffed against baselines", "dim"]],
  [["✓ ", "ok"], ["finalize  ", "fg"], ["deduplicated, ranked by severity", "dim"]],
  [],
  ...FINDINGS.map(
    (row): Line => [
      [row.sev.padEnd(6), sevTone[row.sev]],
      [row.confidence.padEnd(9), "dim"],
      [row.title.padEnd(29), "fg"],
      [row.endpoint, "dim"],
    ],
  ),
  [["…and more, each with request/response evidence and a curl PoC", "dim"]],
  [],
  [["Report  ", "dim"], ["reports/chaos-kitten-report.html", "path"]],
  [["        ", "dim"], ["reports/chaos-kitten-report.json", "path"]],
];

const TEXT_ALTERNATIVE =
  "Example terminal session. Running chaos-kitten scan --demo loads the bundled Vulnerable Kitten Lab spec (16 endpoints, two identities), " +
  "sends one benign baseline request per endpoint, runs targeted attacks compared against those baselines, and lists findings " +
  "such as path traversal on GET /api/files, SQL injection on POST /api/login, a missing-authentication admin endpoint, mass assignment " +
  "on registration and broken object level authorization on user records. It then writes an HTML and a JSON report.";

export function Terminal({ className = "" }: { className?: string }) {
  return (
    <figure className={`relative ${className}`}>
      <div className="overflow-hidden rounded-2xl border border-white/10 bg-[#0d0b14] shadow-float ring-1 ring-black/5">
        <div className="flex items-center gap-2 border-b border-white/10 bg-white/[0.03] px-4 py-3" aria-hidden="true">
          <span className="size-3 rounded-full bg-[#ff5f57]" />
          <span className="size-3 rounded-full bg-[#febc2e]" />
          <span className="size-3 rounded-full bg-[#28c840]" />
          <span className="ml-3 font-mono text-xs text-zinc-500">~/projects/petshop</span>
        </div>
        <div aria-hidden="true" className="overflow-x-auto px-5 py-4 font-mono text-[12.5px] leading-[1.7] text-zinc-300">
          <p className="whitespace-pre">
            <span className="text-violet-400">$ </span>
            <span className="text-zinc-100">{COMMANDS.scanDemo}</span>
          </p>
          {LINES.map((line, index) => (
            <p key={index} className="min-h-[1.7em] whitespace-pre">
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
        Illustrative output of <code className="font-mono">{COMMANDS.scanDemo}</code> against the bundled lab.
      </figcaption>
    </figure>
  );
}
