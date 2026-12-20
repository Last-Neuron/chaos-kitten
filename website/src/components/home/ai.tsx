import { CircleCheck, CircleX, Sparkles } from "lucide-react";
import Link from "next/link";

import { COMMANDS, DOCS } from "@/lib/site";

import { Command } from "../command";
import { Section } from "../section";

/** docs/guides/llm-assistant.md and the README's "Optional AI assistant". */
const DOES = [
  "Focuses a scan on a goal in plain words, e.g. --goal \"can one user read another user's orders?\"",
  "Suggests up to five extra payloads per injection point. Each passes the same safety checks as the built-in ones",
  "Triages findings with clearer descriptions and fixes. It can lower a finding's confidence, never raise it or change its severity",
];

const DOES_NOT = [
  "Run any check. Every detector, including the prompt-injection checks, is deterministic code that works offline",
  "Turn on by itself. It needs the ai extra and an API key, or a local Ollama model you configure",
  "Run in CI or for coding agents unless you ask: the GitHub Action defaults to none, and scans through chaos-kitten mcp never use it",
];

const PROVIDERS = ["Anthropic", "OpenAI", "Ollama (local)"];

export function Ai() {
  return (
    <Section
      id="ai"
      eyebrow="AI optional"
      title="An assistant, not a dependency"
      lede="The core install never calls a language model. Add one if you want help focusing and triaging a scan. It works within a hard call budget."
    >
      <div className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="card p-6">
          <h3 className="flex items-center gap-2 font-semibold text-fg">
            <CircleCheck className="size-5 text-ok" aria-hidden="true" /> What it does
          </h3>
          <ul className="mt-4 space-y-3 text-sm leading-6 text-muted">
            {DOES.map((item) => (
              <li key={item} className="border-l-2 border-line pl-3">
                {item}
              </li>
            ))}
          </ul>
        </div>
        <div className="card p-6">
          <h3 className="flex items-center gap-2 font-semibold text-fg">
            <CircleX className="size-5 text-subtle" aria-hidden="true" /> What it doesn&apos;t do
          </h3>
          <ul className="mt-4 space-y-3 text-sm leading-6 text-muted">
            {DOES_NOT.map((item) => (
              <li key={item} className="border-l-2 border-line pl-3">
                {item}
              </li>
            ))}
          </ul>
        </div>
        <div className="card relative overflow-hidden p-6 md:col-span-2 lg:p-8">
          <div className="hero-glow pointer-events-none absolute inset-0 opacity-70" aria-hidden="true" />
          <div className="relative grid grid-cols-1 items-center gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:gap-10">
            <div>
              <h3 className="flex items-center gap-2 font-semibold text-fg">
                <Sparkles className="size-5 text-brand-strong" aria-hidden="true" /> Bring your own model
              </h3>
              <ul className="mt-4 flex flex-wrap gap-2" aria-label="Supported providers">
                {PROVIDERS.map((provider) => (
                  <li key={provider} className="rounded-full border border-line-strong bg-surface px-3 py-1 text-xs font-medium text-fg">
                    {provider}
                  </li>
                ))}
              </ul>
              <p className="mt-4 text-sm leading-6 text-muted">
                With the extra installed, the default <code className="font-mono text-[13px] text-fg">provider: auto</code> uses
                whichever provider key is in your environment. <code className="font-mono text-[13px] text-fg">--no-llm</code> or{" "}
                <code className="font-mono text-[13px] text-fg">provider: none</code> keeps it off, and{" "}
                <code className="font-mono text-[13px] text-fg">llm.max_calls</code> caps it (50 calls per scan by default).
                Credentials and key-shaped strings are redacted before anything is sent, but response excerpts can contain
                business data: use Ollama or <code className="font-mono text-[13px] text-fg">--no-llm</code> when that matters.
              </p>
            </div>
            <div>
              <p className="text-sm font-medium text-fg">Install the optional AI extra</p>
              <Command command={COMMANDS.installAi} label="Copy AI extra install command" className="mt-2" />
              <p className="mt-3 text-sm">
                <Link href={DOCS.llmAssistant} className="font-medium text-brand-strong underline-offset-4 hover:underline">
                  What the assistant sends and what it can never do
                </Link>
              </p>
            </div>
          </div>
        </div>
      </div>
    </Section>
  );
}
