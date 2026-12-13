import { CircleCheck, CircleX, Sparkles } from "lucide-react";

import { COMMANDS } from "@/lib/site";

import { Command } from "../command";
import { Section } from "../section";

const DOES = [
  "Focuses a scan on a goal in plain English, e.g. --goal \"can one user read another user's orders?\"",
  "Suggests extra payloads for a parameter — validated, capped and never destructive",
  "Triages findings with clearer descriptions and fixes. It may lower confidence, never raise severity",
];

const DOES_NOT = [
  "Run any check. Every detector is deterministic and works offline without a model",
  "Send anything unless you configure a provider. With Ollama, nothing leaves your machine",
  "See your secrets: they are redacted first, and API responses are passed as delimited, untrusted data",
];

const PROVIDERS = ["Anthropic", "OpenAI", "Ollama (local)"];

export function Ai() {
  return (
    <Section
      id="ai"
      eyebrow="AI optional"
      title="An assistant, not a dependency"
      lede="The core install never calls a language model. Add one if you want help focusing and triaging a scan — it works within a hard call budget."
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
              </p>
            </div>
            <div>
              <p className="text-sm font-medium text-fg">Install the optional AI extra</p>
              <Command command={COMMANDS.installAi} label="Copy AI extra install command" className="mt-2" />
            </div>
          </div>
        </div>
      </div>
    </Section>
  );
}
