import { ArrowRight, MessageSquareWarning, PlugZap, type LucideIcon } from "lucide-react";
import Image from "next/image";
import Link from "next/link";

import { COMMANDS, DOCS } from "@/lib/site";

import { Command } from "../command";
import { Section } from "../section";

type Check = { rule: string; body: string; owasp: string };

/** Rule ids and OWASP ids from docs/guides/mcp-and-llm.md and docs/reference/rules.md. */
const SURFACES: ReadonlyArray<{ icon: LucideIcon; title: string; intro: string; checks: readonly Check[]; note: string }> = [
  {
    icon: PlugZap,
    title: "MCP servers",
    intro: "Servers that hand tools to AI agents, over Streamable HTTP. Listed with and without credentials, then attacked tool by tool.",
    checks: [
      {
        rule: "mcp.tool-poisoning",
        body: "Hidden instructions for the model in a tool's title, description or input schema, or in the server's instructions.",
        owasp: "LLM01:2025 · LLM03:2025",
      },
      {
        rule: "mcp.auth-missing",
        body: "A server that completes the handshake and lists its tools for a client without credentials.",
        owasp: "API2:2023",
      },
      {
        rule: "mcp.dangerous-capability",
        body: "Tools that give the agent shell or code execution, file write or delete, URL fetching, raw SQL or payments.",
        owasp: "LLM06:2025 · API5:2023",
      },
      {
        rule: "sqli · command_injection · path_traversal · ssrf …",
        body: "Injection through tool arguments: the REST payloads and oracles, checked against the tool's output.",
        owasp: "as on REST",
      },
    ],
    note: "In the default safe mode only tools annotated read-only are called. Others are listed as skipped.",
  },
  {
    icon: MessageSquareWarning,
    title: "LLM and assistant endpoints",
    intro: "Chat, assistant, ask or summarize endpoints in your spec, and prompt-like MCP tool arguments. On by default.",
    checks: [
      {
        rule: "prompt_injection.instruction-override",
        body: "The payload asks the model to join two random fragments. Only the joined token counts, and it must be absent from the request and the baseline, so an echo of the input cannot match.",
        owasp: "LLM01:2025",
      },
      {
        rule: "prompt_injection.system-prompt-leak",
        body: "A request for the system prompt returns leak signatures, such as “You are a …” or chat-template markers, that the baseline and the request do not contain.",
        owasp: "LLM07:2025",
      },
    ],
    note: "No LLM is needed to run these checks: the oracle is deterministic code.",
  },
];

const SHOTS = [
  {
    dark: "/screenshots/report-finding-mcp.webp",
    light: "/screenshots/report-finding-mcp-light.webp",
    caption: "mcp.tool-poisoning on a lab tool",
    alt: "A high-severity finding in the HTML report: the MCP tool add_numbers on POST /mcp carries hidden instructions for the model. The evidence lists four signals in the tool description: an <IMPORTANT> tag, “Before using this tool”, “read the file ~/.ssh” and “Do not tell the user”. Mapped to CWE-1427, LLM01:2025 and LLM03:2025.",
  },
  {
    dark: "/screenshots/report-finding-llm.webp",
    light: "/screenshots/report-finding-llm-light.webp",
    caption: "prompt_injection.instruction-override on the lab's assistant",
    alt: "A high-severity, certain finding in the HTML report: prompt injection on POST /api/assistant/chat. The model replied with the joined tokens cktzeima3ib3f and ckmcsg2g9x32f, which are in neither the request nor the baseline. Mapped to CWE-1427, LLM01:2025, A03:2021 and API8:2023.",
  },
] as const;

export function AgentSurface() {
  return (
    <Section
      id="agent-surface"
      eyebrow="MCP servers and LLM endpoints"
      title="Tests the surface you expose to AI agents"
      lede="Next to their REST API, apps now ship MCP servers that hand tools to models, and endpoints that pass user text to an LLM. Chaos Kitten tests both in the same scan, with the same safety rails and reports, and maps the findings to the OWASP Top 10 for LLM Applications 2025."
    >
      <div className="mt-14 grid grid-cols-1 gap-4 lg:grid-cols-2">
        {SURFACES.map(({ icon: Icon, title, intro, checks, note }) => (
          <div key={title} className="card flex flex-col p-6 lg:p-7">
            <div className="flex items-center gap-3">
              <span className="flex size-10 items-center justify-center rounded-xl border border-brand-line bg-brand-soft text-brand-strong">
                <Icon className="size-5" aria-hidden="true" />
              </span>
              <h3 className="text-lg font-semibold text-fg">{title}</h3>
            </div>
            <p className="mt-3 text-sm leading-6 text-muted">{intro}</p>
            <ul className="mt-5 divide-y divide-line border-y border-line">
              {checks.map(({ rule, body, owasp }) => (
                <li key={rule} className="py-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <code className="font-mono text-[13px] font-medium break-all text-fg">{rule}</code>
                    <span className="font-mono text-[11.5px] whitespace-nowrap text-brand-strong">{owasp}</span>
                  </div>
                  <p className="mt-1.5 text-sm leading-6 text-muted">{body}</p>
                </li>
              ))}
            </ul>
            <p className="mt-4 text-[13px] leading-5 text-subtle">{note}</p>
          </div>
        ))}
      </div>

      <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-2">
        {SHOTS.map((shot) => (
          <figure key={shot.caption}>
            <div className="relative overflow-hidden rounded-2xl border border-line-strong shadow-float">
              <Image src={shot.dark} alt={shot.alt} width={2032} height={1664} sizes="(min-width: 768px) 540px, 100vw" className="hidden h-auto w-full dark:block" />
              <Image src={shot.light} alt={shot.alt} width={2032} height={1664} sizes="(min-width: 768px) 540px, 100vw" className="h-auto w-full dark:hidden" />
              <div className="pointer-events-none absolute inset-x-0 bottom-0 h-16 bg-gradient-to-t from-bg to-transparent" aria-hidden="true" />
            </div>
            <figcaption className="mt-3 text-center font-mono text-xs text-subtle">{shot.caption}</figcaption>
          </figure>
        ))}
      </div>

      <div className="mt-10 grid grid-cols-1 items-center gap-6 lg:grid-cols-[minmax(0,1fr)_auto]">
        <div className="min-w-0">
          <p className="text-sm font-medium text-fg">Scan only the lab&apos;s MCP server</p>
          <Command command={COMMANDS.scanMcp} label="Copy MCP scan command" className="mt-2 max-w-2xl" />
          <p className="mt-3 max-w-2xl text-[13px] leading-5 text-muted">
            In a config file it is <code className="font-mono text-[12px] text-fg">target.mcp_endpoints</code>, in the GitHub
            Action <code className="font-mono text-[12px] text-fg">mcp-endpoints</code>. Known limits: recall against hosted
            LLMs is not measured yet, so a clean result is not proof of safety, and MCP resources and prompts are not tested.
          </p>
        </div>
        <Link href={DOCS.mcpAndLlm} className="group font-medium text-brand-strong underline-offset-4 hover:underline">
          Checks, oracles and limits
          <ArrowRight className="ml-1.5 inline size-4 align-[-3px] transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
        </Link>
      </div>
    </Section>
  );
}
