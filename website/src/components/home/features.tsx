import {
  Gauge,
  KeyRound,
  Layers,
  LockKeyholeOpen,
  Network,
  SlidersHorizontal,
  Syringe,
  Users,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import Link from "next/link";

import { DOCS } from "@/lib/site";

import { Section } from "../section";

type Capability = {
  code: string;
  title: string;
  body: string;
  checks: string;
  icon: LucideIcon;
};

/**
 * The REST and GraphQL rule families of the README's "What it checks" table,
 * with the OWASP ids their rules and profiles report (docs/reference/rules.md).
 * The agent-facing checks are in agent-surface.tsx.
 */
const CAPABILITIES: readonly Capability[] = [
  {
    code: "API1:2023",
    title: "Broken object level authorization",
    body: "Replays one user's object requests as a second identity, or walks adjacent IDs, and flags responses that return someone else's data.",
    checks: "bola.cross_user · bola.enumeration",
    icon: Users,
  },
  {
    code: "API2:2023",
    title: "Broken authentication",
    body: "Protected endpoints that answer without credentials, and JWTs accepted with alg=none, a stripped or corrupted signature, or a well-known weak secret.",
    checks: "auth.missing · jwt.*",
    icon: LockKeyholeOpen,
  },
  {
    code: "API3:2023",
    title: "Property-level authorization",
    body: "Mass assignment of privileged fields such as role or is_admin, and responses that over-share password hashes or card data.",
    checks: "mass_assignment.* · sensitive_data.exposure",
    icon: Layers,
  },
  {
    code: "API4:2023",
    title: "Unrestricted resource consumption",
    body: "Login and token endpoints that never rate-limit. Probed with a small, bounded burst, and only at high intensity.",
    checks: "rate_limit.missing",
    icon: Gauge,
  },
  {
    code: "API6:2023",
    title: "Business flows (opt-in)",
    body: "Race conditions on single-use operations (--race, in destructive mode) and steps that succeed out of order (--stateful). Off by default.",
    checks: "race.condition · stateful.out-of-order",
    icon: Workflow,
  },
  {
    code: "API7:2023",
    title: "Server-side request forgery",
    body: "URL-like parameters probed for cloud-metadata access, recognised by the metadata service's response. No out-of-band callbacks.",
    checks: "ssrf.metadata",
    icon: Network,
  },
  {
    code: "A03:2021",
    title: "Injection",
    body: "SQL (error, boolean and, at high intensity, time-based), NoSQL, OS command, template injection, reflected and stored XSS, path traversal and XXE.",
    checks: "sqli.* · nosqli.* · command_injection · ssti · xss.* · path_traversal · xxe.*",
    icon: Syringe,
  },
  {
    code: "API8:2023",
    title: "Security misconfiguration",
    body: "CORS that reflects any origin, TRACE enabled, open redirects, missing security headers and insecure cookies.",
    checks: "cors.* · http_methods.* · open_redirect · headers.missing · cookies.insecure",
    icon: SlidersHorizontal,
  },
  {
    code: "API8:2023",
    title: "Leaks",
    body: "Cloud keys, tokens and private keys in responses (the report names the type, not the secret), stack traces and version banners.",
    checks: "secrets.exposed · errors.stack_trace · banner.server",
    icon: KeyRound,
  },
];

export function Features() {
  return (
    <Section
      id="features"
      eyebrow="What it finds"
      title="Catches the bugs AI-written APIs ship"
      lede="Coding agents write endpoints fast and repeat the classic mistakes: a missing ownership check, a query built from strings, a debug endpoint left open. Chaos Kitten reads your OpenAPI, Postman or GraphQL spec, sends targeted requests to the running API and maps each finding to the OWASP API Security Top 10."
    >
      <ul className="mt-14 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {CAPABILITIES.map(({ code, title, body, checks, icon: Icon }) => (
          <li key={title} className="card group flex flex-col p-6 transition-colors hover:border-brand/40">
            <div className="flex items-center justify-between gap-3">
              <span className="flex size-10 items-center justify-center rounded-xl border border-brand-line bg-brand-soft text-brand-strong">
                <Icon className="size-5" aria-hidden="true" />
              </span>
              <span className="rounded-full border border-line px-2.5 py-0.5 font-mono text-[11px] font-medium text-muted">{code}</span>
            </div>
            <h3 className="mt-5 text-base font-semibold text-fg">{title}</h3>
            <p className="mt-2 text-sm leading-6 text-muted">{body}</p>
            <p className="mt-auto pt-4 font-mono text-[11.5px] text-subtle">
              <span className="sr-only">Checks: </span>
              {checks}
            </p>
          </li>
        ))}
      </ul>
      <p className="mt-8 max-w-3xl text-sm leading-6 text-muted">
        Every finding carries its CWE and OWASP ids, a confidence (tentative, firm or certain) and its evidence. No rule maps to API9
        (inventory management) or API10 (unsafe consumption of APIs).{" "}
        <Link href={DOCS.rules} className="font-medium text-brand-strong underline-offset-4 hover:underline">
          All rules and their oracles
        </Link>
        .
      </p>
    </Section>
  );
}
