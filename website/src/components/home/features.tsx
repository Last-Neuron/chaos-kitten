import {
  Gauge,
  KeyRound,
  Layers,
  LockKeyholeOpen,
  Network,
  ShieldAlert,
  SlidersHorizontal,
  Syringe,
  Users,
  type LucideIcon,
} from "lucide-react";

import { Section } from "../section";

type Capability = {
  code: string;
  title: string;
  body: string;
  checks: string;
  icon: LucideIcon;
};

/** Mapped to the OWASP API Security Top 10 (2023) and, for injection, the OWASP Top 10 (2021). */
const CAPABILITIES: readonly Capability[] = [
  {
    code: "API1:2023",
    title: "Broken object level authorization",
    body: "Replays one user's object requests as a second identity, or walks adjacent IDs, and flags responses that return someone else's data.",
    checks: "bola",
    icon: Users,
  },
  {
    code: "API2:2023",
    title: "Broken authentication",
    body: "Protected endpoints that answer without credentials, and JWTs accepted with alg=none or a stripped signature.",
    checks: "auth.missing · jwt",
    icon: LockKeyholeOpen,
  },
  {
    code: "API3:2023",
    title: "Property-level authorization",
    body: "Mass assignment of privileged fields such as role or is_admin, and responses that over-share password hashes or PII.",
    checks: "mass_assignment · sensitive_data",
    icon: Layers,
  },
  {
    code: "API4:2023",
    title: "Unrestricted resource consumption",
    body: "Login endpoints that never rate-limit. Probed with a small, bounded burst — only at high intensity.",
    checks: "rate_limit",
    icon: Gauge,
  },
  {
    code: "API5:2023",
    title: "Function-level authorization",
    body: "Admin and other privileged operations that respond to requests carrying no credentials at all.",
    checks: "auth.missing",
    icon: ShieldAlert,
  },
  {
    code: "API7:2023",
    title: "Server-side request forgery",
    body: "URL-like parameters probed for internal and cloud-metadata access by response signature, plus open redirects.",
    checks: "ssrf · open_redirect",
    icon: Network,
  },
  {
    code: "API8:2023",
    title: "Security misconfiguration",
    body: "CORS that reflects any origin with credentials, missing security headers, verbose errors and stack traces, insecure cookies.",
    checks: "cors · headers · errors · cookies",
    icon: SlidersHorizontal,
  },
  {
    code: "A03:2021",
    title: "Injection",
    body: "SQL (error and boolean differential), NoSQL, reflected and stored XSS, SSTI, OS command injection, path traversal and XXE.",
    checks: "sqli · nosqli · xss · ssti · cmdi · traversal · xxe",
    icon: Syringe,
  },
  {
    code: "CWE-200",
    title: "Secrets & sensitive data exposure",
    body: "Cloud keys, tokens and private keys leaking in responses — reported by type with a redacted excerpt, never in full.",
    checks: "secrets · pii",
    icon: KeyRound,
  },
];

export function Features() {
  return (
    <Section
      id="features"
      eyebrow="What it finds"
      title="The API bugs that matter, mapped to the OWASP API Top 10"
      lede="Spec-aware checks for authorization, authentication, injection and misconfiguration. Every finding carries its CWE and OWASP IDs, a confidence level and the evidence behind it."
    >
      <ul className="mt-14 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {CAPABILITIES.map(({ code, title, body, checks, icon: Icon }) => (
          <li key={code} className="card group flex flex-col p-6 transition-colors hover:border-brand/40">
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
        Not covered: API6 (sensitive business flows), API9 (inventory management) and API10 (unsafe consumption of
        third-party APIs) depend on business context and infrastructure a black-box scanner cannot see.
      </p>
    </Section>
  );
}
