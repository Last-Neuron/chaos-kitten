/**
 * CWE and OWASP labels, names and trusted links: a mirror of
 * `chaos_kitten/reporting/taxonomy.py` (API Security Top 10 2023, Top 10
 * 2021 and the Top 10 for LLM Applications 2025), so the dashboard and the
 * reports name and link the same things.
 */

export interface TaxonomyRef {
  /** Short id: `CWE-89`, `API8:2023`, `A03:2021`, `LLM01:2025`. */
  label: string;
  /** The risk's name (`Prompt Injection`), when known. */
  name: string | null;
  /** Trusted link (built from the id, never from scan data). */
  url: string | null;
  /** Long title for tooltips. */
  title: string | null;
  /** Which list the id belongs to. */
  family: "cwe" | "api" | "web" | "llm" | null;
}

const API_TOP10_2023: Record<number, [string, string]> = {
  1: ["Broken Object Level Authorization", "0xa1-broken-object-level-authorization"],
  2: ["Broken Authentication", "0xa2-broken-authentication"],
  3: ["Broken Object Property Level Authorization", "0xa3-broken-object-property-level-authorization"],
  4: ["Unrestricted Resource Consumption", "0xa4-unrestricted-resource-consumption"],
  5: ["Broken Function Level Authorization", "0xa5-broken-function-level-authorization"],
  6: ["Unrestricted Access to Sensitive Business Flows", "0xa6-unrestricted-access-to-sensitive-business-flows"],
  7: ["Server Side Request Forgery", "0xa7-server-side-request-forgery"],
  8: ["Security Misconfiguration", "0xa8-security-misconfiguration"],
  9: ["Improper Inventory Management", "0xa9-improper-inventory-management"],
  10: ["Unsafe Consumption of APIs", "0xaa-unsafe-consumption-of-apis"],
};

const TOP10_2021: Record<number, [string, string]> = {
  1: ["Broken Access Control", "A01_2021-Broken_Access_Control"],
  2: ["Cryptographic Failures", "A02_2021-Cryptographic_Failures"],
  3: ["Injection", "A03_2021-Injection"],
  4: ["Insecure Design", "A04_2021-Insecure_Design"],
  5: ["Security Misconfiguration", "A05_2021-Security_Misconfiguration"],
  6: ["Vulnerable and Outdated Components", "A06_2021-Vulnerable_and_Outdated_Components"],
  7: ["Identification and Authentication Failures", "A07_2021-Identification_and_Authentication_Failures"],
  8: ["Software and Data Integrity Failures", "A08_2021-Software_and_Data_Integrity_Failures"],
  9: ["Security Logging and Monitoring Failures", "A09_2021-Security_Logging_and_Monitoring_Failures"],
  10: ["Server-Side Request Forgery", "A10_2021-Server-Side_Request_Forgery_%28SSRF%29"],
};

/** Slugs under https://genai.owasp.org/llmrisk/ (LLM01 kept its 2023 slug). */
const LLM_TOP10_2025: Record<number, [string, string]> = {
  1: ["Prompt Injection", "llm01-prompt-injection"],
  2: ["Sensitive Information Disclosure", "llm022025-sensitive-information-disclosure"],
  3: ["Supply Chain", "llm032025-supply-chain"],
  4: ["Data and Model Poisoning", "llm042025-data-and-model-poisoning"],
  5: ["Improper Output Handling", "llm052025-improper-output-handling"],
  6: ["Excessive Agency", "llm062025-excessive-agency"],
  7: ["System Prompt Leakage", "llm072025-system-prompt-leakage"],
  8: ["Vector and Embedding Weaknesses", "llm082025-vector-and-embedding-weaknesses"],
  9: ["Misinformation", "llm092025-misinformation"],
  10: ["Unbounded Consumption", "llm102025-unbounded-consumption"],
};

const API_RE = /^\s*API(10|[1-9])\s*:\s*2023\b/i;
const TOP10_RE = /^\s*A(10|0[1-9])\s*:\s*2021\b/i;
const LLM_RE = /^\s*LLM(10|0?[1-9])\s*:\s*2025\b/i;
const CWE_RE = /^\s*CWE[-_ ]?(\d{1,5})\s*$/i;

/** Describe an OWASP id such as `"LLM01:2025 Prompt Injection"` or `"API8:2023"`. */
export function owaspRef(value: string): TaxonomyRef {
  const text = value.trim();
  let m = API_RE.exec(text);
  if (m) {
    const n = Number(m[1]);
    const [name, slug] = API_TOP10_2023[n] ?? ["", ""];
    return {
      label: `API${n}:2023`,
      name,
      url: `https://owasp.org/API-Security/editions/2023/en/${slug}/`,
      title: `OWASP API Security Top 10 (2023): ${name}`,
      family: "api",
    };
  }
  m = TOP10_RE.exec(text);
  if (m) {
    const n = Number(m[1]);
    const [name, slug] = TOP10_2021[n] ?? ["", ""];
    return {
      label: `A${String(n).padStart(2, "0")}:2021`,
      name,
      url: `https://owasp.org/Top10/${slug}/`,
      title: `OWASP Top 10 (2021): ${name}`,
      family: "web",
    };
  }
  m = LLM_RE.exec(text);
  if (m) {
    const n = Number(m[1]);
    const [name, slug] = LLM_TOP10_2025[n] ?? ["", ""];
    return {
      label: `LLM${String(n).padStart(2, "0")}:2025`,
      name,
      url: `https://genai.owasp.org/llmrisk/${slug}/`,
      title: `OWASP Top 10 for LLM Applications (2025): ${name}`,
      family: "llm",
    };
  }
  return { label: text, name: null, url: null, title: null, family: null };
}

/** Describe a CWE id; recognised ids link to cwe.mitre.org. */
export function cweRef(value: string): TaxonomyRef {
  const m = CWE_RE.exec(value);
  if (!m) return { label: value.trim(), name: null, url: null, title: null, family: null };
  const n = Number(m[1]);
  return { label: `CWE-${n}`, name: null, url: `https://cwe.mitre.org/data/definitions/${n}.html`, title: null, family: "cwe" };
}
