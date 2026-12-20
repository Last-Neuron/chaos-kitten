import { ExternalLink } from "lucide-react";

import { cweRef, owaspRef } from "../../lib/taxonomy";
import { Badge } from "./Badge";

/**
 * A CWE or OWASP chip. Recognised ids (`CWE-89`, `API8:2023`, `A03:2021`,
 * `LLM01:2025`) link to their page, built from the id and never from scan
 * data, with the risk's name as tooltip; LLM risks also show their name.
 * Anything else is plain text.
 */
export function TaxonomyChip({ value, kind, size = "sm" }: { value: string; kind: "cwe" | "owasp"; size?: "sm" | "md" }) {
  const ref = kind === "cwe" ? cweRef(value) : owaspRef(value);
  if (!ref.url) {
    return (
      <Badge mono size={size}>
        {value}
      </Badge>
    );
  }
  return (
    <a href={ref.url} target="_blank" rel="noreferrer" title={ref.title ?? undefined} className="rounded-md focus-visible:outline-2 focus-visible:outline-ring">
      <Badge mono size={size} className="hover:text-fg" tone={ref.family === "llm" ? "brand" : "neutral"}>
        {ref.label}
        {ref.family === "llm" && ref.name ? <span className="font-sans font-normal opacity-80">{ref.name}</span> : null}
        <ExternalLink className="size-3 opacity-60" aria-hidden />
      </Badge>
    </a>
  );
}
