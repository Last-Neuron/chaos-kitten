import { highlightToHtml } from "@/lib/highlight";

import { CopyButton } from "./copy-button";

type CodeBlockProps = {
  code: string;
  lang: string;
  /** File name or caption shown in the title bar. */
  title?: string;
  className?: string;
  /** Always render on a dark surface (independent of the site theme). */
  dark?: boolean;
};

/**
 * Highlighted code sample rendered at build time (server component).
 * The HTML comes from Shiki on our own, constant source strings.
 */
export async function CodeBlock({ code, lang, title, className = "", dark = false }: CodeBlockProps) {
  const html = await highlightToHtml(code.replace(/\n$/, ""), lang);
  return (
    <figure
      className={`overflow-hidden rounded-[22px] border ${
        dark ? "code-dark border-white/10 bg-terminal text-zinc-100" : "border-line bg-code"
      } ${className}`}
    >
      <figcaption
        className={`flex items-center justify-between gap-3 border-b px-4 py-1.5 ${
          dark ? "border-white/10 bg-white/[0.03]" : "border-line bg-surface-2/60"
        }`}
      >
        <span className={`font-mono text-xs ${dark ? "text-zinc-400" : "text-subtle"}`}>{title ?? lang}</span>
        <CopyButton text={code} label={`Copy ${title ?? "code"}`} tone={dark ? "dark" : "auto"} />
      </figcaption>
      <div
        className="overflow-x-auto p-4 text-[13px] leading-6 [&_pre]:!bg-transparent"
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </figure>
  );
}
