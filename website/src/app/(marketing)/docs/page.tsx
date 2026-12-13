import { ArrowRight, BookOpen, Info } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { Command } from "@/components/command";
import { DocArticle } from "@/components/docs/doc-article";
import { DocsShell } from "@/components/docs/docs-shell";
import { getAllDocs, getDocBySlug, getDocsIndex, getPrevNext, prettify, type Doc } from "@/lib/docs";
import { renderMarkdown } from "@/lib/markdown";
import { pageMetadata } from "@/lib/metadata";
import { COMMANDS, editUrl, LINKS } from "@/lib/site";

const DESCRIPTION =
  "Install Chaos Kitten, scan your first API, wire it into CI and tune it. Documentation rendered from the repository's docs/ folder.";

export function generateMetadata(): Metadata {
  const index = getDocBySlug([]);
  return pageMetadata({
    title: index?.title && index.title !== "Documentation" ? index.title : "Documentation",
    description: index?.description || DESCRIPTION,
    path: "/docs/",
  });
}

function groupDocs(docs: Doc[]) {
  const groups = new Map<string, Doc[]>();
  for (const doc of docs) {
    if (doc.slug.length === 0) continue;
    const key = doc.dir[0] ?? "";
    groups.set(key, [...(groups.get(key) ?? []), doc]);
  }
  return [...groups.entries()];
}

export default async function DocsHomePage() {
  const { nav } = getDocsIndex();
  const index = getDocBySlug([]);

  if (index) {
    const { content, toc } = await renderMarkdown(index.body, { repoPath: index.repoPath, stripTitle: true });
    const { next } = getPrevNext(index);
    return (
      <DocsShell nav={nav} current="/docs/" toc={toc}>
        <DocArticle title={index.title} editHref={editUrl(index.repoPath)} next={next ? { href: next.href, title: next.navTitle } : null}>
          {content}
        </DocArticle>
      </DocsShell>
    );
  }

  // No docs/index.md yet: generate an overview from the discovered pages.
  const groups = groupDocs(getAllDocs());
  return (
    <DocsShell nav={nav} current="/docs/">
      <header className="border-b border-line pb-8">
        <p className="eyebrow">Documentation</p>
        <h1 className="mt-3 text-3xl font-semibold tracking-tight text-fg sm:text-4xl">Chaos Kitten docs</h1>
        <p className="mt-4 max-w-2xl text-lg leading-8 text-muted">
          Everything you need to install the scanner, run it against your API, read the report and wire it into CI.
        </p>
        <div className="mt-6 grid max-w-xl gap-2">
          <Command command={COMMANDS.install} label="Copy install command" />
          <Command command={COMMANDS.scanDemo} label="Copy demo scan command" />
        </div>
      </header>

      {groups.length > 0 ? (
        <div
          role="note"
          className="mt-8 flex gap-3 rounded-xl border border-brand-line bg-brand-soft/40 px-4 py-3 text-sm leading-6 text-muted"
        >
          <Info className="mt-0.5 size-4 shrink-0 text-brand-strong" aria-hidden="true" />
          <p>
            The documentation is being rewritten for 1.0. Some pages below still describe 0.x behavior; when in doubt,{" "}
            <code className="rounded bg-surface-2 px-1 font-mono text-[13px]">chaos-kitten --help</code> is authoritative.
          </p>
        </div>
      ) : null}

      {groups.length === 0 ? (
        <p className="mt-10 text-muted">
          No documentation pages were found at build time. Browse the{" "}
          <a href={`${LINKS.repo}/tree/main/docs`} rel="noopener noreferrer" className="font-medium text-brand-strong underline underline-offset-4">
            docs folder on GitHub
          </a>{" "}
          instead.
        </p>
      ) : (
        groups.map(([section, docs]) => (
          <section key={section || "root"} className="mt-10" aria-labelledby={`group-${section || "root"}`}>
            <h2 id={`group-${section || "root"}`} className="text-sm font-semibold tracking-wide text-subtle uppercase">
              {section ? prettify(section) : "Guides"}
            </h2>
            <ul className="mt-4 grid gap-3 sm:grid-cols-2">
              {docs.map((doc) => (
                <li key={doc.href}>
                  <Link href={doc.href} className="group card flex h-full flex-col gap-2 p-5 transition-colors hover:border-brand/50">
                    <span className="flex items-start gap-2 font-medium text-fg group-hover:text-brand-strong">
                      <BookOpen className="mt-1 size-4 shrink-0 text-brand" aria-hidden="true" />
                      {doc.title}
                    </span>
                    {doc.description ? <span className="line-clamp-3 text-sm leading-6 text-muted">{doc.description}</span> : null}
                    <span className="mt-auto flex items-center gap-1 pt-1 text-sm font-medium text-brand-strong">
                      Read <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))
      )}
    </DocsShell>
  );
}
