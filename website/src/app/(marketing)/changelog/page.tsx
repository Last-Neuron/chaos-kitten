import fs from "node:fs";
import path from "node:path";

import { ArrowUpRight } from "lucide-react";
import type { Metadata } from "next";

import { ExternalButton } from "@/components/button";
import { PageHeader } from "@/components/page-header";
import { REPO_ROOT } from "@/lib/docs";
import { renderMarkdown } from "@/lib/markdown";
import { pageMetadata } from "@/lib/metadata";
import { LINKS } from "@/lib/site";

export const metadata: Metadata = pageMetadata({
  title: "Changelog",
  description: "Release notes for Chaos Kitten, the open-source API security scanner.",
  path: "/changelog/",
});

const CHANGELOG = path.join(REPO_ROOT, "CHANGELOG.md");

export default async function ChangelogPage() {
  const source = fs.existsSync(CHANGELOG) ? fs.readFileSync(CHANGELOG, "utf8") : null;
  const rendered = source ? await renderMarkdown(source, { repoPath: "CHANGELOG.md", stripTitle: true }) : null;

  return (
    <>
      <PageHeader eyebrow="Changelog" title="What's new" lede="Every release, with breaking changes called out. Generated from CHANGELOG.md in the repository.">
        <div className="mt-8 flex flex-wrap gap-3">
          <ExternalButton href={LINKS.releases} variant="secondary">
            GitHub releases <ArrowUpRight className="size-4" aria-hidden="true" />
          </ExternalButton>
        </div>
      </PageHeader>
      <div className="container-page py-14">
        <div className="mx-auto max-w-3xl">
          {rendered ? (
            <div className="prose-ck">{rendered.content}</div>
          ) : (
            <div className="card p-8 text-center">
              <p className="text-lg font-semibold text-fg">The changelog is published with each release</p>
              <p className="mt-2 text-muted">
                Until the first entry lands in CHANGELOG.md, release notes live on{" "}
                <a href={LINKS.releases} rel="noopener noreferrer" className="font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
                  GitHub Releases
                </a>
                .
              </p>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
