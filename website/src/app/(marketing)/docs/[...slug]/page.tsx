import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { DocArticle } from "@/components/docs/doc-article";
import { DocsShell } from "@/components/docs/docs-shell";
import {
  DOC_ALIASES,
  getAllDocs,
  getBreadcrumbs,
  getDocBySlug,
  getDocsIndex,
  getPrevNext,
  resolveAlias,
  SHOW_REWRITE_NOTICE,
} from "@/lib/docs";
import { renderMarkdown } from "@/lib/markdown";
import { pageMetadata } from "@/lib/metadata";
import { editUrl } from "@/lib/site";
import { breadcrumbs, JsonLd, techArticle } from "@/lib/structured-data";

type Params = { slug: string[] };

export const dynamicParams = false;

/** Every published doc, plus planned/legacy URLs (aliases) that do not exist yet. */
export function generateStaticParams(): Params[] {
  const params = getAllDocs()
    .filter((doc) => doc.slug.length > 0)
    .map((doc) => ({ slug: doc.slug }));
  for (const alias of Object.keys(DOC_ALIASES)) {
    if (!getDocBySlug(alias.split("/"))) params.push({ slug: alias.split("/") });
  }
  return params;
}

function aliasOf(slug: string[]) {
  const key = slug.map((part) => decodeURIComponent(part)).join("/");
  return key in DOC_ALIASES && !getDocBySlug(slug) ? key : null;
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const { slug } = await params;
  const doc = getDocBySlug(slug);
  if (doc) {
    return pageMetadata({ title: doc.title, description: doc.description || `${doc.title}: Chaos Kitten documentation.`, path: doc.href, type: "article" });
  }
  const alias = aliasOf(slug);
  const target = alias ? resolveAlias(alias) : null;
  return pageMetadata({
    title: "Page moved",
    description: "This documentation page has moved.",
    path: target?.href ?? "/docs/",
    noindex: true,
  });
}

export default async function DocPage({ params }: { params: Promise<Params> }) {
  const { slug } = await params;
  const doc = getDocBySlug(slug);
  const { nav } = getDocsIndex();

  if (!doc) {
    const alias = aliasOf(slug);
    if (!alias) notFound();
    // A planned URL whose page does not exist yet: point to the closest page.
    const target = resolveAlias(alias);
    const href = target?.href ?? "/docs/";
    return (
      <DocsShell nav={nav} current="">
        <meta httpEquiv="refresh" content={`0; url=${href}`} />
        <div className="py-10">
          <h1 className="text-3xl font-semibold tracking-tight">This page has moved</h1>
          <p className="mt-4 text-muted">
            Continue to{" "}
            <Link href={href} className="font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
              {target?.title ?? "the documentation"}
            </Link>
            .
          </p>
        </div>
      </DocsShell>
    );
  }

  const { content, toc } = await renderMarkdown(doc.body, { repoPath: doc.repoPath, stripTitle: true });
  const { prev, next } = getPrevNext(doc);

  return (
    <DocsShell nav={nav} current={doc.href} toc={toc}>
      <JsonLd
        graph={[
          techArticle({ headline: doc.title, description: doc.description, href: doc.href }),
          breadcrumbs([
            { name: "Home", href: "/" },
            { name: "Docs", href: "/docs/" },
            // Folders without a page of their own have no URL to give.
            ...getBreadcrumbs(doc).flatMap((crumb) => (crumb.href ? [{ name: crumb.title, href: crumb.href }] : [])),
            { name: doc.title },
          ]),
        ]}
      />
      <DocArticle
        title={doc.title}
        breadcrumbs={getBreadcrumbs(doc)}
        editHref={editUrl(doc.repoPath)}
        prev={prev ? { href: prev.href, title: prev.navTitle } : { href: "/docs/", title: "Overview" }}
        next={next ? { href: next.href, title: next.navTitle } : null}
        notice={SHOW_REWRITE_NOTICE}
      >
        {content}
      </DocArticle>
    </DocsShell>
  );
}
