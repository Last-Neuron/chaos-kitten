import { ChevronRight, SquarePen } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";

import { DocsRewriteNotice } from "./docs-notice";
import { DocsPager } from "./docs-pager";

type DocArticleProps = {
  title: string;
  description?: string;
  breadcrumbs?: { title: string; href?: string }[];
  editHref?: string;
  prev?: { href: string; title: string } | null;
  next?: { href: string; title: string } | null;
  notice?: boolean;
  children: ReactNode;
};

export function DocArticle({ title, description, breadcrumbs = [], editHref, prev = null, next = null, notice = false, children }: DocArticleProps) {
  return (
    <article>
      <header className="mb-8 border-b border-line pb-7">
        <nav aria-label="Breadcrumb">
          <ol className="flex flex-wrap items-center gap-1 text-sm text-subtle">
            <li>
              <Link href="/docs/" className="hover:text-fg">
                Docs
              </Link>
            </li>
            {breadcrumbs.map((crumb) => (
              <li key={crumb.title} className="flex items-center gap-1">
                <ChevronRight className="size-3.5" aria-hidden="true" />
                {crumb.href ? (
                  <Link href={crumb.href} className="hover:text-fg">
                    {crumb.title}
                  </Link>
                ) : (
                  <span>{crumb.title}</span>
                )}
              </li>
            ))}
          </ol>
        </nav>
        <h1 className="mt-3 text-3xl font-semibold tracking-tight text-balance text-fg sm:text-4xl">{title}</h1>
        {description ? <p className="mt-3 text-lg leading-8 text-muted">{description}</p> : null}
        {notice ? <DocsRewriteNotice className="mt-6" /> : null}
      </header>
      <div className="prose-ck">{children}</div>
      {editHref ? (
        <div className="mt-12 flex border-t border-line pt-6">
          <a
            href={editHref}
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 text-sm font-medium text-muted transition-colors hover:text-brand-strong"
          >
            <SquarePen className="size-4" aria-hidden="true" />
            Edit this page on GitHub
          </a>
        </div>
      ) : null}
      <DocsPager prev={prev} next={next} />
    </article>
  );
}
