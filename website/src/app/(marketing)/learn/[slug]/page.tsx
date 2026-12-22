import { ArrowRight, ChevronRight } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { ButtonLink, ExternalButton } from "@/components/button";
import { DocsToc } from "@/components/docs/docs-toc";
import { GitHubIcon } from "@/components/icons";
import { Kitten } from "@/components/kitten";
import { getGuide, getGuides } from "@/lib/learn";
import { renderMarkdown } from "@/lib/markdown";
import { pageMetadata } from "@/lib/metadata";
import { DOCS, editUrl, LINKS } from "@/lib/site";
import { breadcrumbs, JsonLd, techArticle } from "@/lib/structured-data";

type Params = { slug: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return getGuides().map(({ slug }) => ({ slug }));
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const guide = getGuide((await params).slug);
  if (!guide) return {};
  return pageMetadata({
    title: guide.title,
    description: guide.description,
    path: guide.href,
    type: "article",
    absoluteTitle: true,
    image: { url: guide.image, alt: `${guide.heading}. A Chaos Kitten guide.` },
  });
}

const formatDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

export default async function GuidePage({ params }: { params: Promise<Params> }) {
  const guide = getGuide((await params).slug);
  if (!guide) notFound();
  const { content, toc } = await renderMarkdown(guide.body, { repoPath: guide.repoPath, stripTitle: true });
  const others = getGuides().filter(({ slug }) => slug !== guide.slug);

  return (
    <div className="container-page grid gap-x-14 pt-10 pb-20 lg:pt-14 xl:grid-cols-[minmax(0,1fr)_14rem]">
      <JsonLd
        graph={[
          techArticle({ headline: guide.heading, description: guide.description, href: guide.href, image: guide.image, updated: guide.updated }),
          breadcrumbs([{ name: "Home", href: "/" }, { name: "Learn", href: "/learn/" }, { name: guide.nav }]),
        ]}
      />
      <article className="mx-auto w-full max-w-3xl min-w-0 xl:mx-0">
        <header className="mb-8 border-b border-line pb-7">
          <nav aria-label="Breadcrumb">
            <ol className="flex flex-wrap items-center gap-1 text-sm text-subtle">
              <li>
                <Link href="/learn/" className="hover:text-fg">
                  Learn
                </Link>
              </li>
              <li className="flex items-center gap-1">
                <ChevronRight className="size-3.5" aria-hidden="true" />
                <span>{guide.nav}</span>
              </li>
            </ol>
          </nav>
          <h1 className="mt-3 text-3xl font-semibold tracking-tight text-balance text-fg sm:text-[2.75rem] sm:leading-[1.08]">{guide.heading}</h1>
          <p className="mt-4 text-sm text-subtle">
            Updated <time dateTime={guide.updated}>{formatDate(guide.updated)}</time> ·{" "}
            <a href={editUrl(guide.repoPath)} rel="noopener noreferrer" className="underline-offset-4 hover:text-fg hover:underline">
              Suggest a correction
            </a>
          </p>
        </header>
        <div className="prose-ck">{content}</div>

        <aside aria-labelledby="try-title" className="card mt-14 flex flex-col gap-6 p-6 sm:flex-row sm:items-center sm:p-8">
          <Kitten className="w-32 shrink-0" />
          <div>
            <h2 id="try-title" className="text-xl font-semibold tracking-tight text-fg">
              Try it on a practice app first
            </h2>
            <p className="mt-2 text-[15px] leading-6 text-muted">
              Chaos Kitten is free, open source and runs on your own computer. Use it only on systems you own or have permission to test.
            </p>
            <div className="mt-5 flex flex-wrap gap-3">
              <ButtonLink href={DOCS.quickstart}>
                Get started <ArrowRight className="size-4" aria-hidden="true" />
              </ButtonLink>
              <ExternalButton href={LINKS.repo} variant="secondary">
                <GitHubIcon className="size-4" /> View on GitHub
              </ExternalButton>
            </div>
          </div>
        </aside>

        <nav aria-labelledby="more-title" className="mt-14">
          <h2 id="more-title" className="text-lg font-semibold text-fg">
            More guides
          </h2>
          <ul className="mt-4 grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2">
            {others.map(({ href, nav }) => (
              <li key={href}>
                <Link href={href} className="font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
                  {nav}
                </Link>
              </li>
            ))}
          </ul>
        </nav>
      </article>
      {toc.length >= 2 ? (
        <aside className="hidden xl:block">
          <div className="sticky top-28 max-h-[calc(100dvh-7.5rem)] overflow-y-auto pb-8">
            <DocsToc items={toc} />
          </div>
        </aside>
      ) : null}
    </div>
  );
}
