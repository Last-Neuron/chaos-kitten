import { ArrowRight } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { PageHeader } from "@/components/page-header";
import { getGuides } from "@/lib/learn";
import { pageMetadata } from "@/lib/metadata";
import { breadcrumbs, JsonLd } from "@/lib/structured-data";

export const metadata: Metadata = pageMetadata({
  title: "AI Agent and API Security Guides in Plain Words",
  absoluteTitle: true,
  description:
    "Short, calm guides to AI agent security: MCP servers, prompt injection, BOLA and API testing. What the risk is, how to test for it and how to fix it.",
  path: "/learn/",
});

export default function LearnPage() {
  return (
    <>
      <JsonLd graph={[breadcrumbs([{ name: "Home", href: "/" }, { name: "Learn" }])]} />
      <PageHeader
        eyebrow="Learn"
        title="Security for the age of AI agents, in plain words"
        lede="What the risk is, how to test for it, and how to fix it. Each guide also says what a scanner cannot do."
      />
      <section aria-label="Guides" className="container-page py-14 sm:py-16">
        <ul className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {getGuides().map((guide) => (
            <li key={guide.slug} className="card transition-colors hover:border-line-strong">
              <Link href={guide.href} className="group flex h-full flex-col rounded-[inherit] p-6">
                <h2 className="text-xl font-semibold tracking-tight text-balance text-fg">{guide.heading}</h2>
                <p className="mt-2 flex-1 text-[15px] leading-6 text-muted">{guide.description}</p>
                <span className="mt-5 inline-flex items-center gap-1.5 text-[15px] font-semibold text-fg">
                  Read the guide
                  <ArrowRight className="size-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
