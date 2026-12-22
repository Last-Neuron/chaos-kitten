import { ArrowRight } from "lucide-react";
import Link from "next/link";

import { getGuides } from "@/lib/learn";

import { Section } from "../section";

export function Guides() {
  return (
    <Section
      id="learn"
      eyebrow="Learn"
      title="Worried about AI agents? Start here."
      lede="Attackers now use AI agents to work faster, but they mostly look for the same weak spots. These guides explain them in plain words, with a check you can run for each."
    >
      <ul className="mt-12 grid grid-cols-1 gap-x-10 border-t border-line md:grid-cols-2">
        {getGuides().map(({ href, nav }) => (
          <li key={href} className="border-b border-line">
            <Link href={href} className="group flex items-center justify-between gap-4 py-4 text-lg font-medium text-fg">
              {nav}
              <ArrowRight className="size-4 shrink-0 text-subtle transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
          </li>
        ))}
      </ul>
    </Section>
  );
}
