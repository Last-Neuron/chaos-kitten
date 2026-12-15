import { ArrowLeft, ArrowRight } from "lucide-react";
import Link from "next/link";

type PagerLink = { href: string; title: string } | null;

export function DocsPager({ prev, next }: { prev: PagerLink; next: PagerLink }) {
  if (!prev && !next) return null;
  return (
    <nav aria-label="Previous and next pages" className="mt-12 grid grid-cols-1 gap-4 sm:grid-cols-2">
      {prev ? (
        <Link href={prev.href} className="group card flex flex-col gap-1 p-4 transition-colors hover:border-brand/50">
          <span className="flex items-center gap-1.5 text-xs text-subtle">
            <ArrowLeft className="size-3.5" aria-hidden="true" /> Previous
          </span>
          <span className="font-medium text-fg group-hover:text-brand-strong">{prev.title}</span>
        </Link>
      ) : (
        <span className="hidden sm:block" />
      )}
      {next ? (
        <Link href={next.href} className="group card flex flex-col items-end gap-1 p-4 text-right transition-colors hover:border-brand/50">
          <span className="flex items-center gap-1.5 text-xs text-subtle">
            Next <ArrowRight className="size-3.5" aria-hidden="true" />
          </span>
          <span className="font-medium text-fg group-hover:text-brand-strong">{next.title}</span>
        </Link>
      ) : null}
    </nav>
  );
}
