import type { TocItem } from "@/lib/markdown";

export function DocsToc({ items }: { items: TocItem[] }) {
  if (items.length < 2) return null;
  return (
    <nav aria-labelledby="toc-heading" className="text-sm">
      <p id="toc-heading" className="mb-3 text-xs font-semibold tracking-wide text-fg uppercase">
        On this page
      </p>
      <ul className="space-y-2 border-l border-line">
        {items.map((item) => (
          <li key={item.id}>
            <a
              href={`#${item.id}`}
              className={`-ml-px block border-l border-transparent leading-5 text-muted transition-colors hover:border-brand hover:text-fg ${
                item.depth === 3 ? "pl-6 text-[13px]" : "pl-3"
              }`}
            >
              {item.text}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
