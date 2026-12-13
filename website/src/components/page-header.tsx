import type { ReactNode } from "react";

type PageHeaderProps = {
  eyebrow: string;
  title: string;
  lede?: ReactNode;
  children?: ReactNode;
};

export function PageHeader({ eyebrow, title, lede, children }: PageHeaderProps) {
  return (
    <div className="relative isolate overflow-hidden border-b border-line">
      <div className="hero-glow pointer-events-none absolute inset-0 -z-10 opacity-80" aria-hidden="true" />
      <div className="grid-bg pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
      <div className="container-page py-16 sm:py-20">
        <p className="eyebrow">{eyebrow}</p>
        <h1 className="mt-3 max-w-3xl text-4xl font-semibold tracking-tight text-balance text-fg sm:text-5xl">{title}</h1>
        {lede ? <p className="mt-5 max-w-2xl text-lg leading-8 text-pretty text-muted">{lede}</p> : null}
        {children}
      </div>
    </div>
  );
}

/** Narrow reading column for legal and policy pages. */
export function ProseContainer({ children }: { children: ReactNode }) {
  return (
    <div className="container-page py-14 sm:py-16">
      <div className="prose-ck mx-auto max-w-3xl">{children}</div>
    </div>
  );
}
