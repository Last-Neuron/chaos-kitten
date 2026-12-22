import type { ReactNode } from "react";

type PageHeaderProps = {
  eyebrow: string;
  title: string;
  lede?: ReactNode;
  children?: ReactNode;
};

export function PageHeader({ eyebrow, title, lede, children }: PageHeaderProps) {
  return (
    <div className="border-b border-line">
      <div className="container-page py-16 sm:py-20">
        <p className="text-[17px] font-semibold text-subtle">{eyebrow}</p>
        <h1 className="mt-2 max-w-3xl text-4xl font-semibold tracking-[-0.03em] text-balance text-fg sm:text-[3.5rem] sm:leading-[1.04]">{title}</h1>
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
