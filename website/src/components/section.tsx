import type { ReactNode } from "react";

type SectionProps = {
  id?: string;
  eyebrow: string;
  title: ReactNode;
  lede?: ReactNode;
  align?: "left" | "center";
  className?: string;
  children?: ReactNode;
};

/** A page section with a consistent heading block (eyebrow, h2, lede). */
export function Section({ id, eyebrow, title, lede, align = "left", className = "", children }: SectionProps) {
  const headingId = id ? `${id}-title` : undefined;
  return (
    <section id={id} aria-labelledby={headingId} className={`py-20 sm:py-24 ${className}`}>
      <div className="container-page">
        <div className={align === "center" ? "mx-auto max-w-2xl text-center" : "max-w-2xl"}>
          <p className="text-[17px] font-semibold text-subtle">{eyebrow}</p>
          <h2 id={headingId} className="mt-2 text-3xl font-semibold tracking-[-0.03em] text-balance text-fg sm:text-[3rem] sm:leading-[1.06]">
            {title}
          </h2>
          {lede ? <p className="mt-4 text-lg leading-8 text-pretty text-muted">{lede}</p> : null}
        </div>
        {children}
      </div>
    </section>
  );
}
