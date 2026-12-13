import { House } from "lucide-react";

import { LogoMark } from "../components/layout/Logo";
import { ButtonLink } from "../components/ui/Button";
import { useDocumentTitle } from "../hooks/useDocumentTitle";

export function NotFoundPage() {
  useDocumentTitle("Page not found");
  return (
    <div className="grid place-items-center py-20 text-center">
      <LogoMark size={96} className="mb-5 opacity-90" />
      <p className="font-mono text-sm text-brand-strong">404</p>
      <h1 className="mt-1 text-2xl font-semibold tracking-tight">This page fell behind the couch</h1>
      <p className="mt-2 max-w-md text-sm text-muted">The kitten batted it somewhere we can’t reach. Let’s get you back to familiar territory.</p>
      <ButtonLink to="/" variant="primary" className="mt-6" icon={<House className="size-4" aria-hidden />}>
        Back to overview
      </ButtonLink>
    </div>
  );
}
