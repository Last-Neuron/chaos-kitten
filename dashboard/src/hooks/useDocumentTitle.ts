import { useEffect } from "react";

/** `"<page> · Chaos Kitten"` in the browser tab (announced by screen readers on navigation). */
export function useDocumentTitle(title: string | null): void {
  useEffect(() => {
    document.title = title ? `${title} · Chaos Kitten` : "Chaos Kitten";
  }, [title]);
}
