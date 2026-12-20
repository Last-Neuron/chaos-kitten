import { useSyncExternalStore } from "react";

import { readStorage, writeStorage } from "../lib/storage";

export type Theme = "dark" | "light";
const KEY = "chaos-kitten.theme";
const listeners = new Set<() => void>();

function current(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", theme === "dark" ? "#0c0a12" : "#f7f6fb");
}

/** Persist + apply; every `useTheme()` consumer re-renders. */
export function setTheme(theme: Theme): void {
  writeStorage(KEY, theme);
  applyTheme(theme);
  for (const l of listeners) l();
}

/** The theme stored by `public/theme-init.js` (applied before first paint). */
export function storedTheme(): Theme | null {
  const stored = readStorage(KEY);
  return stored === "light" || stored === "dark" ? stored : null;
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Dark-first theme with a persisted light-mode toggle (shared by all callers). */
export function useTheme(): { theme: Theme; toggle: () => void; setTheme: (t: Theme) => void } {
  const theme = useSyncExternalStore(subscribe, current, (): Theme => "dark");
  return {
    theme,
    toggle: () => {
      setTheme(current() === "dark" ? "light" : "dark");
    },
    setTheme,
  };
}
