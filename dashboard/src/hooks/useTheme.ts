import { useCallback, useEffect, useState } from "react";

import { readStorage, writeStorage } from "../lib/storage";

export type Theme = "dark" | "light";
const KEY = "chaos-kitten.theme";

function current(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  root.classList.toggle("dark", theme === "dark");
  root.style.colorScheme = theme;
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", theme === "dark" ? "#0c0a12" : "#f7f6fb");
}

/** Dark-first theme with a persisted light-mode toggle. */
export function useTheme(): { theme: Theme; toggle: () => void; setTheme: (t: Theme) => void } {
  const [theme, setThemeState] = useState<Theme>(() => {
    const stored = readStorage(KEY);
    return stored === "light" || stored === "dark" ? stored : current();
  });
  useEffect(() => {
    applyTheme(theme);
  }, [theme]);
  const setTheme = useCallback((t: Theme) => {
    writeStorage(KEY, t);
    setThemeState(t);
  }, []);
  const toggle = useCallback(() => {
    setTheme(current() === "dark" ? "light" : "dark");
  }, [setTheme]);
  return { theme, toggle, setTheme };
}
