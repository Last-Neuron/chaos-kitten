import { Moon, Sun } from "lucide-react";

import { useTheme } from "../../hooks/useTheme";
import { cn } from "../../lib/cn";
import { buttonClasses } from "../ui/styles";

export function ThemeToggle({ className }: { className?: string }) {
  const { theme, toggle } = useTheme();
  const next = theme === "dark" ? "light" : "dark";
  return (
    <button
      type="button"
      onClick={toggle}
      className={buttonClasses("ghost", "icon-sm", cn("text-muted hover:text-fg", className))}
      aria-label={`Switch to ${next} mode`}
      title={`Switch to ${next} mode`}
    >
      {theme === "dark" ? <Sun className="size-[18px]" aria-hidden /> : <Moon className="size-[18px]" aria-hidden />}
    </button>
  );
}
