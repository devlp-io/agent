"use client";

import { Moon, Sun } from "lucide-react";

import { persistPreference } from "@/lib/preferences/preferences-storage";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

const OPTIONS = [
  { mode: "light", label: "Light theme", Icon: Sun },
  { mode: "dark", label: "Dark theme", Icon: Moon },
] as const;

export function ThemeToggle() {
  const resolved = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);

  return (
    <fieldset className="flex rounded-md border border-zinc-200 p-0.5 dark:border-zinc-800">
      <legend className="sr-only">Theme</legend>
      {OPTIONS.map(({ mode, label, Icon }) => (
        <button
          key={mode}
          type="button"
          aria-label={label}
          aria-pressed={resolved === mode}
          title={label}
          onClick={() => {
            setThemeMode(mode);
            void persistPreference("theme_mode", mode);
          }}
          className={`rounded p-1.5 transition-colors ${
            resolved === mode
              ? "bg-zinc-200 text-zinc-900 dark:bg-zinc-800 dark:text-white"
              : "text-zinc-500 hover:text-zinc-900 dark:hover:text-white"
          }`}
        >
          <Icon className="size-3.5" />
        </button>
      ))}
    </fieldset>
  );
}
