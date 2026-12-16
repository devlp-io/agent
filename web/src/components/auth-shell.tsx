import type { ReactNode } from "react";

import Link from "next/link";

import { ThemeToggle } from "@/components/theme-toggle";

/** Page frame shared by the sign-in and first-time setup screens. */
export function AuthShell({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col bg-white text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      <header className="border-b border-zinc-200 dark:border-zinc-800">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link href="/" className="flex items-center gap-2">
            <img src="/somscan-logo.svg" alt="" className="size-6" />
            <span className="font-semibold tracking-tight">SOMSCAN</span>
          </Link>
          <ThemeToggle />
        </div>
      </header>
      <main className="flex flex-1 justify-center px-4 py-12 sm:py-20">
        <div className="w-full max-w-sm">{children}</div>
      </main>
    </div>
  );
}
