"use client";

import * as React from "react";
import { useSearchParams } from "next/navigation";
import { MonitorIcon } from "lucide-react";

import { SidebarTrigger } from "@/components/ui/sidebar";
import { VulnerabilityMonitor } from "@/components/vulnerability-monitor";
import { t } from "@/i18n";

function MonitorPageInner() {
  const searchParams = useSearchParams();
  const findingId = searchParams.get("finding") ?? "";
  const taskId = searchParams.get("task") ?? "";

  return (
    <div className="flex flex-1 flex-col">
      <header className="sticky top-0 z-10 flex items-center gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <MonitorIcon className="size-4 text-muted-foreground" />
        <h1 className="text-sm font-semibold">{t("Monitor")}</h1>
      </header>
      <div className="flex-1 p-4 lg:p-6">
        <VulnerabilityMonitor taskId={taskId || undefined} initialFindingId={findingId || undefined} />
      </div>
    </div>
  );
}

export default function MonitorPage() {
  return (
    <React.Suspense fallback={null}>
      <MonitorPageInner />
    </React.Suspense>
  );
}
