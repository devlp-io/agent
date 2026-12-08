"use client";

import type { ReactNode } from "react";
import { ShieldAlertIcon } from "lucide-react";

import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useCurrentUser } from "@/hooks/use-current-user";

export default function SystemAdminLayout({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  if (currentUser.role !== "admin") {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="text-destructive size-5" />
              Admin Access Required
            </CardTitle>
            <CardDescription>
              Platform &amp; Guardrails configuration (LLM, agents, MCP, skills, tools, and interception rules) is managed by administrators. Your workspace automatically uses the active platform LLM.
            </CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }
  return <>{children}</>;
}
