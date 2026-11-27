"use client";

import * as React from "react";

import Link from "next/link";
import { RefreshCw, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { type AuditLog, formatUSD, platformApi } from "@/lib/platform-api";

export default function AdminOverviewPage() {
  const currentUser = useCurrentUser();
  const [summary, setSummary] = React.useState<{
    total_credits_sold_micros: number;
    total_user_charged_micros: number;
    total_provider_cost_micros: number;
    total_gross_margin_micros: number;
    total_user_balances_micros: number;
    pending_payments_count: number;
    failed_payments_count: number;
    active_users_count: number;
    active_cli_devices_count: number;
  } | null>(null);
  const [totalTasks, setTotalTasks] = React.useState(0);
  const [runningTasks, setRunningTasks] = React.useState(0);
  const [recentAudit, setRecentAudit] = React.useState<AuditLog[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.adminOverview();
      setSummary(data.summary);
      setTotalTasks(data.total_tasks);
      setRunningTasks(data.running_tasks);
      setRecentAudit(data.recent_audit ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load admin overview");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (currentUser.role === "admin") {
      void load();
    } else {
      setLoading(false);
    }
  }, [load, currentUser.role]);

  if (currentUser.role !== "admin") {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-destructive" />
              Admin Access Required
            </CardTitle>
            <CardDescription>
              Your account has operator permissions. Global platform administration is restricted to administrators.
            </CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Admin Console — Overview</h1>
          <p className="text-sm text-muted-foreground">
            Platform-wide telemetry, revenue, provider API costs, gross margin, and recent audit activity.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          {error}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Active Users</CardDescription>
            <CardTitle className="text-2xl">{summary?.active_users_count ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            <Link href="/admin/users" className="underline">
              Manage users
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Active CLI Devices</CardDescription>
            <CardTitle className="text-2xl">{summary?.active_cli_devices_count ?? 0}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            <Link href="/admin/devices" className="underline">
              Manage devices
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Running / Total Tasks</CardDescription>
            <CardTitle className="text-2xl">
              {runningTasks} / {totalTasks}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            <Link href="/admin/tasks" className="underline">
              Inspect tasks
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>User Credit Balances</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_user_balances_micros ?? 0)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Credits sold: {formatUSD(summary?.total_credits_sold_micros ?? 0)}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Total User Usage Billed</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_user_charged_micros ?? 0)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Billed at configured model multipliers (default 2.0x)
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Provider API Costs</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_provider_cost_micros ?? 0)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Actual upstream LLM provider spend
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Gross Margin</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_gross_margin_micros ?? 0)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            Pending payments: {summary?.pending_payments_count ?? 0} · Failed: {summary?.failed_payments_count ?? 0}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Recent Audit Activity</CardTitle>
            <CardDescription>Latest security and administrative events.</CardDescription>
          </div>
          <Button asChild variant="outline" size="sm">
            <Link href="/admin/audit">View all</Link>
          </Button>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Detail</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {recentAudit.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground">
                    No audit entries yet.
                  </TableCell>
                </TableRow>
              ) : (
                recentAudit.map((entry) => (
                  <TableRow key={entry.id}>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {new Date(entry.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{entry.actor_user_id}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{entry.action}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {entry.target_type}:{entry.target_id}
                    </TableCell>
                    <TableCell className="text-xs">{entry.detail}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
