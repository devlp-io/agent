"use client";

import * as React from "react";

import Link from "next/link";
import { RefreshCw, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { platformApi } from "@/lib/platform-api";

export default function AdminTasksPage() {
  const currentUser = useCurrentUser();
  const [tasks, setTasks] = React.useState<
    Array<{ id: string; name?: string; description: string; status: string; owner_user_id?: string; created_at: string }>
  >([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.adminTasks();
      setTasks(data.tasks ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load platform tasks");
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

  async function handleCancel(id: string) {
    setError("");
    setNotice("");
    try {
      await platformApi.adminCancelTask(id);
      setNotice(`Paused/cancelled task ${id}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to cancel task");
    }
  }

  if (currentUser.role !== "admin") {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-destructive" />
              Admin Access Required
            </CardTitle>
            <CardDescription>Platform-wide task monitoring is restricted to administrators.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Platform Task Monitor</h1>
          <p className="text-sm text-muted-foreground">
            Inspect all assessment tasks across operators and cancel running tasks when authorized.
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
      {notice && (
        <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-300">
          {notice}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Tasks ({tasks.length})</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>Owner</TableHead>
                <TableHead>Name / Description</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {tasks.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground">
                    No tasks found.
                  </TableCell>
                </TableRow>
              ) : (
                tasks.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell className="font-mono text-xs">
                      <Link href={`/function/tasks/${t.id}`} className="underline">
                        {t.id}
                      </Link>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{t.owner_user_id || "system"}</TableCell>
                    <TableCell className="max-w-md truncate text-xs">{t.name || t.description}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{t.status}</Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {new Date(t.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      {t.status === "running" || t.status === "pending" ? (
                        <Button size="sm" variant="destructive" onClick={() => void handleCancel(t.id)}>
                          Cancel
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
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
