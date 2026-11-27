"use client";

import * as React from "react";

import { RefreshCw, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { type CLIDevice, platformApi } from "@/lib/platform-api";

export default function AdminDevicesPage() {
  const currentUser = useCurrentUser();
  const [devices, setDevices] = React.useState<CLIDevice[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.adminDevices();
      setDevices(data.devices ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load CLI devices");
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

  async function handleRevoke(id: number) {
    setError("");
    setNotice("");
    try {
      await platformApi.adminRevokeDevice(id);
      setNotice(`Revoked device #${id}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to revoke device");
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
            <CardDescription>Global CLI device management is restricted to administrators.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">CLI &amp; Device Management</h1>
          <p className="text-sm text-muted-foreground">
            Monitor connected remote SOM-SCAN CLI devices across all users and revoke compromised sessions.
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
          <CardTitle>Connected Devices ({devices.length})</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>ID</TableHead>
                <TableHead>User</TableHead>
                <TableHead>Device Name</TableHead>
                <TableHead>Platform</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Last Seen</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {devices.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center text-muted-foreground">
                    No CLI devices registered.
                  </TableCell>
                </TableRow>
              ) : (
                devices.map((d) => (
                  <TableRow key={d.id}>
                    <TableCell className="font-mono text-xs">#{d.id}</TableCell>
                    <TableCell className="font-mono text-xs">{d.user_id}</TableCell>
                    <TableCell className="font-medium">{d.device_name || d.device_id}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {d.os}/{d.arch}
                    </TableCell>
                    <TableCell>
                      <Badge variant={d.status === "active" ? "default" : "destructive"}>{d.status}</Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {new Date(d.last_seen_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-right">
                      {d.status === "active" ? (
                        <Button size="sm" variant="destructive" onClick={() => void handleRevoke(d.id)}>
                          Revoke
                        </Button>
                      ) : (
                        <span className="text-xs text-muted-foreground">Revoked</span>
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
