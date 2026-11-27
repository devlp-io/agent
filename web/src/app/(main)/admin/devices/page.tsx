"use client";

import * as React from "react";

import { KeyRound, Laptop, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { type CLIDevice, platformApi, type PlatformUser } from "@/lib/platform-api";

export default function AdminDevicesPage() {
  const currentUser = useCurrentUser();
  const [devices, setDevices] = React.useState<CLIDevice[]>([]);
  const [users, setUsers] = React.useState<PlatformUser[]>([]);
  const [targetUserID, setTargetUserID] = React.useState("");
  const [deviceName, setDeviceName] = React.useState("");
  const [generatedCmd, setGeneratedCmd] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [devRes, userRes] = await Promise.all([platformApi.adminDevices(), platformApi.adminUsers("")]);
      setDevices(devRes.devices ?? []);
      const uList = userRes.users ?? [];
      setUsers(uList);
      if (uList.length > 0) {
        setTargetUserID((prev) => prev || uList[0].id);
      }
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

  async function handleGenerateToken() {
    if (!targetUserID) return;
    setError("");
    setNotice("");
    try {
      const res = await platformApi.adminCreateUserConnectToken(targetUserID);
      setGeneratedCmd(res.command);
      setNotice(`Generated single-use CLI token for profile "${res.profile}".`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to generate token");
    }
  }

  async function handleAddDevice(e: React.FormEvent) {
    e.preventDefault();
    if (!targetUserID) return;
    setError("");
    setNotice("");
    try {
      const res = await platformApi.adminAddUserDevice(targetUserID, {
        device_name: deviceName.trim() || "shared-workstation",
      });
      setDeviceName("");
      setGeneratedCmd(`Device token for ${res.device.device_name}: ${res.device_token}`);
      setNotice(`Added device #${res.device.id} for user ${targetUserID}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to add device");
    }
  }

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

  async function handleRemove(id: number) {
    setError("");
    setNotice("");
    try {
      await platformApi.adminDeleteDevice(id);
      setNotice(`Removed device #${id}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to remove device");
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

  const userMap = new Map(users.map((u) => [u.id, u]));

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">CLI &amp; Device Management</h1>
          <p className="text-sm text-muted-foreground">
            Provision CLI tokens or devices for any user, monitor connected sessions, and revoke or remove devices.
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
          <CardTitle>Provision CLI Session for User</CardTitle>
          <CardDescription>
            Generate a single-use connection token or pre-register a device for any operator/admin account.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <form onSubmit={handleAddDevice} className="grid gap-3 md:grid-cols-4">
            <select
              className="h-9 rounded-md border bg-background px-3 text-sm"
              value={targetUserID}
              onChange={(e) => setTargetUserID(e.target.value)}
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username || u.email} ({u.role})
                </option>
              ))}
            </select>
            <Input
              placeholder="Device name (optional)"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
            />
            <Button type="button" onClick={() => void handleGenerateToken()}>
              <KeyRound className="mr-2 h-4 w-4" />
              Generate Connect Token
            </Button>
            <Button type="submit" variant="outline">
              <Laptop className="mr-2 h-4 w-4" />
              Add Device Directly
            </Button>
          </form>
          {generatedCmd && (
            <div className="rounded-md border bg-muted p-3 font-mono text-xs">{generatedCmd}</div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Connected CLI Sessions &amp; Devices ({devices.length})</CardTitle>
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
                <TableHead className="text-right">Actions</TableHead>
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
                devices.map((d) => {
                  const owner = userMap.get(d.user_id);
                  return (
                    <TableRow key={d.id}>
                      <TableCell className="font-mono text-xs">#{d.id}</TableCell>
                      <TableCell>
                        <div className="text-xs font-medium">{owner?.username || owner?.display_name || d.user_id}</div>
                        <div className="font-mono text-[11px] text-muted-foreground">{owner?.email || d.user_id}</div>
                      </TableCell>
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
                        <div className="flex justify-end gap-1">
                          {d.status === "active" && (
                            <Button size="sm" variant="outline" onClick={() => void handleRevoke(d.id)}>
                              Revoke
                            </Button>
                          )}
                          <Button size="sm" variant="destructive" onClick={() => void handleRemove(d.id)}>
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
