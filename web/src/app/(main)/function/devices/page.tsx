"use client";

import * as React from "react";

import { Copy, Laptop, Plus, RefreshCw, Trash2 } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { AndroidDeviceWorkspace } from "@/components/android-device-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { type CLIDevice, platformApi } from "@/lib/platform-api";

export default function DevicesPage() {
  const [devices, setDevices] = React.useState<CLIDevice[]>([]);
  const [connectCmd, setConnectCmd] = React.useState("");
  const [expiresAt, setExpiresAt] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [generating, setGenerating] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await platformApi.devices();
      setDevices(res.devices ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load devices");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleConnectCLI() {
    setGenerating(true);
    setError("");
    setCopied(false);
    try {
      const res = await platformApi.createConnectToken();
      setConnectCmd(res.command);
      setExpiresAt(res.expires_at);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to generate connection token");
    } finally {
      setGenerating(false);
    }
  }

  async function handleRevoke(id: number) {
    setError("");
    try {
      await platformApi.revokeDevice(id);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to revoke device");
    }
  }

  function handleCopy() {
    if (!connectCmd) return;
    void navigator.clipboard.writeText(connectCmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <Tabs defaultValue="emulator" className="flex flex-col gap-4">
        <TabsList className="w-fit">
          <TabsTrigger value="emulator">Virtual Emulator</TabsTrigger>
          <TabsTrigger value="device">Physical Device (Optional)</TabsTrigger>
        </TabsList>
        <TabsContent value="emulator" className="mt-0">
          <AndroidDeviceWorkspace mode="emulator" />
        </TabsContent>
        <TabsContent value="device" className="mt-0">
          <AndroidDeviceWorkspace mode="device" />
        </TabsContent>
      </Tabs>
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Connected Devices</h1>
          <p className="text-sm text-muted-foreground">
            Link your local SOM-SCAN CLI installations using single-use, short-lived connection tokens.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className="mr-2 size-4" />
            Refresh
          </Button>
          <Button size="sm" onClick={() => void handleConnectCLI()} disabled={generating}>
            <Plus className="mr-2 size-4" />
            {generating ? "Generating..." : "Connect CLI"}
          </Button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">{error}</div>}

      {connectCmd && (
        <Card className="border-primary/30 bg-primary/5">
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Run this command in your terminal</CardTitle>
            <CardDescription>
              Single-use token expires at {new Date(expiresAt).toLocaleTimeString()}. Never share this command publicly.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-3">
            <code className="flex-1 overflow-x-auto rounded-md bg-background px-3 py-2 font-mono text-xs">{connectCmd}</code>
            <Button size="sm" variant="secondary" onClick={handleCopy}>
              <Copy className="mr-2 size-4" />
              {copied ? "Copied" : "Copy"}
            </Button>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Laptop className="size-4" />
            Your CLI Devices
          </CardTitle>
          <CardDescription>Revoking a device immediately invalidates its session token.</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Device</TableHead>
                <TableHead>Device ID</TableHead>
                <TableHead>Platform</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Last Seen</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {devices.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground">
                    No CLI devices connected yet. Click &quot;Connect CLI&quot; to link a terminal.
                  </TableCell>
                </TableRow>
              ) : (
                devices.map((d) => (
                  <TableRow key={d.id}>
                    <TableCell className="font-medium">{d.device_name || "SOM-SCAN CLI"}</TableCell>
                    <TableCell className="font-mono text-xs">{d.device_id}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {d.os}/{d.arch}
                    </TableCell>
                    <TableCell>
                      <Badge variant={d.status === "active" ? "default" : "secondary"}>{d.status}</Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{new Date(d.last_seen_at).toLocaleString()}</TableCell>
                    <TableCell className="text-right">
                      {d.status === "active" && (
                        <Button size="sm" variant="ghost" className="text-destructive" onClick={() => void handleRevoke(d.id)}>
                          <Trash2 className="mr-1 size-4" />
                          Revoke
                        </Button>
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

