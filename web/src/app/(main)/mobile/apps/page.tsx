"use client";

import * as React from "react";
import Link from "next/link";

import { Cpu, Loader2, Package, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  type MobileApplication,
  type MobileAppVersion,
  type MobileLiveDevice,
  mobileApi,
} from "@/lib/mobile-api";

export default function MobileAppsPage() {
  const [apps, setApps] = React.useState<MobileApplication[]>([]);
  const [versions, setVersions] = React.useState<MobileAppVersion[]>([]);
  const [devices, setDevices] = React.useState<MobileLiveDevice[]>([]);
  const [file, setFile] = React.useState<File | null>(null);
  const [appName, setAppName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [uploading, setUploading] = React.useState(false);

  const [selectedSerial, setSelectedSerial] = React.useState("");
  const [importPkg, setImportPkg] = React.useState("");
  const [importing, setImporting] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [list, dev] = await Promise.all([mobileApi.listApps(), mobileApi.listDevices()]);
      setApps(list.applications ?? []);
      setVersions(list.versions ?? []);
      const live = dev.live_devices ?? [];
      setDevices(live);
      if (live.length > 0 && !selectedSerial) {
        setSelectedSerial(live[0].serial);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load applications");
    }
  }, [selectedSerial]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!file || uploading) return;
    setUploading(true);
    try {
      const res = await mobileApi.uploadAPK(file, appName, description);
      toast.success(`Onboarded ${res.application.package_name} (version #${res.version.id})`);
      setFile(null);
      setAppName("");
      setDescription("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  async function handleDeviceImport(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedSerial || !importPkg.trim() || importing) return;
    setImporting(true);
    try {
      const res = await mobileApi.importFromDevice(selectedSerial, importPkg.trim());
      toast.success(`Pulled and analyzed ${res.application.package_name}`);
      setImportPkg("");
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "ADB import failed");
    } finally {
      setImporting(false);
    }
  }

  async function removeApp(id: number, pkg: string) {
    try {
      await mobileApi.deleteApp(id);
      toast.success(`Removed ${pkg}`);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-bold tracking-tight">Applications &amp; APKs</h1>
            <Badge variant="outline" className="border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400">
              BETA
            </Badge>
          </div>
          <p className="text-muted-foreground mt-1 text-sm">
            Upload `.apk`, split `.xapk`/`.apks`, `.aab`, or pull an installed package directly from a connected Android device/emulator. Original APKs are stored immutably.
          </p>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Upload Form */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Upload className="size-4" /> Upload APK / Bundle
            </CardTitle>
            <CardDescription>
              Extracts AXML Manifest, components, deep links, certificates, secrets, OWASP MASVS checks, and backend URLs automatically.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleUpload} className="space-y-3">
              <div className="space-y-1">
                <Label htmlFor="apk-file" className="text-xs">Package File (.apk, .xapk, .apks, .aab)</Label>
                <Input
                  id="apk-file"
                  type="file"
                  accept=".apk,.xapk,.apks,.aab"
                  onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label htmlFor="app-name" className="text-xs">App Name (optional)</Label>
                  <Input id="app-name" placeholder="Auto-detected if blank" value={appName} onChange={(e) => setAppName(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="app-desc" className="text-xs">Scope / Notes (optional)</Label>
                  <Input id="app-desc" placeholder="Authorized test target" value={description} onChange={(e) => setDescription(e.target.value)} />
                </div>
              </div>
              <Button type="submit" disabled={!file || uploading}>
                {uploading ? <Loader2 className="mr-1.5 size-4 animate-spin" /> : <Upload className="mr-1.5 size-4" />}
                {uploading ? "Analyzing APK..." : "Upload & Analyze"}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Import from ADB Device */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Cpu className="size-4" /> Import from Connected Device / Emulator
            </CardTitle>
            <CardDescription>
              Uses `adb shell pm path` and `adb pull` to acquire an authorized installed APK version.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleDeviceImport} className="space-y-3">
              <div className="space-y-1">
                <Label className="text-xs">Connected Device Serial</Label>
                <Input
                  placeholder={devices.length > 0 ? devices[0].serial : "e.g. emulator-5554 (no device connected)"}
                  value={selectedSerial}
                  onChange={(e) => setSelectedSerial(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Android Package Name</Label>
                <Input
                  placeholder="com.example.targetapp"
                  value={importPkg}
                  onChange={(e) => setImportPkg(e.target.value)}
                />
              </div>
              <div className="flex items-center gap-2">
                <Button type="submit" variant="secondary" disabled={!selectedSerial || !importPkg.trim() || importing}>
                  {importing ? <Loader2 className="mr-1.5 size-4 animate-spin" /> : <Package className="mr-1.5 size-4" />}
                  Pull &amp; Analyze via ADB
                </Button>
                <Link href="/mobile/devices" className="text-xs font-medium text-primary hover:underline">
                  Manage Devices →
                </Link>
              </div>
            </form>
          </CardContent>
        </Card>
      </div>

      {/* Applications & Versions List */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Onboarded Applications &amp; Immutable Versions</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {apps.length === 0 ? (
            <p className="py-6 text-center text-xs text-muted-foreground">No Android applications uploaded yet.</p>
          ) : (
            apps.map((app) => {
              const appVersions = versions.filter((v) => v.app_id === app.id);
              return (
                <div key={app.id} className="rounded-lg border p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-semibold">{app.app_name || app.package_name}</h3>
                        <Badge variant="outline" className="font-mono text-[11px]">{app.package_name}</Badge>
                        {typeof app.finding_count === "number" && (
                          <Badge variant={app.finding_count > 0 ? "destructive" : "secondary"}>
                            {app.finding_count} findings
                          </Badge>
                        )}
                      </div>
                      {app.description && <p className="text-muted-foreground mt-0.5 text-xs">{app.description}</p>}
                    </div>
                    <Button variant="ghost" size="icon-xs" onClick={() => void removeApp(app.id, app.package_name)} title="Delete Application">
                      <Trash2 className="size-3.5 text-destructive" />
                    </Button>
                  </div>

                  <div className="mt-3 space-y-2">
                    {appVersions.map((v) => (
                      <div key={v.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-muted/40 px-3 py-2 text-xs">
                        <div>
                          <span className="font-medium">Version {v.version_name} (code {v.version_code})</span>
                          <span className="text-muted-foreground ml-2 font-mono">
                            minSdk {v.min_sdk} / targetSdk {v.target_sdk} · {(v.file_size / (1024 * 1024)).toFixed(2)} MB · {v.sha256.slice(0, 12)}…
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge variant="outline">{v.status}</Badge>
                          <Button asChild size="xs">
                            <Link href={`/mobile/workspace?version=${v.id}`}>Open Workspace</Link>
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })
          )}
        </CardContent>
      </Card>
    </div>
  );
}
