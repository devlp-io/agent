"use client";

import * as React from "react";

import {
  Camera,
  Cpu,
  Download,
  Globe,
  Loader2,
  Play,
  RefreshCw,
  Square,
  Terminal,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { type MobileLiveDevice, mobileApi } from "@/lib/mobile-api";

export default function MobileDevicesPage() {
  const [adbInstalled, setAdbInstalled] = React.useState(false);
  const [devices, setDevices] = React.useState<MobileLiveDevice[]>([]);
  const [selected, setSelected] = React.useState("");
  const [packages, setPackages] = React.useState<string[]>([]);
  const [pkgInput, setPkgInput] = React.useState("");
  const [proxyHost, setProxyHost] = React.useState("10.0.2.2");
  const [proxyPort, setProxyPort] = React.useState("8788");
  const [logcat, setLogcat] = React.useState("");
  const [fridaPs, setFridaPs] = React.useState("");
  const [screenshot, setScreenshot] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [busyAction, setBusyAction] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await mobileApi.listDevices();
      setAdbInstalled(res.adb_installed);
      const list = res.live_devices ?? [];
      setDevices(list);
      if (list.length > 0 && !selected) {
        setSelected(list[0].serial);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to query ADB devices");
    } finally {
      setLoading(false);
    }
  }, [selected]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function runAction(action: string, extra: Record<string, unknown> = {}) {
    if (!selected) {
      toast.error("Select a connected ADB device first");
      return;
    }
    setBusyAction(action);
    try {
      const r = await mobileApi.deviceAction(selected, { action, package_name: pkgInput.trim(), ...extra });
      if (action === "packages") {
        setPackages((r.packages as string[]) ?? []);
      } else if (action === "logcat") {
        setLogcat(String(r.logcat ?? ""));
      } else if (action === "frida-ps") {
        setFridaPs(String(r.output ?? ""));
      } else if (action === "screenshot") {
        setScreenshot(String(r.png_base64 ?? ""));
      } else {
        toast.success(`${action} executed on ${selected}`);
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : `${action} failed`);
    } finally {
      setBusyAction("");
    }
  }

  async function pullToWorkspace(pkg: string) {
    if (!selected || !pkg) return;
    setBusyAction("pull");
    try {
      const res = await mobileApi.importFromDevice(selected, pkg);
      toast.success(`Pulled & analyzed ${res.application.package_name} (Version #${res.version.id})`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "ADB pull failed");
    } finally {
      setBusyAction("");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-bold tracking-tight">Emulators &amp; Physical Devices</h1>
            <Badge variant="outline" className="border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400">
              BETA
            </Badge>
          </div>
          <p className="text-muted-foreground mt-1 text-sm">
            Discover Android emulators and USB/Wi-Fi devices via ADB, manage rooted vs non-rooted testing profiles, capture screenshots, configure interception proxy, and run Frida inspection.
          </p>
        </div>

        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
          Scan ADB Devices
        </Button>
      </div>

      {!adbInstalled && !loading && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs">
          <strong>ADB is not installed on the backend host PATH.</strong> Install `adb` from{" "}
          <a href="/system/tools" className="font-medium underline">Platform Tools</a> (Category: Android / Mobile) or connect an Android emulator/ADB bridge to unlock device control.
        </div>
      )}

      {/* Connected Devices */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {devices.length === 0 ? (
          <Card className="md:col-span-2 lg:col-span-3">
            <CardContent className="py-8 text-center text-xs text-muted-foreground">
              No online ADB devices detected. Connect an Android Studio Emulator, Genymotion, or physical device via `adb connect` and click Scan ADB Devices.
            </CardContent>
          </Card>
        ) : (
          devices.map((d) => (
            <Card
              key={d.serial}
              className={`cursor-pointer transition-colors ${selected === d.serial ? "border-primary ring-1 ring-primary" : ""}`}
              onClick={() => setSelected(d.serial)}
            >
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2 font-mono text-sm">
                    <Cpu className="size-4" /> {d.serial}
                  </CardTitle>
                  <Badge variant={d.state === "device" ? "default" : "secondary"}>{d.state}</Badge>
                </div>
                <CardDescription className="text-xs">
                  {d.model || "Android Device"} · Android {d.android_version || "?"} ({d.abi || "?"})
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-1.5 text-xs">
                <Badge variant={d.is_rooted ? "destructive" : "outline"}>
                  {d.is_rooted ? "Rooted Environment" : "Non-Rooted Profile"}
                </Badge>
                <Badge variant={d.frida_available ? "default" : "outline"}>
                  {d.frida_available ? "Frida Ready" : "Frida Absent"}
                </Badge>
              </CardContent>
            </Card>
          ))
        )}
      </div>

      {/* Controls for Selected Device */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Application &amp; Runtime Controls ({selected || "none"})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1">
              <Label className="text-xs">Target Package Name</Label>
              <div className="flex gap-2">
                <Input value={pkgInput} onChange={(e) => setPkgInput(e.target.value)} placeholder="com.example.app" className="font-mono text-xs" />
                <Button size="sm" variant="secondary" onClick={() => void runAction("launch")} disabled={!selected || !pkgInput.trim() || !!busyAction}>
                  <Play className="mr-1 size-3.5" /> Launch
                </Button>
                <Button size="sm" variant="outline" onClick={() => void runAction("stop")} disabled={!selected || !pkgInput.trim() || !!busyAction}>
                  <Square className="mr-1 size-3.5" /> Stop
                </Button>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button size="xs" variant="outline" onClick={() => void runAction("packages")} disabled={!selected || !!busyAction}>
                List Installed 3rd-Party Apps
              </Button>
              <Button size="xs" variant="outline" onClick={() => void runAction("logcat")} disabled={!selected || !!busyAction}>
                <Terminal className="mr-1 size-3" /> Capture Logcat
              </Button>
              <Button size="xs" variant="outline" onClick={() => void runAction("frida-ps")} disabled={!selected || !!busyAction}>
                Frida Processes
              </Button>
              <Button size="xs" variant="outline" onClick={() => void runAction("screenshot")} disabled={!selected || !!busyAction}>
                {busyAction === "screenshot" ? <Loader2 className="mr-1 size-3 animate-spin" /> : <Camera className="mr-1 size-3" />}
                Screenshot
              </Button>
            </div>

            {packages.length > 0 && (
              <div className="max-h-48 space-y-1 overflow-auto rounded border p-2 text-xs">
                {packages.map((p) => (
                  <div key={p} className="flex items-center justify-between rounded px-2 py-1 hover:bg-muted">
                    <button type="button" onClick={() => setPkgInput(p)} className="font-mono hover:underline">
                      {p}
                    </button>
                    <Button size="xs" variant="ghost" onClick={() => void pullToWorkspace(p)} disabled={busyAction === "pull"}>
                      <Download className="mr-1 size-3" /> Pull APK
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Globe className="size-4" /> Mobile Interception Proxy Setup
            </CardTitle>
            <CardDescription className="text-xs">
              Point test device HTTP traffic to SOM-SCAN proxy (`127.0.0.1:8788`) or emulator gateway (`10.0.2.2:8788`).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label className="text-xs">Proxy Host</Label>
                <Input value={proxyHost} onChange={(e) => setProxyHost(e.target.value)} className="h-8 font-mono text-xs" />
              </div>
              <div>
                <Label className="text-xs">Proxy Port</Label>
                <Input value={proxyPort} onChange={(e) => setProxyPort(e.target.value)} className="h-8 font-mono text-xs" />
              </div>
            </div>
            <div className="flex gap-2">
              <Button size="sm" onClick={() => void runAction("proxy", { proxy_host: proxyHost, proxy_port: Number(proxyPort) })} disabled={!selected}>
                Apply Device Proxy
              </Button>
              <Button size="sm" variant="outline" onClick={() => void runAction("proxy", { proxy_host: "", proxy_port: 0 })} disabled={!selected}>
                Clear Proxy
              </Button>
            </div>

            {screenshot && (
              <div className="pt-2">
                <p className="mb-1 text-xs font-medium">Latest Device Screenshot</p>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src={`data:image/png;base64,${screenshot}`} alt="Device screenshot" className="max-h-72 rounded border" />
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {(logcat || fridaPs) && (
        <div className="grid gap-4 lg:grid-cols-2">
          {logcat && (
            <Card>
              <CardHeader><CardTitle className="text-sm">ADB Logcat Snapshot</CardTitle></CardHeader>
              <CardContent><pre className="max-h-72 overflow-auto font-mono text-[11px]">{logcat}</pre></CardContent>
            </Card>
          )}
          {fridaPs && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Frida Running Processes</CardTitle></CardHeader>
              <CardContent><pre className="max-h-72 overflow-auto font-mono text-[11px]">{fridaPs}</pre></CardContent>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
