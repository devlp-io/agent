"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  BugIcon,
  HomeIcon,
  Loader2Icon,
  PackageIcon,
  PlayIcon,
  RadioIcon,
  RefreshCwIcon,
  ShieldIcon,
  SmartphoneIcon,
  SquareIcon,
  TerminalIcon,
  Trash2Icon,
  UploadIcon,
  WifiIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { AndroidLiveBroadcast } from "@/components/android-live-broadcast";
import { api } from "@/lib/api";

type AndroidDevice = {
  serial: string;
  state: string;
  model?: string;
  android_version?: string;
  sdk?: string;
  abi?: string;
  screen_size?: string;
  rooted: boolean;
  frida_running: boolean;
  proxy_active: boolean;
  transport?: string;
};

export function AndroidDeviceWorkspace({
  taskId,
  apkFiles,
  mode = "device",
}: {
  taskId?: string;
  apkFiles?: string[];
  mode?: "emulator" | "device";
}) {
  const isEmuMode = mode === "emulator";
  const [devices, setDevices] = React.useState<AndroidDevice[]>([]);
  const [selectedSerial, setSelectedSerial] = React.useState("");
  const [adbAvailable, setAdbAvailable] = React.useState(true);
  const [fridaVersion, setFridaVersion] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  // Virtual Emulator state (when mode === "emulator")
  const [emuStatus, setEmuStatus] = React.useState<Awaited<ReturnType<typeof api.androidEmulatorStatus>> | null>(null);
  const [selectedProfileId, setSelectedProfileId] = React.useState<string>("");
  const [emuBusy, setEmuBusy] = React.useState(false);

  // Wireless ADB pairing & connection
  const [pairHostPort, setPairHostPort] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [connectHostPort, setConnectHostPort] = React.useState("");
  const [connecting, setConnecting] = React.useState(false);

  // Live screen & interaction
  const [liveScreen, setLiveScreen] = React.useState(false);
  const [screenTick, setScreenTick] = React.useState(() => Date.now());
  const [rightTab, setRightTab] = React.useState<"broadcast" | "tools">("broadcast");
  const [inputText, setInputText] = React.useState("");
  const imgRef = React.useRef<HTMLImageElement>(null);
  const dragStartRef = React.useRef<{ x: number; y: number; clientX: number; clientY: number } | null>(null);

  // Packages, APK install, Frida & Logcat
  const [packages, setPackages] = React.useState<string[]>([]);
  const [selectedPkg, setSelectedPkg] = React.useState("");
  const [apkPath, setApkPath] = React.useState(() => apkFiles?.[0] ?? "");
  const [installing, setInstalling] = React.useState(false);
  const [fridaScript, setFridaScript] = React.useState("ssl_bypass");
  const [customFrida, setCustomFrida] = React.useState("");
  const [fridaSpawn, setFridaSpawn] = React.useState(false);
  const [fridaRunning, setFridaRunning] = React.useState(false);
  const [consoleOut, setConsoleOut] = React.useState("");
  const [logcatOut, setLogcatOut] = React.useState("");
  const apkUploadRef = React.useRef<HTMLInputElement>(null);

  const loadDevices = React.useCallback(async () => {
    setLoading(true);
    try {
      const [r, emu] = await Promise.all([
        api.androidDevices(),
        isEmuMode ? api.androidEmulatorStatus().catch(() => null) : Promise.resolve(null),
      ]);
      setAdbAvailable(r.adb_available);
      setFridaVersion(r.frida_version ?? "");
      if (emu) {
        setEmuStatus(emu);
        const profs = emu.profiles ?? [];
        if (profs.length > 0) {
          setSelectedProfileId((cur) => {
            if (cur && profs.some((p) => p.id === cur)) return cur;
            const active = profs.find((p) => p.avd_name === emu.active_avd);
            const rec = profs.find((p) => p.recommended);
            const inst = profs.find((p) => p.installed);
            return active?.id ?? rec?.id ?? inst?.id ?? profs[0].id;
          });
        }
      }
      const all = r.devices ?? [];
      const filtered = isEmuMode
        ? all.filter((d) => d.serial.startsWith("emulator-"))
        : all.filter((d) => !d.serial.startsWith("emulator-"));
      setDevices(filtered);
      setSelectedSerial((cur) => {
        if (cur && filtered.some((d) => d.serial === cur && d.state === "device")) return cur;
        const firstReady = filtered.find((d) => d.state === "device") ?? filtered[0];
        return firstReady?.serial ?? "";
      });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [isEmuMode]);

  React.useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  React.useEffect(() => {
    if (!isEmuMode || (!emuStatus?.booting && !emuStatus?.setup_running)) return;
    const id = window.setInterval(() => {
      void loadDevices();
    }, 3000);
    return () => window.clearInterval(id);
  }, [isEmuMode, emuStatus?.booting, emuStatus?.setup_running, loadDevices]);

  const activeDevice = devices.find((d) => d.serial === selectedSerial);

  const loadPackages = React.useCallback(async () => {
    if (!activeDevice || activeDevice.state !== "device") return;
    try {
      const r = await api.androidPackages(activeDevice.serial);
      setPackages(r.packages ?? []);
      if (!selectedPkg && r.packages?.length) {
        setSelectedPkg(r.packages[0]);
      }
    } catch {
      // best-effort
    }
  }, [activeDevice, selectedPkg]);

  React.useEffect(() => {
    void loadPackages();
  }, [loadPackages]);

  const screenTimerRef = React.useRef<number | null>(null);
  const scheduleNextScreen = React.useCallback(() => {
    if (screenTimerRef.current) window.clearTimeout(screenTimerRef.current);
    if (!liveScreen || !activeDevice || activeDevice.state !== "device") return;
    const delayMs = isEmuMode ? 450 : 900;
    screenTimerRef.current = window.setTimeout(() => {
      setScreenTick(Date.now());
    }, delayMs);
  }, [liveScreen, activeDevice, isEmuMode]);

  React.useEffect(() => {
    if (!liveScreen || !activeDevice || activeDevice.state !== "device") {
      if (screenTimerRef.current) window.clearTimeout(screenTimerRef.current);
      return;
    }
    setScreenTick(Date.now());
    return () => {
      if (screenTimerRef.current) window.clearTimeout(screenTimerRef.current);
    };
  }, [liveScreen, activeDevice]);

  function parseScreenDims(size?: string): [number, number] {
    if (!size) return [1080, 2400];
    const m = /(\d+)\s*x\s*(\d+)/.exec(size);
    if (!m) return [1080, 2400];
    return [Number(m[1]) || 1080, Number(m[2]) || 2400];
  }

  function pointerToDeviceXY(clientX: number, clientY: number): [number, number] | null {
    if (!activeDevice || !imgRef.current) return null;
    const rect = imgRef.current.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const [fallbackW, fallbackH] = parseScreenDims(activeDevice.screen_size);
    const w = imgRef.current.naturalWidth || fallbackW;
    const h = imgRef.current.naturalHeight || fallbackH;
    const x = Math.max(0, Math.min(w, Math.round(((clientX - rect.left) / rect.width) * w)));
    const y = Math.max(0, Math.min(h, Math.round(((clientY - rect.top) / rect.height) * h)));
    return [x, y];
  }

  function handleScreenPointerDown(e: React.PointerEvent<HTMLImageElement>) {
    if (!activeDevice || activeDevice.state !== "device") return;
    e.preventDefault();
    const coords = pointerToDeviceXY(e.clientX, e.clientY);
    if (!coords) return;
    dragStartRef.current = { x: coords[0], y: coords[1], clientX: e.clientX, clientY: e.clientY };
  }

  async function handleScreenPointerUp(e: React.PointerEvent<HTMLImageElement>) {
    const start = dragStartRef.current;
    dragStartRef.current = null;
    if (!start || !activeDevice || activeDevice.state !== "device") return;
    const end = pointerToDeviceXY(e.clientX, e.clientY);
    if (!end) return;
    const dist = Math.hypot(e.clientX - start.clientX, e.clientY - start.clientY);
    try {
      if (dist >= 12) {
        await api.androidInput(activeDevice.serial, {
          action: "swipe",
          x: start.x,
          y: start.y,
          x2: end[0],
          y2: end[1],
          duration_ms: 280,
        });
      } else {
        await api.androidInput(activeDevice.serial, { action: "tap", x: start.x, y: start.y });
      }
      setTimeout(() => setScreenTick(Date.now()), 320);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function handlePair() {
    setConnecting(true);
    try {
      const r = await api.androidPair(pairHostPort, pairCode);
      toast.success(r.output || "Paired device");
      setPairCode("");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setConnecting(false);
    }
  }

  async function handleConnect() {
    setConnecting(true);
    try {
      const r = await api.androidConnect(connectHostPort);
      toast.success(r.output || "Connected");
      await loadDevices();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setConnecting(false);
    }
  }

  async function handleUploadAndInstall(files: FileList | null) {
    if (!files?.length || !activeDevice) return;
    setInstalling(true);
    try {
      const up = await api.chatUpload("staging", `dev-${Date.now()}`, Array.from(files));
      const target = up.attachments?.[0]?.abs ?? up.attachments?.[0]?.path;
      if (!target) throw new Error("Upload failed");
      setApkPath(target);
      const res = await api.androidInstall(activeDevice.serial, target);
      toast.success(res.output || "APK installed");
      await loadPackages();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setInstalling(false);
      if (apkUploadRef.current) apkUploadRef.current.value = "";
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <SmartphoneIcon className="size-4" />
              {isEmuMode ? "Virtual Android Emulator (KVM + ADB + Frida)" : "Physical Android Device (Optional · Wireless / USB)"}
            </CardTitle>
            <CardDescription>
              {isEmuMode
                ? "Fast, rooted local virtual Android for instant APK installation, UI interaction, Frida hooking, and MITM traffic capture."
                : "Optional physical phone connection via Wireless Debugging or USB for real-hardware testing alongside the Broadcast."}
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {isEmuMode && emuStatus && (
              <Badge variant={emuStatus.kvm_accessible ? "default" : "secondary"}>
                {emuStatus.kvm_accessible ? "KVM Fast" : emuStatus.kvm_available ? "KVM Restricted" : "Software"}
              </Badge>
            )}
            {fridaVersion && <Badge variant="secondary">Frida {fridaVersion}</Badge>}
            <Badge variant={adbAvailable ? "default" : "destructive"}>{adbAvailable ? "ADB Ready" : "ADB Missing"}</Badge>
            <Button variant="outline" size="sm" onClick={() => void loadDevices()} disabled={loading}>
              <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-4">
          {isEmuMode ? (
            (() => {
              const profs = emuStatus?.profiles ?? [];
              const selProf = profs.find((p) => p.id === selectedProfileId) ?? profs.find((p) => p.recommended) ?? profs[0];
              const host = emuStatus?.host_specs;
              return (
                <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge variant={emuStatus?.running ? "default" : emuStatus?.booting ? "secondary" : "outline"}>
                        {emuStatus?.running
                          ? `Running (${emuStatus.serial || "emulator-5554"})`
                          : emuStatus?.booting
                            ? "Booting Android..."
                            : emuStatus?.setup_running
                              ? "Installing Image..."
                              : "Stopped"}
                      </Badge>
                      {host && host.ram_total_mb > 0 && (
                        <span className="text-muted-foreground">
                          This PC: <span className="font-mono text-foreground">{(host.ram_total_mb / 1024).toFixed(1)} GB RAM · {host.cpu_cores} Cores</span>
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {selProf && !selProf.installed && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={emuBusy || !!emuStatus?.setup_running}
                          onClick={async () => {
                            setEmuBusy(true);
                            try {
                              const r = await api.androidEmulatorSetup(selProf.id);
                              toast.success(`${r.message} (${selProf.name})`);
                              await loadDevices();
                            } catch (e) {
                              toast.error((e as Error).message);
                            } finally {
                              setEmuBusy(false);
                            }
                          }}
                        >
                          {emuStatus?.setup_running ? <Loader2Icon className="size-3.5 animate-spin" /> : <PackageIcon className="size-3.5" />}
                          {emuStatus?.setup_running ? "Downloading..." : "Download & Setup"}
                        </Button>
                      )}
                      <Button
                        size="sm"
                        disabled={emuBusy || !!emuStatus?.setup_running || !!emuStatus?.running || !emuStatus?.emulator_installed || !selProf?.installed}
                        onClick={async () => {
                          setEmuBusy(true);
                          try {
                            const r = await api.androidEmulatorStart(selProf?.avd_name || selProf?.id);
                            toast.success(`Emulator starting on ${r.serial} — ready in ~15-30s`);
                            await loadDevices();
                          } catch (e) {
                            toast.error((e as Error).message);
                          } finally {
                            setEmuBusy(false);
                          }
                        }}
                      >
                        {emuStatus?.booting ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                        {emuStatus?.booting ? "Booting..." : "Start Emulator"}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={emuBusy || !emuStatus?.running}
                        onClick={async () => {
                          setEmuBusy(true);
                          try {
                            const r = await api.androidEmulatorStop();
                            toast.success(r.message);
                            await loadDevices();
                          } catch (e) {
                            toast.error((e as Error).message);
                          } finally {
                            setEmuBusy(false);
                          }
                        }}
                      >
                        <SquareIcon className="size-3.5" /> Stop
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={emuBusy || !!emuStatus?.setup_running || !emuStatus?.emulator_installed || !selProf?.installed}
                        onClick={async () => {
                          setEmuBusy(true);
                          try {
                            const r = await api.androidEmulatorWipe(selProf?.avd_name || selProf?.id);
                            toast.success(`Wiping & rebooting ${r.serial}`);
                            await loadDevices();
                          } catch (e) {
                            toast.error((e as Error).message);
                          } finally {
                            setEmuBusy(false);
                          }
                        }}
                      >
                        <Trash2Icon className="size-3.5" /> Wipe Data
                      </Button>
                    </div>
                  </div>

                  {/* Multi-Phone Tier Catalog (Low-End, Small, Medium, High + Google Play) */}
                  {profs.length > 0 && (
                    <div className="grid gap-2 md:grid-cols-2 lg:grid-cols-3">
                      {profs.map((p) => {
                        const selected = p.id === selProf?.id;
                        return (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => setSelectedProfileId(p.id)}
                            className={`flex flex-col gap-1.5 rounded-md border p-2.5 text-left transition-colors ${
                              selected ? "border-primary bg-primary/10" : "border-border/70 bg-background/40 hover:bg-muted/40"
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1">
                              <span className="text-xs font-semibold">{p.name}</span>
                              <div className="flex flex-wrap gap-1">
                                {p.recommended && (
                                  <Badge className="bg-emerald-600 px-1.5 py-0 text-[10px] text-white">Recommended</Badge>
                                )}
                                {p.installed && (
                                  <Badge variant="outline" className="px-1.5 py-0 text-[10px]">Ready</Badge>
                                )}
                              </div>
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                              <span className="font-mono">{p.width}×{p.height}</span>
                              <span>·</span>
                              <span className="font-mono">{p.ram_mb}MB</span>
                              <span>·</span>
                              <span>{p.cores}C</span>
                              {p.google_play && (
                                <Badge variant="secondary" className="px-1.5 py-0 text-[10px] text-sky-400">Play Store</Badge>
                              )}
                              {p.rooted && (
                                <Badge variant="secondary" className="px-1.5 py-0 text-[10px] text-amber-400">Rooted</Badge>
                              )}
                              {!p.compatible && (
                                <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">Heavy</Badge>
                              )}
                            </div>
                            <p className="text-[11px] text-muted-foreground">
                              {!p.compatible && p.compat_note ? p.compat_note : p.description}
                            </p>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {(emuStatus?.setup_running || emuStatus?.setup_log) && !emuStatus?.running && (
                    <pre className="max-h-36 overflow-auto rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                      {emuStatus.setup_log}
                    </pre>
                  )}
                  {emuStatus?.error && <p className="text-xs text-destructive">{emuStatus.error}</p>}
                </div>
              );
            })()
          ) : (
            <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 md:grid-cols-2">
              <div className="grid gap-2">
                <Label className="flex items-center gap-1.5 text-xs font-semibold">
                  <WifiIcon className="size-3.5" /> Step 1 (Android 11+ Wireless): Pair with Code
                </Label>
                <div className="flex gap-2">
                  <Input
                    placeholder="IP:PairPort (e.g. 192.168.1.42:37123)"
                    value={pairHostPort}
                    onChange={(e) => setPairHostPort(e.target.value)}
                    className="font-mono text-xs"
                  />
                  <Input
                    placeholder="6-digit code"
                    value={pairCode}
                    onChange={(e) => setPairCode(e.target.value)}
                    className="w-28 font-mono text-xs"
                  />
                  <Button size="sm" variant="outline" disabled={connecting || !pairHostPort || !pairCode} onClick={() => void handlePair()}>
                    Pair
                  </Button>
                </div>
                <p className="text-muted-foreground text-[11px]">
                  Phone Settings → Developer options → Wireless debugging → Pair device with pairing code.
                </p>
              </div>
              <div className="grid gap-2">
                <Label className="flex items-center gap-1.5 text-xs font-semibold">
                  <WifiIcon className="size-3.5" /> Step 2: Connect ADB Session
                </Label>
                <div className="flex gap-2">
                  <Input
                    placeholder="IP:Port (e.g. 192.168.1.42:41567)"
                    value={connectHostPort}
                    onChange={(e) => setConnectHostPort(e.target.value)}
                    className="font-mono text-xs"
                  />
                  <Button size="sm" disabled={connecting || !connectHostPort} onClick={() => void handleConnect()}>
                    Connect
                  </Button>
                </div>
                <p className="text-muted-foreground text-[11px]">
                  Use the main IP address & Port shown on the Wireless debugging screen (or USB if attached).
                </p>
              </div>
            </div>
          )}

          {/* Connected Devices Bar */}
          {devices.length === 0 ? (
            <div className="rounded-lg border border-dashed py-6 text-center text-sm text-muted-foreground">
              {isEmuMode
                ? "Emulator is not running yet. Click Start Emulator above to boot your fast virtual Android."
                : "No physical Android device connected. Pair/connect over Wireless Debugging above (optional) or use the Emulator tab."}
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Select value={selectedSerial} onValueChange={setSelectedSerial}>
                  <SelectTrigger className="w-64 font-mono text-xs">
                    <SelectValue placeholder="Select device" />
                  </SelectTrigger>
                  <SelectContent>
                    {devices.map((d) => (
                      <SelectItem key={d.serial} value={d.serial} className="font-mono text-xs">
                        {d.model || d.serial} ({d.serial}) · {d.state}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {activeDevice && (
                  <>
                    <Badge variant="outline">Android {activeDevice.android_version || "?"}</Badge>
                    <Badge variant="outline">{activeDevice.abi || "abi?"}</Badge>
                    <Badge variant={activeDevice.rooted ? "default" : "secondary"}>
                      {activeDevice.rooted ? "Rooted" : "Non-Root"}
                    </Badge>
                    <Badge variant={activeDevice.frida_running ? "default" : "secondary"}>
                      {activeDevice.frida_running ? "Frida Active" : "Frida Off"}
                    </Badge>
                    <Badge variant={activeDevice.proxy_active ? "default" : "secondary"}>
                      {activeDevice.proxy_active ? "Proxy :8788 On" : "Proxy Direct"}
                    </Badge>
                  </>
                )}
              </div>
              {activeDevice && activeDevice.state === "device" && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      try {
                        const r = await api.androidFridaSetup(activeDevice.serial);
                        toast.success(r.message);
                        await loadDevices();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    <ShieldIcon className="size-3.5" /> Setup Frida
                  </Button>
                  <Button
                    size="sm"
                    variant={activeDevice.proxy_active ? "default" : "outline"}
                    onClick={async () => {
                      try {
                        const r = await api.androidProxy(activeDevice.serial, !activeDevice.proxy_active);
                        toast.success(`Proxy: ${r.proxy}`);
                        await loadDevices();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    <RadioIcon className="size-3.5" /> {activeDevice.proxy_active ? "Disable MITM :8788" : "Enable MITM :8788"}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={async () => {
                      try {
                        const r = await api.androidPinPort(activeDevice.serial);
                        toast.success(r.target ? `Pinned ADB to ${r.target}` : r.output);
                        await loadDevices();
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    <WifiIcon className="size-3.5" /> Pin :5555
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      await api.androidDisconnect(activeDevice.serial);
                      await loadDevices();
                    }}
                  >
                    Disconnect
                  </Button>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Side-by-Side Live Mobile Screen + Visual Operations Broadcast / App & Frida Controls */}
      <div className="grid gap-4 lg:grid-cols-[360px_minmax(0,1fr)]">
        {/* Left: Real Live Interactive Mobile Screen */}
        <Card className="h-fit">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <div>
              <CardTitle className="text-sm font-semibold">Live Screen (Tap or Drag to Swipe)</CardTitle>
              <CardDescription className="text-[11px]">
                {activeDevice && activeDevice.state === "device"
                  ? `${activeDevice.model || activeDevice.serial} · ${activeDevice.screen_size || "ready"}`
                  : isEmuMode
                    ? "Start the Virtual Emulator above to stream & interact live"
                    : "Connect Wireless Debugging above to stream & interact live"}
              </CardDescription>
            </div>
            {activeDevice && activeDevice.state === "device" && (
              <div className="flex items-center gap-1.5">
                <Button size="sm" variant={liveScreen ? "default" : "outline"} onClick={() => setLiveScreen((v) => !v)}>
                  {liveScreen ? "Live On" : "Live Off"}
                </Button>
                <Button size="icon" variant="outline" className="size-8" onClick={() => setScreenTick(Date.now())}>
                  <RefreshCwIcon className="size-3.5" />
                </Button>
              </div>
            )}
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {activeDevice && activeDevice.state === "device" ? (
              <>
                <div className="relative flex justify-center overflow-hidden rounded-lg border bg-black/85">
                  <img
                    ref={imgRef}
                    src={api.androidScreenshotUrl(activeDevice.serial, screenTick)}
                    alt="Android Device Screen"
                    draggable={false}
                    onDragStart={(e) => e.preventDefault()}
                    onLoad={() => scheduleNextScreen()}
                    onError={() => scheduleNextScreen()}
                    onPointerDown={(e) => handleScreenPointerDown(e)}
                    onPointerUp={(e) => void handleScreenPointerUp(e)}
                    className="max-h-[500px] w-auto cursor-crosshair touch-none object-contain select-none"
                  />
                </div>
                <div className="flex flex-wrap justify-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void api.androidInput(activeDevice.serial, { action: "keyevent", keycode: "4" }).then(() => setTimeout(() => setScreenTick(Date.now()), 300))}
                  >
                    <ArrowLeftIcon className="size-3.5" /> Back
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void api.androidInput(activeDevice.serial, { action: "keyevent", keycode: "3" }).then(() => setTimeout(() => setScreenTick(Date.now()), 300))}
                  >
                    <HomeIcon className="size-3.5" /> Home
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const [fw, fh] = parseScreenDims(activeDevice.screen_size);
                      const w = imgRef.current?.naturalWidth || fw;
                      const h = imgRef.current?.naturalHeight || fh;
                      void api.androidInput(activeDevice.serial, { action: "swipe", x: Math.round(w / 2), y: Math.round(h * 0.75), x2: Math.round(w / 2), y2: Math.round(h * 0.25) }).then(() => setTimeout(() => setScreenTick(Date.now()), 350));
                    }}
                  >
                    Scroll Down
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      const [fw, fh] = parseScreenDims(activeDevice.screen_size);
                      const w = imgRef.current?.naturalWidth || fw;
                      const h = imgRef.current?.naturalHeight || fh;
                      void api.androidInput(activeDevice.serial, { action: "swipe", x: Math.round(w / 2), y: Math.round(h * 0.3), x2: Math.round(w / 2), y2: Math.round(h * 0.8) }).then(() => setTimeout(() => setScreenTick(Date.now()), 350));
                    }}
                  >
                    Scroll Up
                  </Button>
                </div>
                <div className="flex gap-1.5">
                  <Input
                    placeholder="Type text on device..."
                    value={inputText}
                    onChange={(e) => setInputText(e.target.value)}
                    className="text-xs"
                  />
                  <Button
                    size="sm"
                    disabled={!inputText}
                    onClick={async () => {
                      await api.androidInput(activeDevice.serial, { action: "text", text: inputText });
                      setInputText("");
                      setTimeout(() => setScreenTick(Date.now()), 350);
                    }}
                  >
                    Send
                  </Button>
                </div>
              </>
            ) : (
              <div className="flex h-[420px] flex-col items-center justify-center gap-3 rounded-lg border border-dashed bg-muted/15 p-6 text-center">
                <SmartphoneIcon className="size-10 text-muted-foreground/60" />
                <div className="space-y-1">
                  <p className="text-sm font-medium">{isEmuMode ? "Emulator Not Running" : "No Active ADB Screen"}</p>
                  <p className="text-xs text-muted-foreground">
                    {isEmuMode
                      ? "Wait for the SDK setup to finish, then click Start Emulator above to boot your virtual Android."
                      : "Enter the current IP:Port from Phone Settings → Developer options → Wireless debugging in Step 2 above, then click Connect."}
                  </p>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Right: Visual Broadcast (Default) + App/Frida/Logcat Controls */}
        <Tabs value={rightTab} onValueChange={(v) => setRightTab(v as "broadcast" | "tools")} className="flex flex-col gap-3">
          <TabsList className="w-fit">
            <TabsTrigger value="broadcast" className="gap-1.5 text-xs">
              <RadioIcon className="size-3.5" /> Visual Broadcast (Agents · Hints · Facts · Goals · Vulns)
            </TabsTrigger>
            <TabsTrigger value="tools" className="gap-1.5 text-xs">
              <PackageIcon className="size-3.5" /> App Control · APK Install · Frida · Logcat
            </TabsTrigger>
          </TabsList>

          <TabsContent value="broadcast" className="mt-0 flex-1">
            <AndroidLiveBroadcast taskId={taskId} />
          </TabsContent>

          <TabsContent value="tools" className="mt-0 flex flex-col gap-4">
            {!activeDevice || activeDevice.state !== "device" ? (
              <Card>
                <CardContent className="py-8 text-center text-xs text-muted-foreground">
                  Connect an Android device above to install APKs, launch/stop packages, run Frida hooks, and view Logcat.
                </CardContent>
              </Card>
            ) : (
              <>
                <Card>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                  <PackageIcon className="size-4" /> App Control & APK Install
                </CardTitle>
              </CardHeader>
              <CardContent className="grid gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    placeholder="Workspace APK / .apks path"
                    value={apkPath}
                    onChange={(e) => setApkPath(e.target.value)}
                    className="min-w-52 flex-1 font-mono text-xs"
                  />
                  <Button
                    size="sm"
                    disabled={installing || !apkPath}
                    onClick={async () => {
                      setInstalling(true);
                      try {
                        const r = await api.androidInstall(activeDevice.serial, apkPath);
                        toast.success(r.output || "Installed");
                        await loadPackages();
                      } catch (e) {
                        toast.error((e as Error).message);
                      } finally {
                        setInstalling(false);
                      }
                    }}
                  >
                    {installing ? <Loader2Icon className="size-3.5 animate-spin" /> : <PackageIcon className="size-3.5" />}
                    Install
                  </Button>
                  <input
                    ref={apkUploadRef}
                    type="file"
                    accept=".apk,.apks,.xapk,.zip"
                    className="hidden"
                    onChange={(e) => void handleUploadAndInstall(e.target.files)}
                  />
                  <Button size="sm" variant="outline" disabled={installing} onClick={() => apkUploadRef.current?.click()}>
                    <UploadIcon className="size-3.5" /> Upload & Install
                  </Button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Select value={selectedPkg} onValueChange={setSelectedPkg}>
                    <SelectTrigger className="min-w-60 flex-1 font-mono text-xs">
                      <SelectValue placeholder="Select installed package" />
                    </SelectTrigger>
                    <SelectContent>
                      {packages.map((p) => (
                        <SelectItem key={p} value={p} className="font-mono text-xs">
                          {p}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button size="icon" variant="outline" className="size-8" onClick={() => void loadPackages()}>
                    <RefreshCwIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    disabled={!selectedPkg}
                    onClick={() => void api.androidLaunch(activeDevice.serial, selectedPkg).then(() => { toast.success("Launched"); setTimeout(() => setScreenTick(Date.now()), 600); }).catch((e) => toast.error((e as Error).message))}
                  >
                    <PlayIcon className="size-3.5" /> Launch
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!selectedPkg}
                    onClick={() => void api.androidStop(activeDevice.serial, selectedPkg).then(() => toast.success("Stopped")).catch((e) => toast.error((e as Error).message))}
                  >
                    <SquareIcon className="size-3.5" /> Stop
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!selectedPkg}
                    onClick={() => void api.androidClear(activeDevice.serial, selectedPkg).then(() => toast.success("App data cleared")).catch((e) => toast.error((e as Error).message))}
                  >
                    Clear Data
                  </Button>
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={!selectedPkg}
                    onClick={() => void api.androidUninstall(activeDevice.serial, selectedPkg).then(() => { toast.success("Uninstalled"); void loadPackages(); }).catch((e) => toast.error((e as Error).message))}
                  >
                    <Trash2Icon className="size-3.5" /> Uninstall
                  </Button>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                  <BugIcon className="size-4" /> Frida Runtime Instrumentation
                </CardTitle>
              </CardHeader>
              <CardContent className="grid gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Select value={fridaScript} onValueChange={setFridaScript}>
                    <SelectTrigger className="w-52 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ssl_bypass">SSL Pinning Bypass</SelectItem>
                      <SelectItem value="root_bypass">Root Detection Bypass</SelectItem>
                      <SelectItem value="crypto_trace">Crypto Key & Cipher Tracer</SelectItem>
                      <SelectItem value="storage_log_hook">SharedPrefs & Logcat Hook</SelectItem>
                      <SelectItem value="custom">Custom Frida JS</SelectItem>
                    </SelectContent>
                  </Select>
                  <label className="flex items-center gap-1.5 text-xs">
                    <input type="checkbox" checked={fridaSpawn} onChange={(e) => setFridaSpawn(e.target.checked)} />
                    Spawn fresh (-f)
                  </label>
                  <Button
                    size="sm"
                    disabled={fridaRunning || !selectedPkg}
                    onClick={async () => {
                      setFridaRunning(true);
                      setConsoleOut("Running Frida hook (8s capture)...");
                      try {
                        const r = await api.androidFridaRun(activeDevice.serial, {
                          package_name: selectedPkg,
                          script_name: fridaScript === "custom" ? undefined : fridaScript,
                          custom_script: fridaScript === "custom" ? customFrida : undefined,
                          spawn: fridaSpawn,
                          timeout_sec: 8,
                        });
                        setConsoleOut(r.output || "(no hook events captured)");
                      } catch (e) {
                        setConsoleOut(`Error: ${(e as Error).message}`);
                      } finally {
                        setFridaRunning(false);
                      }
                    }}
                  >
                    {fridaRunning ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                    Run Hook
                  </Button>
                </div>
                {fridaScript === "custom" && (
                  <Textarea
                    rows={4}
                    placeholder="Java.perform(function() { ... });"
                    value={customFrida}
                    onChange={(e) => setCustomFrida(e.target.value)}
                    className="font-mono text-xs"
                  />
                )}
                {consoleOut && (
                  <pre className="max-h-40 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                    {consoleOut}
                  </pre>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="flex flex-row items-center justify-between pb-2">
                <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                  <TerminalIcon className="size-4" /> Logcat
                </CardTitle>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={async () => {
                    try {
                      const r = await api.androidLogcat(activeDevice.serial, selectedPkg || undefined, 150);
                      setLogcatOut(r.lines || "(empty)");
                    } catch (e) {
                      toast.error((e as Error).message);
                    }
                  }}
                >
                  <RefreshCwIcon className="size-3.5" /> Pull Logcat
                </Button>
              </CardHeader>
              {logcatOut && (
                <CardContent>
                  <pre className="max-h-48 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                    {logcatOut}
                  </pre>
                </CardContent>
              )}
            </Card>
              </>
            )}
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
