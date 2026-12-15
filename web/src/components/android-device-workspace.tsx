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
  RotateCcwIcon,
  ShieldIcon,
  SmartphoneIcon,
  SquareIcon,
  TerminalIcon,
  Trash2Icon,
  UploadIcon,
  WifiIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AndroidLiveBroadcast } from "@/components/android-live-broadcast";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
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

  const [emuStatus, setEmuStatus] = React.useState<Awaited<ReturnType<typeof api.androidEmulatorStatus>> | null>(null);
  const [selectedProfileId, setSelectedProfileId] = React.useState<string>("");
  const [emuBusy, setEmuBusy] = React.useState(false);

  const [pairHostPort, setPairHostPort] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [connectHostPort, setConnectHostPort] = React.useState("");
  const [connecting, setConnecting] = React.useState(false);

  const [liveScreen, setLiveScreen] = React.useState(false);
  const [screenTick, setScreenTick] = React.useState(() => Date.now());
  const [rightTab, setRightTab] = React.useState<"broadcast" | "apps" | "logcat">("broadcast");
  const [inputText, setInputText] = React.useState("");
  const imgRef = React.useRef<HTMLImageElement>(null);
  const dragStartRef = React.useRef<{ x: number; y: number; clientX: number; clientY: number } | null>(null);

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
    if (!size) return [720, 1280];
    const m = /(\d+)\s*x\s*(\d+)/.exec(size);
    if (!m) return [720, 1280];
    return [Number(m[1]) || 720, Number(m[2]) || 1280];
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
      toast.success(r.output || "Paired");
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
      toast.success(res.output || "Installed");
      await loadPackages();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setInstalling(false);
      if (apkUploadRef.current) apkUploadRef.current.value = "";
    }
  }

  const profs = emuStatus?.profiles ?? [];
  const selProf = profs.find((p) => p.id === selectedProfileId) ?? profs.find((p) => p.recommended) ?? profs[0];
  const host = emuStatus?.host_specs;
  const activeAVDName = emuStatus?.active_avd || "";
  const isSelRunning = Boolean(emuStatus?.running && selProf && (!activeAVDName || activeAVDName === selProf.avd_name));
  const isAnotherRunning = Boolean(emuStatus?.running && selProf && activeAVDName && activeAVDName !== selProf.avd_name);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <SmartphoneIcon className="size-4" />
              {isEmuMode ? "Emulator" : "Device"}
            </CardTitle>
            {isEmuMode ? (
              <Badge variant={emuStatus?.running ? "default" : emuStatus?.booting ? "secondary" : "outline"} className="text-[11px]">
                {emuStatus?.running
                  ? `Running${activeAVDName ? ` · ${activeAVDName}` : ""}`
                  : emuStatus?.booting
                    ? "Booting..."
                    : emuStatus?.setup_running
                      ? "Downloading..."
                      : "Stopped"}
              </Badge>
            ) : (
              <Badge variant={activeDevice?.state === "device" ? "default" : "outline"} className="text-[11px]">
                {activeDevice?.state === "device" ? activeDevice.model || activeDevice.serial : "Disconnected"}
              </Badge>
            )}
            {isEmuMode && host && host.ram_total_mb > 0 && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {(host.ram_total_mb / 1024).toFixed(1)}G RAM · {host.cpu_cores}C · {emuStatus?.kvm_accessible ? "KVM" : "TCG"}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {fridaVersion && (
              <Badge variant="outline" className="text-[11px]">Frida {fridaVersion}</Badge>
            )}
            {!adbAvailable && (
              <Badge variant="destructive" className="text-[11px]">ADB Missing</Badge>
            )}
            <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => void loadDevices()} disabled={loading}>
              <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            </Button>
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-3 pt-0 pb-3">
          {isEmuMode ? (
            <>
              {profs.length > 0 && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
                  {profs.map((p) => {
                    const selected = p.id === selProf?.id;
                    const runningThis = Boolean(emuStatus?.running && activeAVDName === p.avd_name);
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => setSelectedProfileId(p.id)}
                        className={`flex flex-col gap-1 rounded-md border px-2.5 py-2 text-left transition-colors ${
                          selected
                            ? "border-primary bg-primary/10"
                            : "border-border/70 bg-background/40 hover:bg-muted/40"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="truncate text-xs font-medium">{p.name.replace(/\s*\(.*\)$/, "")}</span>
                          {runningThis ? (
                            <Badge className="bg-emerald-600 px-1.5 py-0 text-[10px] text-white">Live</Badge>
                          ) : p.recommended ? (
                            <Badge variant="secondary" className="px-1.5 py-0 text-[10px] text-emerald-500">Rec</Badge>
                          ) : p.installed ? (
                            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">Ready</Badge>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-muted-foreground">
                          <span>A{p.android_version}</span>
                          <span>·</span>
                          <span>{p.width}×{p.height}</span>
                          <span>·</span>
                          <span>{p.ram_mb >= 1024 ? `${(p.ram_mb / 1024).toFixed(p.ram_mb % 1024 === 0 ? 0 : 1)}G` : `${p.ram_mb}M`}</span>
                        </div>
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {p.google_play && (
                            <Badge variant="outline" className="border-sky-500/30 px-1.5 py-0 text-[10px] text-sky-400">Play Store</Badge>
                          )}
                          {p.rooted && (
                            <Badge variant="outline" className="border-amber-500/30 px-1.5 py-0 text-[10px] text-amber-400">Rooted</Badge>
                          )}
                          {!p.compatible && (
                            <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">Heavy</Badge>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Context-aware Emulator Action Strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-medium">{selProf?.name || "Virtual Phone"}</span>
                  {selProf && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {selProf.avd_name} · {selProf.cores}C/{selProf.ram_mb}MB
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {selProf && !selProf.installed && (
                    <Button
                      size="sm"
                      className="h-7 text-xs"
                      disabled={emuBusy || !!emuStatus?.setup_running}
                      onClick={async () => {
                        setEmuBusy(true);
                        try {
                          const r = await api.androidEmulatorSetup(selProf.id);
                          toast.success(r.message);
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

                  {selProf?.installed && !isSelRunning && (
                    <Button
                      size="sm"
                      className="h-7 text-xs"
                      disabled={emuBusy || !!emuStatus?.setup_running || !emuStatus?.emulator_installed}
                      onClick={async () => {
                        setEmuBusy(true);
                        try {
                          const r = await api.androidEmulatorStart(selProf.avd_name, false, false);
                          toast.success(`${isAnotherRunning ? "Switching" : "Starting"} ${selProf.avd_name} (${r.serial})`);
                          await loadDevices();
                        } catch (e) {
                          toast.error((e as Error).message);
                        } finally {
                          setEmuBusy(false);
                        }
                      }}
                    >
                      {emuStatus?.booting ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                      {emuStatus?.booting ? "Booting..." : isAnotherRunning ? "Switch & Start" : "Start"}
                    </Button>
                  )}

                  {isSelRunning && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={emuBusy || !emuStatus?.emulator_installed}
                      onClick={async () => {
                        setEmuBusy(true);
                        try {
                          await api.androidEmulatorStart(selProf?.avd_name, false, true);
                          toast.success("Restarting emulator...");
                          await loadDevices();
                        } catch (e) {
                          toast.error((e as Error).message);
                        } finally {
                          setEmuBusy(false);
                        }
                      }}
                    >
                      <RotateCcwIcon className="size-3.5" /> Restart
                    </Button>
                  )}

                  {emuStatus?.running && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={emuBusy}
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
                  )}

                  {selProf?.installed && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs text-muted-foreground"
                      disabled={emuBusy || !!emuStatus?.setup_running}
                      onClick={async () => {
                        setEmuBusy(true);
                        try {
                          const r = await api.androidEmulatorWipe(selProf.avd_name);
                          toast.success(`Wiping ${r.serial}`);
                          await loadDevices();
                        } catch (e) {
                          toast.error((e as Error).message);
                        } finally {
                          setEmuBusy(false);
                        }
                      }}
                    >
                      <Trash2Icon className="size-3.5" /> Wipe
                    </Button>
                  )}
                </div>
              </div>

              {(emuStatus?.setup_running || emuStatus?.setup_log) && (
                <pre className="max-h-28 overflow-auto rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                  {emuStatus.setup_log}
                </pre>
              )}
              {emuStatus?.error && <p className="text-xs text-destructive">{emuStatus.error}</p>}
            </>
          ) : (
            <div className="grid gap-2 rounded-md border bg-muted/20 p-2.5 md:grid-cols-2">
              <div className="flex items-center gap-1.5">
                <Input
                  placeholder="Pair IP:Port"
                  value={pairHostPort}
                  onChange={(e) => setPairHostPort(e.target.value)}
                  className="h-8 font-mono text-xs"
                />
                <Input
                  placeholder="Code"
                  value={pairCode}
                  onChange={(e) => setPairCode(e.target.value)}
                  className="h-8 w-24 font-mono text-xs"
                />
                <Button size="sm" variant="outline" className="h-8 text-xs" disabled={connecting || !pairHostPort || !pairCode} onClick={() => void handlePair()}>
                  Pair
                </Button>
              </div>
              <div className="flex items-center gap-1.5">
                <Input
                  placeholder="Connect IP:Port (e.g. 192.168.1.42:41567)"
                  value={connectHostPort}
                  onChange={(e) => setConnectHostPort(e.target.value)}
                  className="h-8 font-mono text-xs"
                />
                <Button size="sm" className="h-8 text-xs" disabled={connecting || !connectHostPort} onClick={() => void handleConnect()}>
                  Connect
                </Button>
              </div>
            </div>
          )}

          {/* Runtime Device Controls Bar (only when online) */}
          {activeDevice && activeDevice.state === "device" && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {devices.length > 1 ? (
                  <Select value={selectedSerial} onValueChange={setSelectedSerial}>
                    <SelectTrigger className="h-7 w-52 font-mono text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {devices.map((d) => (
                        <SelectItem key={d.serial} value={d.serial} className="font-mono text-xs">
                          {d.model || d.serial} ({d.serial})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <span className="font-mono font-medium">{activeDevice.serial}</span>
                )}
                <span className="font-mono text-[11px] text-muted-foreground">
                  {[
                    activeDevice.android_version ? `Android ${activeDevice.android_version}` : "",
                    activeDevice.abi || "",
                    activeDevice.rooted ? "Rooted" : "",
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  size="sm"
                  className="h-7 text-xs"
                  variant={activeDevice.frida_running ? "default" : "outline"}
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
                  <ShieldIcon className="size-3.5" /> {activeDevice.frida_running ? "Frida Ready" : "Setup Frida"}
                </Button>
                <Button
                  size="sm"
                  className="h-7 text-xs"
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
                  <RadioIcon className="size-3.5" /> {activeDevice.proxy_active ? "Proxy :8788 On" : "Proxy :8788"}
                </Button>
                {!isEmuMode && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      onClick={async () => {
                        try {
                          const r = await api.androidPinPort(activeDevice.serial);
                          toast.success(r.target ? `Pinned to ${r.target}` : r.output);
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
                      className="h-7 text-xs"
                      onClick={async () => {
                        await api.androidDisconnect(activeDevice.serial);
                        await loadDevices();
                      }}
                    >
                      Disconnect
                    </Button>
                  </>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Main Responsive Workspace: Screen (Left) + Broadcast / Apps & Frida / Logcat (Right) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[340px_minmax(0,1fr)]">
        <Card className="h-fit">
          <CardHeader className="flex flex-row items-center justify-between py-2.5">
            <CardTitle className="text-sm font-semibold">Screen</CardTitle>
            {activeDevice && activeDevice.state === "device" && (
              <div className="flex items-center gap-1.5">
                <Button size="sm" className="h-7 text-xs" variant={liveScreen ? "default" : "outline"} onClick={() => setLiveScreen((v) => !v)}>
                  {liveScreen ? "Live" : "Paused"}
                </Button>
                <Button size="icon" variant="outline" className="size-7" onClick={() => setScreenTick(Date.now())}>
                  <RefreshCwIcon className="size-3.5" />
                </Button>
              </div>
            )}
          </CardHeader>
          <CardContent className="flex flex-col gap-2 pt-0 pb-3">
            {activeDevice && activeDevice.state === "device" ? (
              <>
                <div className="relative flex justify-center overflow-hidden rounded-md border bg-black/90">
                  <img
                    ref={imgRef}
                    src={api.androidScreenshotUrl(activeDevice.serial, screenTick)}
                    alt="Android Screen"
                    draggable={false}
                    onDragStart={(e) => e.preventDefault()}
                    onLoad={() => scheduleNextScreen()}
                    onError={() => scheduleNextScreen()}
                    onPointerDown={(e) => handleScreenPointerDown(e)}
                    onPointerUp={(e) => void handleScreenPointerUp(e)}
                    className="max-h-[500px] w-auto cursor-crosshair touch-none object-contain select-none"
                  />
                </div>
                <div className="grid grid-cols-4 gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    onClick={() => void api.androidInput(activeDevice.serial, { action: "keyevent", keycode: "4" }).then(() => setTimeout(() => setScreenTick(Date.now()), 300))}
                  >
                    <ArrowLeftIcon className="size-3" /> Back
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    onClick={() => void api.androidInput(activeDevice.serial, { action: "keyevent", keycode: "3" }).then(() => setTimeout(() => setScreenTick(Date.now()), 300))}
                  >
                    <HomeIcon className="size-3" /> Home
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    onClick={() => {
                      const [fw, fh] = parseScreenDims(activeDevice.screen_size);
                      const w = imgRef.current?.naturalWidth || fw;
                      const h = imgRef.current?.naturalHeight || fh;
                      void api.androidInput(activeDevice.serial, { action: "swipe", x: Math.round(w / 2), y: Math.round(h * 0.75), x2: Math.round(w / 2), y2: Math.round(h * 0.25) }).then(() => setTimeout(() => setScreenTick(Date.now()), 350));
                    }}
                  >
                    Down
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    onClick={() => {
                      const [fw, fh] = parseScreenDims(activeDevice.screen_size);
                      const w = imgRef.current?.naturalWidth || fw;
                      const h = imgRef.current?.naturalHeight || fh;
                      void api.androidInput(activeDevice.serial, { action: "swipe", x: Math.round(w / 2), y: Math.round(h * 0.3), x2: Math.round(w / 2), y2: Math.round(h * 0.8) }).then(() => setTimeout(() => setScreenTick(Date.now()), 350));
                    }}
                  >
                    Up
                  </Button>
                </div>
                <div className="flex gap-1.5">
                  <Input
                    placeholder="Type text..."
                    value={inputText}
                    onChange={(e) => setInputText(e.target.value)}
                    className="h-8 text-xs"
                  />
                  <Button
                    size="sm"
                    className="h-8 text-xs"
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
              <div className="flex h-[380px] flex-col items-center justify-center gap-2 rounded-md border border-dashed bg-muted/10 text-xs text-muted-foreground">
                <SmartphoneIcon className="size-8 opacity-50" />
                <span>{isEmuMode ? "Emulator stopped" : "No device connected"}</span>
              </div>
            )}
          </CardContent>
        </Card>

        <Tabs value={rightTab} onValueChange={(v) => setRightTab(v as "broadcast" | "apps" | "logcat")} className="flex min-w-0 flex-col gap-3">
          <TabsList className="w-fit">
            <TabsTrigger value="broadcast" className="gap-1.5 text-xs">
              <RadioIcon className="size-3.5" /> Broadcast
            </TabsTrigger>
            <TabsTrigger value="apps" className="gap-1.5 text-xs">
              <PackageIcon className="size-3.5" /> Apps & Frida
            </TabsTrigger>
            <TabsTrigger value="logcat" className="gap-1.5 text-xs">
              <TerminalIcon className="size-3.5" /> Logcat
            </TabsTrigger>
          </TabsList>

          <TabsContent value="broadcast" className="mt-0 flex-1">
            <AndroidLiveBroadcast taskId={taskId} />
          </TabsContent>

          <TabsContent value="apps" className="mt-0 flex flex-col gap-4">
            {!activeDevice || activeDevice.state !== "device" ? (
              <Card>
                <CardContent className="py-8 text-center text-xs text-muted-foreground">
                  {isEmuMode ? "Start an emulator first" : "Connect a device first"}
                </CardContent>
              </Card>
            ) : (
              <>
                <Card>
                  <CardHeader className="py-3">
                    <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                      <PackageIcon className="size-4" /> Apps & APK
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="grid gap-3 pt-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Input
                        placeholder="APK / .apks path"
                        value={apkPath}
                        onChange={(e) => setApkPath(e.target.value)}
                        className="min-w-48 flex-1 font-mono text-xs"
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
                        <UploadIcon className="size-3.5" /> Upload
                      </Button>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <Select value={selectedPkg} onValueChange={setSelectedPkg}>
                        <SelectTrigger className="min-w-52 flex-1 font-mono text-xs">
                          <SelectValue placeholder="Package" />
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
                        onClick={() => void api.androidClear(activeDevice.serial, selectedPkg).then(() => toast.success("Cleared")).catch((e) => toast.error((e as Error).message))}
                      >
                        Clear
                      </Button>
                      <Button
                        size="sm"
                        variant="destructive"
                        disabled={!selectedPkg}
                        onClick={() => void api.androidUninstall(activeDevice.serial, selectedPkg).then(() => { toast.success("Uninstalled"); void loadPackages(); }).catch((e) => toast.error((e as Error).message))}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="py-3">
                    <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                      <BugIcon className="size-4" /> Frida
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="grid gap-3 pt-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <Select value={fridaScript} onValueChange={setFridaScript}>
                        <SelectTrigger className="w-52 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="ssl_bypass">SSL Pinning Bypass</SelectItem>
                          <SelectItem value="root_bypass">Root Detection Bypass</SelectItem>
                          <SelectItem value="crypto_trace">Crypto Tracer</SelectItem>
                          <SelectItem value="storage_log_hook">Storage & Logcat Hook</SelectItem>
                          <SelectItem value="custom">Custom Script</SelectItem>
                        </SelectContent>
                      </Select>
                      <label className="flex items-center gap-1.5 text-xs">
                        <input type="checkbox" checked={fridaSpawn} onChange={(e) => setFridaSpawn(e.target.checked)} />
                        Spawn (-f)
                      </label>
                      <Button
                        size="sm"
                        disabled={fridaRunning || !selectedPkg}
                        onClick={async () => {
                          setFridaRunning(true);
                          setConsoleOut("Running Frida...");
                          try {
                            const r = await api.androidFridaRun(activeDevice.serial, {
                              package_name: selectedPkg,
                              script_name: fridaScript === "custom" ? undefined : fridaScript,
                              custom_script: fridaScript === "custom" ? customFrida : undefined,
                              spawn: fridaSpawn,
                              timeout_sec: 8,
                            });
                            setConsoleOut(r.output || "(no output)");
                          } catch (e) {
                            setConsoleOut(`Error: ${(e as Error).message}`);
                          } finally {
                            setFridaRunning(false);
                          }
                        }}
                      >
                        {fridaRunning ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                        Run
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
                      <pre className="max-h-40 overflow-auto rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                        {consoleOut}
                      </pre>
                    )}
                  </CardContent>
                </Card>
              </>
            )}
          </TabsContent>

          <TabsContent value="logcat" className="mt-0">
            <Card>
              <CardHeader className="flex flex-row items-center justify-between py-3">
                <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                  <TerminalIcon className="size-4" /> Logcat
                </CardTitle>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={!activeDevice || activeDevice.state !== "device"}
                  onClick={async () => {
                    if (!activeDevice) return;
                    try {
                      const r = await api.androidLogcat(activeDevice.serial, selectedPkg || undefined, 150);
                      setLogcatOut(r.lines || "(empty)");
                    } catch (e) {
                      toast.error((e as Error).message);
                    }
                  }}
                >
                  <RefreshCwIcon className="size-3.5" /> Pull
                </Button>
              </CardHeader>
              <CardContent className="pt-0">
                <pre className="max-h-[420px] overflow-auto rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                  {logcatOut || "(click Pull to load logcat)"}
                </pre>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
