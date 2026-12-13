"use client";

import * as React from "react";
import Link from "next/link";

import {
  Bot,
  Bug,
  Code2,
  Cpu,
  Download,
  FileCode2,
  GitCompare,
  Globe,
  Hammer,
  KeyRound,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Share2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import {
  type MobileApplication,
  type MobileAppVersion,
  type MobileEndpoint,
  type MobileFindingLink,
  type MobileLiveDevice,
  type MobileModification,
  mobileApi,
} from "@/lib/mobile-api";

export default function MobileWorkspacePage() {
  const [versions, setVersions] = React.useState<MobileAppVersion[]>([]);
  const [versionId, setVersionId] = React.useState<number>(0);
  const [app, setApp] = React.useState<MobileApplication | null>(null);
  const [ver, setVer] = React.useState<MobileAppVersion | null>(null);
  const [endpoints, setEndpoints] = React.useState<MobileEndpoint[]>([]);
  const [mods, setMods] = React.useState<MobileModification[]>([]);
  const [findings, setFindings] = React.useState<MobileFindingLink[]>([]);
  const [devices, setDevices] = React.useState<MobileLiveDevice[]>([]);

  // Reverse Engineering Explorer & AI state
  const [scope, setScope] = React.useState<"unpacked" | "decoded" | "jadx">("unpacked");
  const [fileQuery, setFileQuery] = React.useState("");
  const [files, setFiles] = React.useState<Array<{ path: string; size: number }>>([]);
  const [selectedFile, setSelectedFile] = React.useState("");
  const [fileContent, setFileContent] = React.useState("");
  const [aiQuestion, setAiQuestion] = React.useState("Explain security-sensitive operations, external endpoints, and potential weaknesses.");
  const [aiAnalysis, setAiAnalysis] = React.useState("");
  const [aiLoading, setAiLoading] = React.useState(false);
  const [decompileLog, setDecompileLog] = React.useState("");
  const [decompiling, setDecompiling] = React.useState(false);

  // Patching & Rebuild/Sign state
  const [modName, setModName] = React.useState("Security-Test-Patch");
  const [activeModId, setActiveModId] = React.useState<number>(0);
  const [patchFile, setPatchFile] = React.useState("AndroidManifest.xml");
  const [patchSummary, setPatchSummary] = React.useState("Authorized test configuration update");
  const [patchContent, setPatchContent] = React.useState("");
  const [modBusy, setModBusy] = React.useState(false);

  // Report & AI Assessment state
  const [reportMd, setReportMd] = React.useState("");
  const [reportName, setReportName] = React.useState("somscan-apk-report.md");

  const loadVersionDetail = React.useCallback(async (vid: number) => {
    if (!vid) return;
    try {
      const d = await mobileApi.getVersion(vid);
      setApp(d.application);
      setVer(d.version);
      setEndpoints(d.endpoints ?? []);
      setMods(d.modifications ?? []);
      setFindings(d.findings ?? []);
      if ((d.modifications ?? []).length > 0 && !activeModId) {
        setActiveModId(d.modifications[0].id);
      }
      const fl = await mobileApi.listFiles(vid, scope, fileQuery);
      setFiles(fl.files ?? []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to load APK workspace");
    }
  }, [activeModId, scope, fileQuery]);

  React.useEffect(() => {
    void (async () => {
      try {
        const [list, devs] = await Promise.all([mobileApi.listApps(), mobileApi.listDevices()]);
        const vs = list.versions ?? [];
        setVersions(vs);
        setDevices(devs.live_devices ?? []);
        const param = new URLSearchParams(window.location.search).get("version");
        const parsed = param ? Number(param) : 0;
        const chosen = vs.find((x) => x.id === parsed)?.id ?? vs[0]?.id ?? 0;
        if (chosen) {
          setVersionId(chosen);
          await loadVersionDetail(chosen);
        }
      } catch (e) {
        toast.error(e instanceof Error ? e.message : "Failed to load APK versions");
      }
    })();
  }, [loadVersionDetail]);

  async function refreshFiles(targetScope = scope, q = fileQuery) {
    if (!versionId) return;
    try {
      const r = await mobileApi.listFiles(versionId, targetScope, q);
      setFiles(r.files ?? []);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to list files");
    }
  }

  async function openSourceFile(p: string) {
    if (!versionId) return;
    try {
      const r = await mobileApi.readFile(versionId, p, scope);
      setSelectedFile(r.path);
      setFileContent(r.content);
      setPatchFile(r.path);
      setPatchContent(r.content);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Cannot read file");
    }
  }

  async function runDecompile() {
    if (!versionId || decompiling) return;
    setDecompiling(true);
    try {
      const r = await mobileApi.decompileVersion(versionId);
      setDecompileLog(r.log);
      toast.success("Decompile pipeline completed");
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Decompile failed");
    } finally {
      setDecompiling(false);
    }
  }

  async function runAIAnalysis() {
    if (!versionId || !selectedFile || aiLoading) return;
    setAiLoading(true);
    try {
      const r = await mobileApi.aiAnalyzeCode(versionId, selectedFile, fileContent, aiQuestion);
      setAiAnalysis(r.analysis);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "AI analysis failed");
    } finally {
      setAiLoading(false);
    }
  }

  async function handleCreateMod() {
    if (!versionId || modBusy) return;
    setModBusy(true);
    try {
      const m = await mobileApi.createModification(versionId, modName);
      setActiveModId(m.id);
      toast.success(`Created modification workspace: ${m.name}`);
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Create modification failed");
    } finally {
      setModBusy(false);
    }
  }

  async function handleApplyPatch() {
    if (!activeModId || modBusy) return;
    setModBusy(true);
    try {
      await mobileApi.applyPatch(activeModId, patchFile, patchContent, patchSummary);
      toast.success(`Saved patch to ${patchFile}`);
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Patch failed");
    } finally {
      setModBusy(false);
    }
  }

  async function handleRebuild() {
    if (!activeModId || modBusy) return;
    setModBusy(true);
    try {
      await mobileApi.rebuildModification(activeModId);
      toast.success("APK rebuilt & aligned successfully");
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Rebuild failed");
    } finally {
      setModBusy(false);
    }
  }

  async function handleSign() {
    if (!activeModId || modBusy) return;
    setModBusy(true);
    try {
      await mobileApi.signModification(activeModId);
      toast.success("Signed modified APK with isolated test certificate & computed diff");
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Signing failed");
    } finally {
      setModBusy(false);
    }
  }

  async function handleInstallModified(serial: string) {
    if (!activeModId) return;
    try {
      const res = await mobileApi.deviceAction(serial, { action: "install", modification_id: activeModId });
      toast.success(`Installed modified APK on ${serial}: ${String(res.output ?? "ok")}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Install failed");
    }
  }

  async function handleShareEndpoint(ep: MobileEndpoint, launchTask: boolean) {
    if (!versionId) return;
    try {
      const r = await mobileApi.shareEndpointWeb(ep.id, versionId, launchTask);
      toast.success(
        launchTask && r.task_id
          ? `Shared ${r.host} to Web Pentester & launched Task #${r.task_id}`
          : `Approved & shared ${r.host} to SOM-SCAN Assets`,
      );
      await loadVersionDetail(versionId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Share failed");
    }
  }

  async function handleLaunchAIAssessment() {
    if (!versionId) return;
    try {
      const r = await mobileApi.launchAssessment(
        versionId,
        "Full authorized OWASP MASVS / MASTG & endpoint security review",
        devices[0]?.serial ?? "",
      );
      toast.success(`Launched Autonomous Mobile Red Team Task #${r.task.id}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to launch task");
    }
  }

  async function handleGenerateReport() {
    if (!versionId) return;
    try {
      const r = await mobileApi.exportReport(versionId);
      setReportMd(r.markdown);
      setReportName(r.filename);
      toast.success("Generated assessment report");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Report generation failed");
    }
  }

  function downloadReport() {
    const blob = new Blob([reportMd], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = reportName;
    a.click();
    URL.revokeObjectURL(url);
  }

  const activeMod = mods.find((m) => m.id === activeModId) ?? mods[0];
  const manifest = ver?.manifest_json ?? {};
  const comps = ver?.components_json ?? {};
  const signing = ver?.signing_json ?? {};
  const secrets = ver?.static_summary_json?.secrets ?? [];

  if (versions.length === 0) {
    return (
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <h1 className="text-2xl font-bold">APK Security Workspace</h1>
          <Badge variant="outline" className="border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400">
            BETA
          </Badge>
        </div>
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Upload or pull an APK first in{" "}
            <Link href="/mobile/apps" className="font-medium text-primary hover:underline">
              Applications &amp; APKs
            </Link>
            .
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Workspace Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight">
              {ver?.app_name || app?.app_name || "APK Workspace"}
            </h1>
            <Badge variant="outline" className="border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400">
              BETA
            </Badge>
            {ver && <Badge variant="secondary" className="font-mono">{ver.package_name} · v{ver.version_name}</Badge>}
          </div>
          {ver && (
            <p className="text-muted-foreground mt-1 font-mono text-xs">
              Immutable Original SHA-256: {ver.sha256} · SDK {ver.min_sdk}–{ver.target_sdk}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={versionId}
            onChange={(e) => {
              const id = Number(e.target.value);
              setVersionId(id);
              void loadVersionDetail(id);
            }}
          >
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                {v.package_name} · v{v.version_name} (#{v.id})
              </option>
            ))}
          </select>
          <Button size="sm" variant="outline" onClick={() => void runDecompile()} disabled={decompiling}>
            {decompiling ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Code2 className="mr-1.5 size-3.5" />}
            Run Apktool / JADX
          </Button>
          <Button size="sm" onClick={() => void handleLaunchAIAssessment()}>
            <Bot className="mr-1.5 size-3.5" />
            Launch AI Red Team
          </Button>
        </div>
      </div>

      {decompileLog && (
        <pre className="max-h-36 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-[11px]">
          {decompileLog}
        </pre>
      )}

      <Tabs defaultValue="manifest" className="space-y-4">
        <TabsList className="flex flex-wrap">
          <TabsTrigger value="manifest">Manifest &amp; Attack Surface</TabsTrigger>
          <TabsTrigger value="re">Reverse Engineering &amp; AI</TabsTrigger>
          <TabsTrigger value="modify">Modify, Rebuild, Sign &amp; Diff ({mods.length})</TabsTrigger>
          <TabsTrigger value="endpoints">Endpoints &amp; Web Pentester ({endpoints.length})</TabsTrigger>
          <TabsTrigger value="findings">MASVS Findings &amp; Report ({findings.length})</TabsTrigger>
        </TabsList>

        {/* Tab 1: Manifest & Attack Surface */}
        <TabsContent value="manifest" className="space-y-4">
          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Security Flags</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1.5 text-xs">
                <div className="flex justify-between">
                  <span>android:debuggable</span>
                  <Badge variant={manifest.debuggable ? "destructive" : "secondary"}>{String(Boolean(manifest.debuggable))}</Badge>
                </div>
                <div className="flex justify-between">
                  <span>android:allowBackup</span>
                  <Badge variant={manifest.allow_backup ? "outline" : "secondary"}>{String(Boolean(manifest.allow_backup))}</Badge>
                </div>
                <div className="flex justify-between">
                  <span>usesCleartextTraffic</span>
                  <Badge variant={manifest.uses_cleartext_traffic ? "destructive" : "secondary"}>{String(Boolean(manifest.uses_cleartext_traffic))}</Badge>
                </div>
                <div className="flex justify-between">
                  <span>Signing (v1 / v2+)</span>
                  <span className="font-mono">{signing.v1_present ? "v1" : "-"} / {signing.v2_present ? "v2+" : "-"}</span>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Component Counts</CardTitle>
              </CardHeader>
              <CardContent className="grid grid-cols-2 gap-2 text-xs">
                <div>Activities: <strong>{comps.activities?.length ?? 0}</strong></div>
                <div>Services: <strong>{comps.services?.length ?? 0}</strong></div>
                <div>Receivers: <strong>{comps.receivers?.length ?? 0}</strong></div>
                <div>Providers: <strong>{comps.providers?.length ?? 0}</strong></div>
                <div>Deep Links: <strong>{comps.deep_links?.length ?? 0}</strong></div>
                <div>Native .so: <strong>{comps.native_libs?.length ?? 0}</strong></div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Secret Scan &amp; ABIs</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1.5 text-xs">
                <div>Detected Secrets: <strong>{secrets.length}</strong></div>
                <div>ABIs: <span className="font-mono">{(comps.abis ?? []).join(", ") || "pure DEX"}</span></div>
                <div>Permissions: <strong>{manifest.permissions?.length ?? 0}</strong></div>
              </CardContent>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Exported &amp; Declared Components</CardTitle>
              </CardHeader>
              <CardContent className="max-h-72 space-y-1.5 overflow-auto text-xs">
                {[...(comps.activities ?? []), ...(comps.services ?? []), ...(comps.receivers ?? []), ...(comps.providers ?? [])].map((c, i) => (
                  <div key={`${c.name}-${i}`} className="flex items-center justify-between gap-2 rounded border px-2.5 py-1.5">
                    <span className="min-w-0 truncate font-mono">{c.name}</span>
                    <div className="flex shrink-0 items-center gap-1">
                      <Badge variant="outline">{c.type}</Badge>
                      {(c.exported || c.has_filter) && <Badge variant="secondary">exported</Badge>}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Deep Links &amp; Decoded Manifest XML</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(comps.deep_links ?? []).length > 0 && (
                  <div className="space-y-1 text-xs">
                    {(comps.deep_links ?? []).map((d, i) => (
                      <div key={i} className="rounded bg-muted/50 px-2 py-1 font-mono">
                        {d.scheme}://{d.host}{d.path} ({d.component})
                      </div>
                    ))}
                  </div>
                )}
                <pre className="max-h-56 overflow-auto rounded border bg-muted/30 p-2 font-mono text-[11px]">
                  {manifest.decoded_xml || "Manifest XML not decoded."}
                </pre>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 2: Reverse Engineering & AI */}
        <TabsContent value="re" className="grid gap-4 lg:grid-cols-[300px_1fr]">
          <Card className="min-w-0">
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">Extracted Source &amp; Resources</CardTitle>
              <div className="mt-2 flex gap-1">
                {(["unpacked", "decoded", "jadx"] as const).map((sc) => (
                  <Button
                    key={sc}
                    size="xs"
                    variant={scope === sc ? "default" : "outline"}
                    onClick={() => {
                      setScope(sc);
                      void refreshFiles(sc, fileQuery);
                    }}
                  >
                    {sc}
                  </Button>
                ))}
              </div>
              <div className="mt-2 flex gap-1.5">
                <Input
                  placeholder="Filter path..."
                  value={fileQuery}
                  onChange={(e) => setFileQuery(e.target.value)}
                  className="h-8 text-xs"
                />
                <Button size="icon-xs" variant="outline" onClick={() => void refreshFiles(scope, fileQuery)}>
                  <Search className="size-3.5" />
                </Button>
              </div>
            </CardHeader>
            <CardContent className="max-h-[460px] space-y-1 overflow-auto text-xs">
              {files.map((f) => (
                <button
                  key={f.path}
                  type="button"
                  onClick={() => void openSourceFile(f.path)}
                  className={`flex w-full items-center justify-between rounded px-2 py-1 text-left font-mono hover:bg-muted ${
                    selectedFile === f.path ? "bg-primary/10 font-semibold text-primary" : ""
                  }`}
                >
                  <span className="truncate">{f.path}</span>
                </button>
              ))}
            </CardContent>
          </Card>

          <div className="space-y-4">
            <Card>
              <CardHeader className="flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="flex items-center gap-2 font-mono text-xs">
                  <FileCode2 className="size-4" /> {selectedFile || "Select a file from explorer"}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="max-h-72 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs">
                  {fileContent || "Select any manifest, XML, JSON, Smali, or Java source file to inspect."}
                </pre>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm">
                  <Sparkles className="size-4 text-primary" /> AI Reverse Engineering Assistant
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex gap-2">
                  <Input
                    value={aiQuestion}
                    onChange={(e) => setAiQuestion(e.target.value)}
                    className="text-xs"
                  />
                  <Button size="sm" onClick={() => void runAIAnalysis()} disabled={!selectedFile || aiLoading}>
                    {aiLoading ? <Loader2 className="mr-1.5 size-3.5 animate-spin" /> : <Bot className="mr-1.5 size-3.5" />}
                    Analyze Code
                  </Button>
                </div>
                {aiAnalysis && (
                  <div className="max-h-72 overflow-auto rounded-md border bg-muted/20 p-3 text-xs">
                    <Markdown text={aiAnalysis} />
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab 3: Modification, Rebuild, Sign & Diff */}
        <TabsContent value="modify" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Authorized APK Modification, Rebuild &amp; Resign Pipeline</CardTitle>
              <CardDescription>
                Applies patches strictly in isolated workspace copies (`mods/`). Original APK (`{ver?.sha256.slice(0, 12)}…`) is never altered.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1">
                  <Label className="text-xs">New Modification Set Name</Label>
                  <Input value={modName} onChange={(e) => setModName(e.target.value)} className="h-8 w-56 text-xs" />
                </div>
                <Button size="sm" onClick={() => void handleCreateMod()} disabled={modBusy}>
                  New Patch Workspace
                </Button>
                {mods.length > 0 && (
                  <select
                    className="h-8 rounded-md border bg-background px-2 text-xs"
                    value={activeMod?.id ?? 0}
                    onChange={(e) => setActiveModId(Number(e.target.value))}
                  >
                    {mods.map((m) => (
                      <option key={m.id} value={m.id}>
                        #{m.id} {m.name} ({m.rebuild_status})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              {activeMod && (
                <div className="grid gap-4 lg:grid-cols-2">
                  <div className="space-y-2.5">
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <Label className="text-xs">Relative Target File in Workspace</Label>
                        <Input value={patchFile} onChange={(e) => setPatchFile(e.target.value)} className="h-8 font-mono text-xs" />
                      </div>
                      <div>
                        <Label className="text-xs">Change Summary</Label>
                        <Input value={patchSummary} onChange={(e) => setPatchSummary(e.target.value)} className="h-8 text-xs" />
                      </div>
                    </div>
                    <Textarea
                      rows={10}
                      value={patchContent}
                      onChange={(e) => setPatchContent(e.target.value)}
                      placeholder="Paste modified XML / Smali / config contents..."
                      className="font-mono text-xs"
                    />
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="secondary" onClick={() => void handleApplyPatch()} disabled={modBusy}>
                        Save Patch ({activeMod.patch_count})
                      </Button>
                      <Button size="sm" onClick={() => void handleRebuild()} disabled={modBusy}>
                        <Hammer className="mr-1.5 size-3.5" /> Rebuild (Apktool + zipalign)
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => void handleSign()} disabled={modBusy || !activeMod.output_apk_path}>
                        <KeyRound className="mr-1.5 size-3.5" /> Sign Test APK
                      </Button>
                    </div>
                  </div>

                  {/* Original vs Modified Comparison */}
                  <div className="space-y-3 rounded-lg border bg-muted/20 p-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 font-semibold">
                        <GitCompare className="size-4 text-primary" /> Original vs Modified APK Comparison
                      </span>
                      <Badge>{activeMod.rebuild_status}</Badge>
                    </div>
                    <div className="space-y-1 font-mono text-[11px]">
                      <div>Original SHA: {ver?.sha256.slice(0, 24)}…</div>
                      <div>Signed   SHA: {activeMod.signed_sha256 ? `${activeMod.signed_sha256.slice(0, 24)}…` : "Not signed yet"}</div>
                      <div>Changed Files: {(activeMod.diff_summary_json?.changed_files ?? []).length}</div>
                    </div>
                    {activeMod.signing_info_json?.note && (
                      <p className="rounded border border-amber-500/30 bg-amber-500/5 p-2 text-[11px]">
                        {activeMod.signing_info_json.note}
                      </p>
                    )}
                    {activeMod.signed_apk_path && devices.length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        {devices.map((d) => (
                          <Button key={d.serial} size="xs" onClick={() => void handleInstallModified(d.serial)}>
                            <Cpu className="mr-1 size-3" /> Install Signed APK on {d.serial}
                          </Button>
                        ))}
                      </div>
                    )}
                    <pre className="max-h-40 overflow-auto rounded border bg-background p-2 font-mono text-[11px]">
                      {activeMod.rebuild_log || "No rebuild logs yet."}
                    </pre>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 4: Endpoints & Cross-Module Integration */}
        <TabsContent value="endpoints" className="space-y-3">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">Extracted URLs, APIs &amp; Cross-Module Web Pentester Bridge</CardTitle>
              <CardDescription>
                Approve endpoints discovered inside DEX/Manifest/Resources to register them as scoped Web Pentester Assets or launch automated backend testing.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {endpoints.length === 0 ? (
                <p className="py-6 text-center text-xs text-muted-foreground">No external URLs extracted from this APK.</p>
              ) : (
                endpoints.map((ep) => (
                  <div key={ep.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono font-medium">{ep.url}</p>
                      <p className="text-muted-foreground text-[11px]">
                        Source: {ep.source_file} ({ep.source_type}) · Host: {ep.host}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge variant="outline">{ep.classification}</Badge>
                      {ep.approved_for_web ? (
                        <Badge className="bg-emerald-600 text-white">
                          Shared {ep.shared_task_id ? `(Task #${ep.shared_task_id})` : ""}
                        </Badge>
                      ) : (
                        <>
                          <Button size="xs" variant="outline" onClick={() => void handleShareEndpoint(ep, false)}>
                            <Share2 className="mr-1 size-3" /> Share Asset
                          </Button>
                          <Button size="xs" onClick={() => void handleShareEndpoint(ep, true)}>
                            <Play className="mr-1 size-3" /> Web Scan
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 5: MASVS Findings & Report */}
        <TabsContent value="findings" className="space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">Linked OWASP MASVS Findings ({findings.length})</h3>
            <div className="flex gap-2">
              <Button size="xs" variant="outline" asChild>
                <Link href="/function/findings">Open Shared Findings Vault</Link>
              </Button>
              <Button size="xs" onClick={() => void handleGenerateReport()}>
                Generate Report
              </Button>
            </div>
          </div>

          <div className="space-y-2">
            {findings.map((f) => (
              <Card key={f.id}>
                <CardContent className="flex flex-wrap items-start justify-between gap-2 py-3 text-xs">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Badge variant={f.severity === "high" || f.severity === "critical" ? "destructive" : "secondary"}>
                        {f.severity}
                      </Badge>
                      <span className="font-semibold">{f.name}</span>
                      {f.masvs_id && <Badge variant="outline">{f.masvs_id}</Badge>}
                      {f.cwe && <Badge variant="outline">{f.cwe}</Badge>}
                    </div>
                    <p className="text-muted-foreground">{f.summary}</p>
                    {f.evidence_json?.remediation && (
                      <p className="text-emerald-600 dark:text-emerald-400">Remediation: {f.evidence_json.remediation}</p>
                    )}
                  </div>
                  <Badge variant="outline">Finding #{f.finding_id}</Badge>
                </CardContent>
              </Card>
            ))}
          </div>

          {reportMd && (
            <Card>
              <CardHeader className="flex-row items-center justify-between space-y-0">
                <CardTitle className="text-sm">Generated APK Assessment Report</CardTitle>
                <Button size="xs" onClick={downloadReport}>
                  <Download className="mr-1 size-3.5" /> Download {reportName}
                </Button>
              </CardHeader>
              <CardContent>
                <pre className="max-h-96 overflow-auto rounded border bg-muted/20 p-3 font-mono text-xs">{reportMd}</pre>
              </CardContent>
            </Card>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
