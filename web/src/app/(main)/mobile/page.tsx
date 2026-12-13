"use client";

import * as React from "react";
import Link from "next/link";

import {
  AlertTriangle,
  ArrowRight,
  Bug,
  CheckCircle2,
  Code2,
  Cpu,
  Globe,
  Layers,
  Package,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Wrench,
  XCircle,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type MobileApplication, type MobileAppVersion, type MobileToolStatus, mobileApi } from "@/lib/mobile-api";

export default function MobileOverviewPage() {
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [stats, setStats] = React.useState({
    apps_count: 0,
    versions_count: 0,
    findings_count: 0,
    endpoints_count: 0,
    shared_endpoints: 0,
    devices_count: 0,
  });
  const [tools, setTools] = React.useState<MobileToolStatus[]>([]);
  const [apps, setApps] = React.useState<MobileApplication[]>([]);
  const [versions, setVersions] = React.useState<MobileAppVersion[]>([]);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [ov, list] = await Promise.all([mobileApi.overview(), mobileApi.listApps()]);
      setStats({
        apps_count: ov.apps_count,
        versions_count: ov.versions_count,
        findings_count: ov.findings_count,
        endpoints_count: ov.endpoints_count,
        shared_endpoints: ov.shared_endpoints,
        devices_count: ov.devices_count,
      });
      setTools(ov.tools ?? []);
      setApps(list.applications ?? []);
      setVersions(list.versions ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load mobile overview");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const installedCount = tools.filter((x) => x.installed).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold tracking-tight">APK Pentesting</h1>
            <Badge variant="outline" className="border-amber-500/50 bg-amber-500/10 text-amber-600 dark:text-amber-400">
              BETA
            </Badge>
          </div>
          <p className="text-muted-foreground mt-1 text-sm">
            Autonomous Android reverse engineering, patching, signing, ADB runtime analysis, and Web Pentester intelligence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`mr-1.5 size-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button asChild size="sm">
            <Link href="/mobile/apps">
              <Package className="mr-1.5 size-3.5" />
              Onboard APK
            </Link>
          </Button>
        </div>
      </div>

      {/* Explicit Beta Validation Notice */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs">
        <div className="flex items-center gap-2.5">
          <AlertTriangle className="size-4 shrink-0 text-amber-500" />
          <span>
            <strong>APK Pentesting — BETA:</strong> Undergoing validation across real APK builds, patching, ADB instrumentation, and cross-module Web Pentester workflows. Use isolated test environments and authorized targets only.
          </span>
        </div>
        <Link href="/system/tools" className="font-medium text-primary hover:underline">
          Manage Android Tools ({installedCount}/{tools.length}) →
        </Link>
      </div>

      {error && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive">
          {error}
        </div>
      )}

      {/* Overview KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Smartphone className="size-3.5" /> Applications / Versions
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">
              {stats.apps_count} <span className="text-muted-foreground text-sm font-normal">/ {stats.versions_count}</span>
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Bug className="size-3.5" /> Shared MASVS Findings
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">{stats.findings_count}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Globe className="size-3.5" /> Extracted Endpoints
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">{stats.endpoints_count}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Layers className="size-3.5" /> Shared to Web Pentester
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums text-emerald-600 dark:text-emerald-400">
              {stats.shared_endpoints}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 text-xs">
              <Cpu className="size-3.5" /> Tracked Devices
            </CardDescription>
            <CardTitle className="text-2xl tabular-nums">{stats.devices_count}</CardTitle>
          </CardHeader>
        </Card>
      </div>

      {/* Quick Workflows + Cross-Module Intelligence */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Cross-Module Intelligence (APK → Web Pentester)</CardTitle>
            <CardDescription>
              Extracted URLs, Firebase hosts, and API schemas pass operator approval before creating scoped SOM-SCAN Web targets and linked assessment tasks.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-2 sm:grid-cols-2">
            <Link href="/mobile/apps" className="flex items-center justify-between rounded-lg border p-3 text-xs hover:bg-muted/40">
              <span className="flex items-center gap-2 font-medium">
                <Package className="size-4 text-primary" /> Upload / Import APK
              </span>
              <ArrowRight className="size-3.5 text-muted-foreground" />
            </Link>
            <Link href="/mobile/workspace" className="flex items-center justify-between rounded-lg border p-3 text-xs hover:bg-muted/40">
              <span className="flex items-center gap-2 font-medium">
                <Code2 className="size-4 text-primary" /> RE, Patch, Sign & Diff
              </span>
              <ArrowRight className="size-3.5 text-muted-foreground" />
            </Link>
            <Link href="/mobile/devices" className="flex items-center justify-between rounded-lg border p-3 text-xs hover:bg-muted/40">
              <span className="flex items-center gap-2 font-medium">
                <Cpu className="size-4 text-primary" /> ADB Emulators & Proxy
              </span>
              <ArrowRight className="size-3.5 text-muted-foreground" />
            </Link>
            <Link href="/function/findings" className="flex items-center justify-between rounded-lg border p-3 text-xs hover:bg-muted/40">
              <span className="flex items-center gap-2 font-medium">
                <ShieldCheck className="size-4 text-primary" /> Unified Findings Vault
              </span>
              <ArrowRight className="size-3.5 text-muted-foreground" />
            </Link>
          </CardContent>
        </Card>

        {/* Live Android Toolchain Status */}
        <Card>
          <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
            <div>
              <CardTitle className="text-base">Android Toolchain Availability</CardTitle>
              <CardDescription>Verified live in WSL / host execution PATH ({installedCount}/{tools.length} ready)</CardDescription>
            </div>
            <Button asChild variant="outline" size="xs">
              <Link href="/system/tools">
                <Wrench className="mr-1 size-3" /> Install Tools
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {tools.map((tool) => (
              <div key={tool.binary} className="flex items-center justify-between rounded-md border px-2.5 py-1.5 text-xs">
                <span className="font-mono font-medium">{tool.binary}</span>
                {tool.installed ? (
                  <CheckCircle2 className="size-3.5 text-emerald-500" />
                ) : (
                  <XCircle className="size-3.5 text-muted-foreground/60" />
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Recent Applications */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recent Mobile Applications & Builds</CardTitle>
          <CardDescription>Click any version to open Manifest, Reverse Engineering, Patching, Endpoints, and MASVS Findings.</CardDescription>
        </CardHeader>
        <CardContent>
          {versions.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              No APKs onboarded yet. Go to{" "}
              <Link href="/mobile/apps" className="font-medium text-primary hover:underline">
                Applications &amp; APKs
              </Link>{" "}
              to upload an APK or pull one from an ADB device.
            </div>
          ) : (
            <div className="space-y-2">
              {versions.slice(0, 8).map((v) => {
                const app = apps.find((a) => a.id === v.app_id);
                return (
                  <div key={v.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
                    <div className="min-w-0">
                      <p className="font-semibold">
                        {v.app_name || app?.app_name || v.package_name}{" "}
                        <span className="text-muted-foreground font-mono font-normal">
                          ({v.package_name}) · v{v.version_name}
                        </span>
                      </p>
                      <p className="text-muted-foreground font-mono text-[11px]">
                        SHA-256: {v.sha256.slice(0, 16)}… · SDK {v.min_sdk}–{v.target_sdk}
                      </p>
                    </div>
                    <Button asChild size="xs">
                      <Link href={`/mobile/workspace?version=${v.id}`}>Open Workspace</Link>
                    </Button>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
