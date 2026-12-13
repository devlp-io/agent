"use client";

import { auth } from "@/lib/auth";

export interface MobileToolStatus {
  binary: string;
  category: string;
  description: string;
  installed: boolean;
  source: string;
  resolved_path?: string;
}

export interface MobileApplication {
  id: number;
  package_name: string;
  app_name: string;
  company_id?: number;
  description: string;
  version_count?: number;
  finding_count?: number;
  created_at: string;
  updated_at: string;
}

export interface MobileAppVersion {
  id: number;
  app_id: number;
  package_name?: string;
  app_name?: string;
  version_name: string;
  version_code: string;
  min_sdk: number;
  target_sdk: number;
  sha256: string;
  file_size: number;
  original_apk_path: string;
  unpacked_dir?: string;
  jadx_dir?: string;
  manifest_json: {
    package_name?: string;
    app_label?: string;
    debuggable?: boolean;
    allow_backup?: boolean;
    uses_cleartext_traffic?: boolean;
    network_security_config?: string;
    permissions?: string[];
    custom_permissions?: string[];
    decoded_xml?: string;
  };
  components_json: {
    activities?: MobileComponent[];
    services?: MobileComponent[];
    receivers?: MobileComponent[];
    providers?: MobileComponent[];
    deep_links?: Array<{ component: string; scheme: string; host?: string; path?: string }>;
    native_libs?: string[];
    abis?: string[];
  };
  signing_json: {
    v1_present?: boolean;
    v2_present?: boolean;
    cert_files?: string[];
    cert_details?: string;
    is_debug_cert?: boolean;
    sha256_digest?: string;
  };
  static_summary_json: {
    dex_count?: number;
    resource_count?: number;
    asset_count?: number;
    secrets?: Array<{ kind: string; file: string; match: string; severity: string; confidence: string }>;
  };
  status: string;
  created_at: string;
  updated_at: string;
}

export interface MobileComponent {
  type: string;
  name: string;
  exported?: boolean;
  permission?: string;
  has_filter?: boolean;
  actions?: string[];
  schemes?: string[];
}

export interface MobileEndpoint {
  id: number;
  version_id: number;
  app_id: number;
  url: string;
  scheme: string;
  host: string;
  path: string;
  source_file: string;
  source_type: string;
  classification: string;
  confidence: string;
  observed_in_traffic: boolean;
  approved_for_web: boolean;
  shared_asset_id?: number;
  shared_task_id?: number;
  created_at: string;
}

export interface MobileModification {
  id: number;
  version_id: number;
  app_id: number;
  name: string;
  notes: string;
  patch_count: number;
  patches_json: Array<{ file: string; summary: string; old_len: number; new_len: number; updated_at: string }>;
  rebuild_status: string;
  rebuild_log: string;
  output_apk_path: string;
  output_sha256: string;
  signed_apk_path: string;
  signed_sha256: string;
  signing_info_json: { alias?: string; verify?: string; note?: string };
  diff_summary_json: {
    original_sha256?: string;
    modified_sha256?: string;
    hash_changed?: boolean;
    added_permissions?: string[];
    removed_permissions?: string[];
    debuggable_changed?: boolean;
    allow_backup_changed?: boolean;
    cleartext_changed?: boolean;
    changed_files?: string[];
  };
  installed_device: string;
  created_at: string;
  updated_at: string;
}

export interface MobileFindingLink {
  id: number;
  version_id: number;
  finding_id: number;
  vuln_class: string;
  name: string;
  severity: string;
  status: string;
  summary: string;
  masvs_id: string;
  cwe: string;
  component: string;
  endpoint: string;
  tool: string;
  evidence_json: { evidence?: string; remediation?: string; cwe?: string; masvs?: string };
  created_at: string;
}

export interface MobileLiveDevice {
  serial: string;
  state: string;
  model: string;
  android_version: string;
  abi: string;
  is_rooted: boolean;
  frida_available: boolean;
}

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL ?? "").replace(/\/+$/, "");

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const token = auth.getToken();
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!res.ok) {
    let msg = `${res.status}`;
    try {
      const data = (await res.json()) as { error?: string };
      if (data.error) msg = data.error;
    } catch {
      /* keep status */
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const mobileApi = {
  overview: () =>
    req<{
      beta: boolean;
      apps_count: number;
      versions_count: number;
      findings_count: number;
      endpoints_count: number;
      shared_endpoints: number;
      devices_count: number;
      tools: MobileToolStatus[];
    }>("/api/mobile/overview"),

  listApps: () =>
    req<{ applications: MobileApplication[]; versions: MobileAppVersion[] }>("/api/mobile/apps"),

  deleteApp: (id: number) =>
    req<{ deleted: number }>(`/api/mobile/apps/${id}`, { method: "DELETE" }),

  uploadAPK: (file: File, appName?: string, description?: string) => {
    const fd = new FormData();
    fd.append("file", file);
    if (appName?.trim()) fd.append("app_name", appName.trim());
    if (description?.trim()) fd.append("description", description.trim());
    return req<{ application: MobileApplication; version: MobileAppVersion }>("/api/mobile/apps/upload", {
      method: "POST",
      body: fd,
    });
  },

  importFromDevice: (serial: string, packageName: string) =>
    req<{ application: MobileApplication; version: MobileAppVersion }>("/api/mobile/apps/import-device", {
      method: "POST",
      body: JSON.stringify({ serial, package_name: packageName }),
    }),

  getVersion: (vid: number) =>
    req<{
      application: MobileApplication;
      version: MobileAppVersion;
      endpoints: MobileEndpoint[];
      modifications: MobileModification[];
      findings: MobileFindingLink[];
    }>(`/api/mobile/versions/${vid}`),

  decompileVersion: (vid: number) =>
    req<{ status: Record<string, string>; unpacked_dir: string; jadx_dir: string; log: string }>(
      `/api/mobile/versions/${vid}/decompile`,
      { method: "POST" },
    ),

  listFiles: (vid: number, scope = "unpacked", q = "") =>
    req<{ root: string; scope: string; files: Array<{ path: string; size: number }> }>(
      `/api/mobile/versions/${vid}/files?scope=${encodeURIComponent(scope)}&q=${encodeURIComponent(q)}`,
    ),

  readFile: (vid: number, path: string, scope = "unpacked") =>
    req<{ path: string; content: string }>(
      `/api/mobile/versions/${vid}/file?scope=${encodeURIComponent(scope)}&path=${encodeURIComponent(path)}`,
    ),

  aiAnalyzeCode: (vid: number, filePath: string, code: string, question?: string) =>
    req<{ analysis: string }>(`/api/mobile/versions/${vid}/ai-analyze`, {
      method: "POST",
      body: JSON.stringify({ file_path: filePath, code, question }),
    }),

  createModification: (vid: number, name: string, notes = "") =>
    req<MobileModification>(`/api/mobile/versions/${vid}/modifications`, {
      method: "POST",
      body: JSON.stringify({ name, notes }),
    }),

  applyPatch: (mid: number, filePath: string, content: string, summary: string) =>
    req<MobileModification>(`/api/mobile/modifications/${mid}/patch`, {
      method: "POST",
      body: JSON.stringify({ file_path: filePath, content, summary }),
    }),

  rebuildModification: (mid: number) =>
    req<MobileModification>(`/api/mobile/modifications/${mid}/rebuild`, { method: "POST" }),

  signModification: (mid: number) =>
    req<MobileModification>(`/api/mobile/modifications/${mid}/sign`, { method: "POST" }),

  shareEndpointWeb: (eid: number, versionId: number, launchTask: boolean) =>
    req<{ shared: boolean; company_id: number; task_id?: number; host: string }>(
      `/api/mobile/endpoints/${eid}/share-web`,
      { method: "POST", body: JSON.stringify({ version_id: versionId, launch_task: launchTask }) },
    ),

  launchAssessment: (vid: number, scopeNotes: string, device = "") =>
    req<{ task: { id: string; description: string } }>(`/api/mobile/versions/${vid}/assess`, {
      method: "POST",
      body: JSON.stringify({ scope_notes: scopeNotes, device }),
    }),

  exportReport: (vid: number) =>
    req<{ markdown: string; filename: string }>(`/api/mobile/versions/${vid}/report`),

  listDevices: () =>
    req<{ adb_installed: boolean; live_devices: MobileLiveDevice[] | null; sessions: unknown[] }>(
      "/api/mobile/devices",
    ),

  deviceAction: (serial: string, body: Record<string, unknown>) =>
    req<Record<string, unknown>>(`/api/mobile/devices/${encodeURIComponent(serial)}/action`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
};
