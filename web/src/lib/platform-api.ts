import { http } from "@/lib/api";

export interface PlatformUser {
  id: string;
  username?: string;
  email: string;
  display_name: string;
  role: "admin" | "operator";
  status: "active" | "suspended";
  email_verified: boolean;
  credit_balance_micros: number;
  reserved_balance_micros: number;
  created_at: string;
  updated_at: string;
}

export interface CreditTransaction {
  id: number;
  user_id: string;
  tx_type: string;
  amount_micros: number;
  balance_after_micros: number;
  description: string;
  payment_id?: number;
  task_id?: number;
  created_at: string;
}

export interface PublicUsageEvent {
  id: number;
  task_id?: number;
  model: string;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  user_charge_micros: number;
  provider_cost_micros?: number;
  gross_margin_micros?: number;
  user_id?: string;
  created_at: string;
}

export interface ModelPricing {
  id: number;
  model_pattern: string;
  input_per_1m_micros: number;
  output_per_1m_micros: number;
  cached_input_per_1m_micros: number;
  multiplier: number;
  version: number;
  active: boolean;
  created_at: string;
}

export interface PaymentRecord {
  id: number;
  user_id: string;
  amount_micros: number;
  status: string;
  provider: string;
  provider_ref?: string;
  checkout_url?: string;
  created_at: string;
  completed_at?: string;
}

export interface CLIDevice {
  id: number;
  user_id: string;
  device_id: string;
  device_name: string;
  os: string;
  arch: string;
  status: "active" | "revoked";
  last_seen_at: string;
  created_at: string;
}

export interface AuditLog {
  id: number;
  actor_user_id: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: string;
  ip: string;
  created_at: string;
}

export function formatUSD(micros: number): string {
  return `$${(micros / 1_000_000).toFixed(2)}`;
}

export const platformApi = {
  me: () => http<{ user: PlatformUser; auth_mode: string }>("/platform/me"),
  syncAuth: () => http<{ user: PlatformUser }>("/platform/auth/sync", { method: "POST" }),
  billing: () =>
    http<{
      balance_micros: number;
      reserved_micros: number;
      min_purchase_usd: number;
      transactions: CreditTransaction[];
      usage: PublicUsageEvent[];
      payments: PaymentRecord[];
      pricing: ModelPricing[];
      stripe_configured: boolean;
      sandbox_enabled: boolean;
    }>("/platform/billing"),
  checkout: (amount_usd: number) =>
    http<{ payment: PaymentRecord; checkout_url?: string; sandbox?: boolean }>("/platform/payments/checkout", {
      method: "POST",
      body: JSON.stringify({ amount_usd }),
    }),
  sandboxComplete: (id: number) =>
    http<{ payment: PaymentRecord }>(`/platform/payments/${id}/sandbox-complete`, { method: "POST" }),
  devices: () => http<{ devices: CLIDevice[] }>("/platform/devices"),
  createConnectToken: () =>
    http<{ token: string; expires_at: string; command: string }>("/platform/devices/connect-token", {
      method: "POST",
    }),
  revokeDevice: (id: number) => http<{ ok: boolean }>(`/platform/devices/${id}/revoke`, { method: "POST" }),

  adminOverview: () =>
    http<{
      summary: {
        total_credits_sold_micros: number;
        total_user_charged_micros: number;
        total_provider_cost_micros: number;
        total_gross_margin_micros: number;
        total_user_balances_micros: number;
        pending_payments_count: number;
        failed_payments_count: number;
        active_users_count: number;
        active_cli_devices_count: number;
      };
      total_tasks: number;
      running_tasks: number;
      recent_audit: AuditLog[];
    }>("/admin/overview"),
  adminUsers: (q = "") => http<{ users: PlatformUser[] }>(`/admin/users?q=${encodeURIComponent(q)}`),
  adminCreateUser: (body: {
    username: string;
    password: string;
    email?: string;
    display_name?: string;
    role?: string;
    initial_credits_usd?: number;
  }) =>
    http<{ user: PlatformUser }>("/admin/users", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  adminGetUser: (id: string) =>
    http<{
      user: PlatformUser;
      transactions: CreditTransaction[];
      usage: PublicUsageEvent[];
      devices: CLIDevice[];
      tasks: Array<{ id: string; name?: string; description: string; status: string; created_at: string }>;
    }>(`/admin/users/${encodeURIComponent(id)}`),
  adminUpdateUser: (
    id: string,
    body: {
      username?: string;
      email?: string;
      display_name?: string;
      role?: string;
      status?: string;
      password?: string;
    },
  ) =>
    http<{ user: PlatformUser }>(`/admin/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  adminDeleteUser: (id: string) =>
    http<{ ok: boolean }>(`/admin/users/${encodeURIComponent(id)}`, { method: "DELETE" }),
  adminAdjustCredits: (id: string, amount_usd: number, description: string) =>
    http<{ balance_micros: number }>(`/admin/users/${encodeURIComponent(id)}/credits`, {
      method: "POST",
      body: JSON.stringify({ amount_usd, description }),
    }),
  adminCreateUserConnectToken: (id: string) =>
    http<{ token: string; expires_at: string; profile: string; command: string }>(
      `/admin/users/${encodeURIComponent(id)}/connect-token`,
      { method: "POST" },
    ),
  adminAddUserDevice: (id: string, body: { device_name?: string; os?: string; arch?: string }) =>
    http<{ device: CLIDevice; device_token: string }>(`/admin/users/${encodeURIComponent(id)}/devices`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  adminGetUserScope: (id: string) =>
    http<{ scope: UserScope }>(`/admin/users/${encodeURIComponent(id)}/scope`),
  adminSetUserScope: (id: string, body: { restricted: boolean; entries: string[]; blocked_commands: string[] }) =>
    http<{ scope: UserScope }>(`/admin/users/${encodeURIComponent(id)}/scope`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  adminOpenInvestigation: (body: { kind: string; value: string; case_ref: string; reason: string }) =>
    http<{ conversation_id: number; message: string }>("/admin/investigations", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  adminEmergencyStop: () => http<{ stopped: boolean }>("/admin/emergency-stop"),
  adminSetEmergencyStop: (stopped: boolean) =>
    http<{ stopped: boolean; paused_tasks: number }>("/admin/emergency-stop", {
      method: "POST",
      body: JSON.stringify({ stopped }),
    }),
  myDomains: () => http<{ restricted: boolean; entries: string[] }>("/platform/domains"),
  verifyDomain: (domain: string, verify: boolean) =>
    http<{ domain: string; record_name: string; record_value: string; verified: boolean }>("/platform/domains", {
      method: "POST",
      body: JSON.stringify({ domain, verify }),
    }),
  adminBilling: () =>
    http<{
      summary: {
        total_credits_sold_micros: number;
        total_user_charged_micros: number;
        total_provider_cost_micros: number;
        total_gross_margin_micros: number;
        total_user_balances_micros: number;
        pending_payments_count: number;
        failed_payments_count: number;
        active_users_count: number;
        active_cli_devices_count: number;
      };
      payments: PaymentRecord[];
      transactions: CreditTransaction[];
      usage: PublicUsageEvent[];
      pricing: ModelPricing[];
    }>("/admin/billing"),
  adminUpsertPricing: (body: {
    model_pattern: string;
    input_per_1m_usd: number;
    output_per_1m_usd: number;
    cached_input_per_1m_usd: number;
    multiplier: number;
  }) =>
    http<{ pricing: ModelPricing }>("/admin/pricing", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  adminTasks: () => http<{ tasks: Array<{ id: string; name?: string; description: string; status: string; owner_user_id?: string; created_at: string }> }>("/admin/tasks"),
  adminCancelTask: (id: string) => http<{ ok: boolean }>(`/admin/tasks/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  adminDevices: () => http<{ devices: CLIDevice[] }>("/admin/devices"),
  adminRevokeDevice: (id: number) => http<{ ok: boolean }>(`/admin/devices/${id}/revoke`, { method: "POST" }),
  adminDeleteDevice: (id: number) => http<{ ok: boolean }>(`/admin/devices/${id}`, { method: "DELETE" }),
  adminAuditLogs: () => http<{ logs: AuditLog[] }>("/admin/audit-logs"),
  systemToolkitStatus: () => http<ToolkitReport>("/system/toolkit"),
  systemToolkitInstall: (body: { tools?: string[]; sudo_password?: string }) =>
    http<{ report: ToolkitReport; logs: string[] }>("/system/toolkit/install", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

export interface UserScope {
  user_id: string;
  restricted: boolean;
  entries: string[];
  blocked_commands: string[];
}

export interface ToolkitItemStatus {
  binary: string;
  category: string;
  description: string;
  installed: boolean;
  source: string;
  resolved_path?: string;
}

export interface ToolkitReport {
  total: number;
  installed_count: number;
  missing_count: number;
  installed: string[];
  missing: string[];
  items: ToolkitItemStatus[];
}

