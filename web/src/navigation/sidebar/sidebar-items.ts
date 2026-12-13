import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Code2,
  Cpu,
  CreditCard,
  FolderOpen,
  FolderSync,
  Laptop,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Package,
  Plug,
  Radio,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Target,
  Terminal,
  Users,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon" | "beta";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Operations"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
      { id: "tasks", title: t("Tasks"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("Findings"), url: "/function/findings", icon: Bug },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Network },
    ],
  },
  {
    id: 5,
    label: "APK Pentesting (Beta)",
    items: [
      { id: "mobile-overview", title: "Mobile Overview", url: "/mobile", icon: Smartphone, badge: "beta" },
      { id: "mobile-apps", title: "Applications & APKs", url: "/mobile/apps", icon: Package },
      { id: "mobile-workspace", title: "APK Workspace & RE", url: "/mobile/workspace", icon: Code2 },
      { id: "mobile-devices", title: "Emulators & ADB", url: "/mobile/devices", icon: Cpu },
    ],
  },
  {
    id: 2,
    label: t("Telemetry & Workspace"),
    items: [
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity },
      { id: "commands", title: t("Tool Execution"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("LLM Recording"), url: "/function/llm-records", icon: Radio },
      { id: "sync", title: t("Asset Sync"), url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen },
      { id: "devices", title: t("Connected Devices"), url: "/function/devices", icon: Laptop },
      { id: "billing", title: t("Billing & Credits"), url: "/function/billing", icon: CreditCard },
    ],
  },
  {
    id: 3,
    label: t("Platform & Guardrails"),
    items: [
      { id: "llm", title: t("LLM"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agent"), url: "/system/agents", icon: Bot },
      { id: "mcp", title: t("MCP"), url: "/system/mcp", icon: Plug },
      { id: "skills", title: t("Skill"), url: "/system/skills", icon: Sparkles },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "notify", title: t("Notifications"), url: "/system/notify", icon: BellRing },
      { id: "intercept", title: t("Interception Rules"), url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: t("Asset Interception"), url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: t("Approval Records"), url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: t("Logs"), url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];

export const adminSidebarGroup: NavGroup = {
  id: 4,
  label: "Admin Console",
  items: [
    { id: "admin-overview", title: "Overview", url: "/admin", icon: ShieldCheck },
    { id: "admin-users", title: "Users", url: "/admin/users", icon: Users },
    { id: "admin-billing", title: "Billing & Pricing", url: "/admin/billing", icon: CreditCard },
    { id: "admin-tasks", title: "Platform Tasks", url: "/admin/tasks", icon: Target },
    { id: "admin-devices", title: "CLI Devices", url: "/admin/devices", icon: Laptop },
    { id: "admin-audit", title: "Audit Logs", url: "/admin/audit", icon: ScrollText },
  ],
};
