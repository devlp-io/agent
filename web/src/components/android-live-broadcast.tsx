"use client";

import * as React from "react";

import {
  ActivityIcon,
  BotIcon,
  BugIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CompassIcon,
  FlaskConicalIcon,
  LayersIcon,
  LightbulbIcon,
  RadioIcon,
  RefreshCwIcon,
  SparklesIcon,
  TargetIcon,
  WrenchIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api, sseUrl } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Activity, Conversation, Finding, Task, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type FilterKey = "all" | "agents" | "goals" | "intel" | "vulns" | "auto";

type BroadcastItem = {
  id: string;
  tsMs: number;
  tsLabel: string;
  category: Exclude<FilterKey, "all">;
  badge: string;
  badgeTone: string;
  actor: string;
  title: string;
  subtitle?: string;
  status?: string;
  tool?: string;
  isError?: boolean;
  rawDetail?: string;
  seq?: number;
};

function parseTsMs(ts?: string): number {
  if (!ts) return 0;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : 0;
}

function fmtClock(ts?: string): string {
  const ms = parseTsMs(ts);
  if (!ms) return "";
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function nodeSummary(n: TaskNode): string {
  const raw = (n.payload ?? "").trim();
  if (!raw) return `${n.type} #${n.id}`;
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>;
    for (const k of ["summary", "text", "name", "description", "body", "title"]) {
      const v = obj[k];
      if (typeof v === "string" && v.trim()) return v.trim();
    }
    return raw;
  } catch {
    return raw;
  }
}

function prettyJson(raw?: string): string {
  if (!raw) return "";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function workerLabel(worker: string): string {
  if (!worker) return "System";
  if (worker === "planner") return "Planner";
  if (worker === "mainagent" || worker === "main") return "Main Agent";
  if (worker === "auto") return "Auto";
  if (worker.startsWith("intent#")) return `Worker #${worker.slice(7)}`;
  if (worker.startsWith("work#")) return `Worker ${worker.slice(4)}`;
  return worker;
}

const NODE_STYLE: Record<string, { label: string; category: Exclude<FilterKey, "all">; tone: string }> = {
  goal: {
    label: "Goal",
    category: "goals",
    tone: "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  },
  intent: {
    label: "Intent",
    category: "goals",
    tone: "border-blue-500/30 bg-blue-500/15 text-blue-600 dark:text-blue-400",
  },
  fact: {
    label: "Fact",
    category: "intel",
    tone: "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400",
  },
  hint: {
    label: "Hint",
    category: "intel",
    tone: "border-violet-500/30 bg-violet-500/15 text-violet-600 dark:text-violet-400",
  },
  finding: {
    label: "Vulnerability",
    category: "vulns",
    tone: "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-400",
  },
  digest: {
    label: "Digest",
    category: "intel",
    tone: "border-teal-500/30 bg-teal-500/15 text-teal-600 dark:text-teal-400",
  },
};

export function AndroidLiveBroadcast({ taskId }: { taskId?: string }) {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [selectedTaskId, setSelectedTaskId] = React.useState<string>(() => taskId ?? "");
  const [activities, setActivities] = React.useState<Activity[]>([]);
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [autoConvs, setAutoConvs] = React.useState<Conversation[]>([]);
  const [autoMsgs, setAutoMsgs] = React.useState<Activity[]>([]);
  const [filter, setFilter] = React.useState<FilterKey>("all");
  const [live, setLive] = React.useState(true);
  const [loading, setLoading] = React.useState(false);
  const [expanded, setExpanded] = React.useState<Record<string, string>>({});

  React.useEffect(() => {
    if (taskId) setSelectedTaskId(taskId);
  }, [taskId]);

  const loadTasksAndAuto = React.useCallback(async () => {
    try {
      const [taskRes, convList] = await Promise.all([
        taskId ? api.task(taskId).then((t) => ({ tasks: [t], active: t.id })).catch(() => ({ tasks: [] as Task[], active: "" })) : api.tasks().catch(() => ({ tasks: [] as Task[], active: "" })),
        api.conversations().catch(() => [] as Conversation[]),
      ]);
      const list = taskRes.tasks ?? [];
      setTasks(list);
      if (!taskId && list.length > 0) {
        setSelectedTaskId((cur) => {
          if (cur && list.some((t) => t.id === cur)) return cur;
          const running = list.find((t) => t.status === "running");
          const apk = list.find((t) => (t.apk_files?.length ?? 0) > 0 || /apk|android|mobile/i.test(t.name || t.description));
          return running?.id ?? apk?.id ?? list[0].id;
        });
      }

      if (!taskId) {
        const autos = (convList ?? []).filter((c) => c.agent_key === "auto" || c.running);
        setAutoConvs(autos);
        const targetConv = autos.find((c) => c.running) ?? autos[0];
        if (targetConv) {
          const msgRes = await api.conversationMessages(targetConv.id, 0).catch(() => null);
          if (msgRes) {
            setAutoMsgs(msgRes.items.slice(-25));
          }
        }
      } else {
        setAutoConvs([]);
        setAutoMsgs([]);
      }
    } catch {
      // best-effort background refresh
    }
  }, [taskId]);

  const loadTaskFeed = React.useCallback(async () => {
    if (!selectedTaskId) return;
    setLoading(true);
    try {
      const [actRes, nodeRes, findRes] = await Promise.all([
        api.activity(selectedTaskId, { limit: 80 }).catch(() => ({ items: [] as Activity[], cursor: 0 })),
        api.explorationNodes(selectedTaskId, { page: 1, size: 60 }).catch(() => null),
        api.findings(selectedTaskId).catch(() => [] as Finding[]),
      ]);
      setActivities(actRes.items ?? []);
      setNodes(nodeRes?.items ?? []);
      setFindings(findRes ?? []);
    } finally {
      setLoading(false);
    }
  }, [selectedTaskId]);

  React.useEffect(() => {
    void loadTasksAndAuto();
  }, [loadTasksAndAuto]);

  React.useEffect(() => {
    void loadTaskFeed();
  }, [loadTaskFeed]);

  // Real-time SSE for task activity when live=true
  React.useEffect(() => {
    if (!live || !selectedTaskId) return;
    let es: EventSource | null = null;
    try {
      es = new EventSource(sseUrl(`/exploration/activity/stream?task=${encodeURIComponent(selectedTaskId)}`));
      es.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(ev.data) as Activity;
          if (parsed && typeof parsed.seq === "number") {
            setActivities((prev) => {
              if (prev.some((x) => x.seq === parsed.seq)) return prev;
              return [...prev, parsed].slice(-120);
            });
          }
        } catch {
          // ignore keepalive/non-activity frames
        }
      };
    } catch {
      // SSE unavailable, interval polling still runs
    }
    return () => {
      es?.close();
    };
  }, [live, selectedTaskId]);

  // Periodic refresh for nodes, findings, and Auto agent conversations
  React.useEffect(() => {
    if (!live) return;
    return setVisibleInterval(() => {
      void loadTasksAndAuto();
      void loadTaskFeed();
    }, 3500);
  }, [live, loadTasksAndAuto, loadTaskFeed]);

  const activeTask = tasks.find((t) => t.id === selectedTaskId);

  const items = React.useMemo<BroadcastItem[]>(() => {
    const out: BroadcastItem[] = [];

    for (const a of activities) {
      if (a.kind === "usage" || !a.summary?.trim()) continue;
      const wLabel = workerLabel(a.worker);
      const isPlanner = a.worker === "planner";
      const isMain = a.worker === "mainagent" || a.worker === "main";
      out.push({
        id: `act-${a.seq}`,
        seq: a.seq,
        tsMs: parseTsMs(a.ts),
        tsLabel: fmtClock(a.ts),
        category: "agents",
        badge: wLabel,
        badgeTone: a.is_error
          ? "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-400"
          : isPlanner
            ? "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-400"
            : isMain
              ? "border-indigo-500/30 bg-indigo-500/15 text-indigo-600 dark:text-indigo-400"
              : "border-cyan-500/30 bg-cyan-500/15 text-cyan-600 dark:text-cyan-400",
        actor: wLabel,
        title: a.summary,
        tool: a.tool,
        status: a.kind,
        isError: a.is_error,
        rawDetail: a.detail,
      });
    }

    for (const n of nodes) {
      const kind = n.type === "fact" && n.state === "origin" ? "fact" : n.type;
      const meta = NODE_STYLE[kind] ?? NODE_STYLE.fact;
      out.push({
        id: `node-${n.id}`,
        tsMs: parseTsMs(n.ts),
        tsLabel: fmtClock(n.ts),
        category: meta.category,
        badge: meta.label,
        badgeTone: meta.tone,
        actor: n.origin || "agent",
        title: nodeSummary(n),
        status: n.state,
        rawDetail: prettyJson(n.payload),
      });
    }

    for (const f of findings) {
      const sev = (f.severity || "info").toLowerCase();
      const sevTone =
        sev === "critical" || sev === "high"
          ? "border-rose-500/40 bg-rose-500/20 text-rose-600 dark:text-rose-300"
          : sev === "medium"
            ? "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-300"
            : "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-300";
      out.push({
        id: `find-${f.id}`,
        tsMs: parseTsMs(f.ts),
        tsLabel: fmtClock(f.ts),
        category: "vulns",
        badge: `Vuln · ${sev.toUpperCase()}`,
        badgeTone: sevTone,
        actor: "Finding",
        title: f.name || f.vulnclass || `Finding #${f.id}`,
        subtitle: [f.vulnclass, f.status].filter(Boolean).join(" · "),
        status: f.status,
        rawDetail: prettyJson(JSON.stringify(f)),
      });
    }

    if (!taskId) {
      const latestAuto = autoConvs.find((c) => c.running) ?? autoConvs[0];
      for (const m of autoMsgs) {
        if (m.kind === "usage" || !m.summary?.trim()) continue;
        out.push({
          id: `auto-${m.seq}`,
          tsMs: parseTsMs(m.ts),
          tsLabel: fmtClock(m.ts),
          category: "auto",
          badge: latestAuto?.running ? "Auto · Live" : "Auto",
          badgeTone: "border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-600 dark:text-fuchsia-400",
          actor: latestAuto?.title || "Auto Assistant",
          title: m.summary,
          tool: m.tool,
          status: m.kind,
          isError: m.is_error,
          rawDetail: m.detail,
        });
      }
    }

    return out
      .filter((it) => filter === "all" || it.category === filter)
      .sort((a, b) => b.tsMs - a.tsMs)
      .slice(0, 120);
  }, [activities, nodes, findings, autoMsgs, autoConvs, filter, taskId]);

  const counts = React.useMemo(() => {
    const goals = nodes.filter((n) => n.type === "goal").length;
    const intents = nodes.filter((n) => n.type === "intent").length;
    const hintsFacts = nodes.filter((n) => n.type === "hint" || n.type === "fact" || n.type === "digest").length;
    const vulns = findings.length;
    const workers = new Set(activities.map((a) => a.worker).filter(Boolean)).size;
    return { goals, intents, hintsFacts, vulns, workers, autoRunning: autoConvs.some((c) => c.running) };
  }, [nodes, findings, activities, autoConvs]);

  async function toggleExpand(item: BroadcastItem) {
    if (expanded[item.id] !== undefined) {
      setExpanded((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
      return;
    }
    let body = item.rawDetail ?? item.title;
    if (item.seq && !item.rawDetail && selectedTaskId) {
      try {
        const d = await api.activityDetail(item.seq, selectedTaskId);
        if (d.detail) body = prettyJson(d.detail);
      } catch {
        // fallback to summary
      }
    }
    setExpanded((prev) => ({ ...prev, [item.id]: body || item.title }));
  }

  return (
    <Card className="flex h-full flex-col">
      <CardHeader className="gap-2 pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <RadioIcon className={cn("size-4", live ? "animate-pulse text-emerald-500" : "text-muted-foreground")} />
              Visual Operations Broadcast
            </CardTitle>
            <CardDescription className="text-xs">
              Live actions from Planner, Workers, Main Agent & Auto alongside Goals, Intents, Hints, Facts, and Vulnerabilities.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {!taskId && tasks.length > 0 && (
              <Select value={selectedTaskId} onValueChange={setSelectedTaskId}>
                <SelectTrigger className="h-8 w-56 text-xs">
                  <SelectValue placeholder="Select task" />
                </SelectTrigger>
                <SelectContent>
                  {tasks.slice(0, 20).map((t) => (
                    <SelectItem key={t.id} value={t.id} className="text-xs">
                      #{t.id} · {t.status === "running" ? "[Live] " : ""}{t.name || t.description}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            <Button size="sm" variant={live ? "default" : "outline"} className="h-8 text-xs" onClick={() => setLive((v) => !v)}>
              {live ? "Live Stream On" : "Paused"}
            </Button>
            <Button size="icon" variant="outline" className="size-8" onClick={() => { void loadTasksAndAuto(); void loadTaskFeed(); }}>
              <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            </Button>
          </div>
        </div>

        {/* Live Telemetry Summary Strip */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <Badge variant="outline" className="gap-1 text-[11px]">
            <BotIcon className="size-3 text-sky-500" />
            {activeTask?.in_flight ?? 0} Active / {counts.workers} Agents
          </Badge>
          <Badge variant="outline" className="gap-1 text-[11px]">
            <TargetIcon className="size-3 text-emerald-500" />
            Goals {activeTask?.goals_met ?? 0}/{activeTask?.goals_total ?? counts.goals}
          </Badge>
          <Badge variant="outline" className="gap-1 text-[11px]">
            <CompassIcon className="size-3 text-blue-500" />
            Intents {counts.intents}
          </Badge>
          <Badge variant="outline" className="gap-1 text-[11px]">
            <LightbulbIcon className="size-3 text-violet-500" />
            Hints & Facts {counts.hintsFacts}
          </Badge>
          <Badge variant="outline" className="gap-1 text-[11px]">
            <BugIcon className="size-3 text-rose-500" />
            Vulns {counts.vulns}
          </Badge>
          {counts.autoRunning && (
            <Badge className="gap-1 bg-fuchsia-600 text-[11px] text-white">
              <SparklesIcon className="size-3" /> Auto Running
            </Badge>
          )}
        </div>

        {/* Filter Pills */}
        <div className="flex flex-wrap gap-1 pt-1">
          {(
            [
              { key: "all", label: "All Feed", icon: LayersIcon },
              { key: "agents", label: "Agents & Workers", icon: ActivityIcon },
              { key: "goals", label: "Goals & Intents", icon: TargetIcon },
              { key: "intel", label: "Hints & Facts", icon: FlaskConicalIcon },
              { key: "vulns", label: "Vulnerabilities", icon: BugIcon },
              ...(!taskId ? [{ key: "auto" as const, label: "Auto Agent", icon: SparklesIcon }] : []),
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            return (
              <Button
                key={tab.key}
                size="sm"
                variant={filter === tab.key ? "secondary" : "ghost"}
                className="h-7 gap-1 px-2.5 text-xs"
                onClick={() => setFilter(tab.key)}
              >
                <Icon className="size-3" />
                {tab.label}
              </Button>
            );
          })}
        </div>
      </CardHeader>

      <CardContent className="flex-1 overflow-hidden pt-0">
        {items.length === 0 ? (
          <div className="flex h-64 items-center justify-center rounded-lg border border-dashed text-xs text-muted-foreground">
            {selectedTaskId
              ? "No broadcast events in this filter yet — start or resume a task to watch live actions."
              : "No active task selected. Create a task or chat with Auto to see live visual broadcast."}
          </div>
        ) : (
          <div className="flex max-h-[540px] flex-col gap-1.5 overflow-y-auto pr-1">
            {items.map((item) => {
              const isOpen = expanded[item.id] !== undefined;
              return (
                <div
                  key={item.id}
                  className={cn(
                    "rounded-md border px-2.5 py-2 text-xs transition-colors hover:bg-muted/30",
                    item.isError && "border-rose-500/40 bg-rose-500/5",
                  )}
                >
                  <button
                    type="button"
                    onClick={() => void toggleExpand(item)}
                    className="flex w-full items-start gap-2 text-left"
                  >
                    <span className="mt-0.5 text-muted-foreground">
                      {isOpen ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={cn("inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium", item.badgeTone)}>
                          {item.badge}
                        </span>
                        {item.tool && (
                          <span className="inline-flex items-center gap-1 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground">
                            <WrenchIcon className="size-2.5" />
                            {item.tool}
                          </span>
                        )}
                        {item.status && item.status !== "text" && (
                          <span className="rounded bg-muted/60 px-1.5 py-0.5 text-[10px] text-muted-foreground">
                            {item.status}
                          </span>
                        )}
                        {item.tsLabel && <span className="ml-auto font-mono text-[10px] text-muted-foreground">{item.tsLabel}</span>}
                      </div>
                      <p className="mt-1 line-clamp-2 break-words leading-snug text-foreground/95">{item.title}</p>
                      {item.subtitle && <p className="mt-0.5 text-[11px] text-muted-foreground">{item.subtitle}</p>}
                    </div>
                  </button>
                  {isOpen && (
                    <pre className="mt-2 max-h-48 overflow-auto rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                      {expanded[item.id]}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
