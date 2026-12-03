"use client";

import * as React from "react";
import { createPortal } from "react-dom";
import { usePathname, useRouter } from "next/navigation";
import { ActivityIcon, ArrowRightIcon, CheckCircle2Icon, CircleDotIcon, PauseCircleIcon, SparklesIcon, StopCircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const GUIDE_SEEN_KEY = "somscan_ops_guide_seen";
const LAST_TASK_ID_KEY = "somscan_ops_last_seen_task_id";

function isLiveTask(t: Task): boolean {
  return (t.status === "running" || t.status === "created" || t.status === "queued") && !t.paused;
}

function isStoppedTask(t: Task): boolean {
  return !!t.paused || t.status === "failed" || t.status === "timeout";
}

function taskStatusBadge(t: Task) {
  if (isLiveTask(t)) {
    return (
      <Badge className="bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/20 px-1.5 py-0 text-[10px]">
        Live
      </Badge>
    );
  }
  if (t.paused) {
    return (
      <Badge variant="outline" className="border-amber-500/40 text-amber-500 px-1.5 py-0 text-[10px]">
        Paused
      </Badge>
    );
  }
  if (t.status === "failed" || t.status === "timeout") {
    return (
      <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
        {t.status}
      </Badge>
    );
  }
  if (t.status === "done") {
    return (
      <Badge className="bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 px-1.5 py-0 text-[10px]">
        Completed
      </Badge>
    );
  }
  return (
    <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
      {t.status}
    </Badge>
  );
}

export function LiveTasksGuide() {
  const router = useRouter();
  const pathname = usePathname();
  const isDashboard = pathname.replace(/\/+$/, "") === "/dashboard";

  const pillRef = React.useRef<HTMLButtonElement | null>(null);
  const [mounted, setMounted] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [spotlightOpen, setSpotlightOpen] = React.useState(false);
  const [spotlightReason, setSpotlightReason] = React.useState<"first" | "new-task">("first");
  const [pillRect, setPillRect] = React.useState<{ top: number; left: number; width: number; height: number; right: number; bottom: number } | null>(null);

  React.useEffect(() => {
    setMounted(true);
  }, []);

  React.useEffect(() => {
    let cancelled = false;
    const load = () => {
      if (typeof document !== "undefined" && document.hidden) return;
      api
        .tasks()
        .then((res) => {
          if (!cancelled) {
            setTasks(res.tasks ?? []);
            setLoaded(true);
          }
        })
        .catch(() => {
          if (!cancelled) setLoaded(true);
        });
    };
    load();
    const id = setInterval(load, 6000);
    const onVis = () => {
      if (!document.hidden) load();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      cancelled = true;
      clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, []);

  const newestTask = React.useMemo(() => {
    if (tasks.length === 0) return null;
    return [...tasks].sort((a, b) => Number(b.id) - Number(a.id))[0] ?? null;
  }, [tasks]);

  React.useEffect(() => {
    if (!loaded || !isDashboard) {
      setSpotlightOpen(false);
      return;
    }
    const seen = getLocalStorageValue(GUIDE_SEEN_KEY) === "1";
    const lastSeenTaskId = getLocalStorageValue(LAST_TASK_ID_KEY) ?? "";
    if (!seen) {
      setSpotlightReason("first");
      setSpotlightOpen(true);
      return;
    }
    if (newestTask && newestTask.id !== lastSeenTaskId) {
      setSpotlightReason("new-task");
      setSpotlightOpen(true);
    }
  }, [loaded, isDashboard, newestTask]);

  React.useEffect(() => {
    if (!spotlightOpen || !isDashboard) {
      setPillRect(null);
      return;
    }
    const measure = () => {
      const el = pillRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      setPillRect({ top: r.top, left: r.left, width: r.width, height: r.height, right: r.right, bottom: r.bottom });
    };
    measure();
    window.addEventListener("resize", measure);
    window.addEventListener("scroll", measure, true);
    return () => {
      window.removeEventListener("resize", measure);
      window.removeEventListener("scroll", measure, true);
    };
  }, [spotlightOpen, isDashboard, tasks.length]);

  const dismissSpotlight = React.useCallback(() => {
    setLocalStorageValue(GUIDE_SEEN_KEY, "1");
    if (newestTask) {
      setLocalStorageValue(LAST_TASK_ID_KEY, newestTask.id);
    }
    setSpotlightOpen(false);
  }, [newestTask]);

  const live = tasks.filter(isLiveTask);
  const paused = tasks.filter((t) => !!t.paused);
  const stopped = tasks.filter(isStoppedTask);
  const ordered = React.useMemo(() => {
    const rest = [...tasks.filter((t) => !isLiveTask(t))].sort((a, b) => Number(b.id) - Number(a.id));
    return [...live, ...rest].slice(0, 6);
  }, [tasks, live]);

  const hasLive = live.length > 0;
  const hasPaused = !hasLive && paused.length > 0;
  const hasCompleted = !hasLive && !hasPaused && newestTask?.status === "done";
  const hasStopped = !hasLive && !hasPaused && !hasCompleted && stopped.length > 0;

  const pillClasses = cn(
    "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
    hasLive
      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-500 hover:bg-emerald-500/20"
      : hasCompleted
        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15"
        : hasPaused || hasStopped
          ? "border-amber-500/35 bg-amber-500/10 text-amber-500 hover:bg-amber-500/20"
          : "border-border bg-muted/40 text-muted-foreground hover:text-foreground",
  );

  const pillContent = (
    <>
      <span
        className={cn(
          "size-1.5 rounded-full",
          hasLive
            ? "animate-pulse bg-emerald-500"
            : hasCompleted
              ? "bg-emerald-500"
              : hasPaused || hasStopped
                ? "bg-amber-500"
                : "bg-muted-foreground/60",
        )}
      />
      {hasLive
        ? `${live.length} Live`
        : hasPaused
          ? `${paused.length} Paused`
          : hasCompleted
            ? "Completed"
            : hasStopped
              ? `${stopped.length} Stopped`
              : "Idle"}
    </>
  );

  return (
    <>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <button
            ref={pillRef}
            type="button"
            title="Operator Operations Guide — click to view live or stopped tasks"
            onClick={() => {
              if (spotlightOpen) dismissSpotlight();
            }}
            className={pillClasses}
          >
            {pillContent}
          </button>
        </PopoverTrigger>
        <PopoverContent align="end" className="w-80 p-3">
          <div className="space-y-2.5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="flex items-center gap-1.5 text-xs font-semibold">
                  {hasLive ? (
                    <ActivityIcon className="size-3.5 text-emerald-500" />
                  ) : hasCompleted ? (
                    <CheckCircle2Icon className="size-3.5 text-emerald-500" />
                  ) : hasPaused || hasStopped ? (
                    <PauseCircleIcon className="size-3.5 text-amber-500" />
                  ) : (
                    <StopCircleIcon className="text-muted-foreground size-3.5" />
                  )}
                  Operator Operations Guide
                </p>
                <p className="text-muted-foreground mt-0.5 text-[11px]">
                  {hasLive
                    ? `${live.length} task(s) actively running. Click any task below to inspect live progress.`
                    : hasCompleted
                      ? "Latest assessment completed. Click any task below to review results."
                      : hasPaused || hasStopped
                        ? `No live tasks. ${paused.length || stopped.length} task(s) paused or stopped. Click to resume or inspect.`
                        : "No active tasks running right now."}
                </p>
              </div>
            </div>

            {ordered.length > 0 && (
              <div className="max-h-64 space-y-1.5 overflow-y-auto pr-0.5">
                {ordered.map((task) => (
                  <button
                    key={task.id}
                    type="button"
                    onClick={() => {
                      setOpen(false);
                      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
                    }}
                    className="bg-muted/30 hover:bg-muted flex w-full flex-col gap-1 rounded-md border p-2 text-left transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-medium">
                        #{task.id} · {task.name?.trim() || task.description || "Untitled task"}
                      </span>
                      {taskStatusBadge(task)}
                    </div>
                    <div className="text-muted-foreground flex items-center justify-between text-[10px]">
                      <span>
                        Goals: {task.goals_met ?? 0}/{task.goals_total ?? 0}
                        {typeof task.in_flight === "number" && task.in_flight > 0
                          ? ` · ${task.in_flight} worker(s) active`
                          : ""}
                      </span>
                      <span className="text-primary inline-flex items-center gap-0.5 font-medium">
                        Open <ArrowRightIcon className="size-2.5" />
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}

            <div className="flex items-center justify-between border-t pt-2">
              <span className="text-muted-foreground flex items-center gap-1 text-[10px]">
                <CircleDotIcon className="size-3" /> Updates every 6s
              </span>
              <div className="flex items-center gap-1">
                {isDashboard && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-xs"
                    onClick={() => {
                      setOpen(false);
                      setSpotlightReason("first");
                      setSpotlightOpen(true);
                    }}
                  >
                    Preview Guide
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-6 px-2 text-xs"
                  onClick={() => {
                    setOpen(false);
                    router.push("/function/tasks");
                  }}
                >
                  All Tasks
                  <ArrowRightIcon className="ml-1 size-3" />
                </Button>
              </div>
            </div>
          </div>
        </PopoverContent>
      </Popover>

      {mounted &&
        spotlightOpen &&
        isDashboard &&
        pillRect &&
        createPortal(
          <div className="fixed inset-0 z-[90]">
            {/* Full-screen blur backdrop covering the entire viewport */}
            <div
              className="fixed inset-0 bg-black/50 backdrop-blur-md transition-opacity"
              onClick={dismissSpotlight}
            />

            {/* Unblurred, highlighted Live/Stopped pill at its exact screen position */}
            <button
              type="button"
              onClick={() => {
                dismissSpotlight();
                setOpen(true);
              }}
              style={{
                top: pillRect.top,
                left: pillRect.left,
                width: pillRect.width,
                height: pillRect.height,
              }}
              className={cn(
                pillClasses,
                "bg-card fixed z-[100] justify-center shadow-xl ring-2 ring-primary ring-offset-2 ring-offset-background",
              )}
            >
              {pillContent}
            </button>

            {/* Single professional pointing tooltip directly below the pill */}
            <div
              style={{
                top: pillRect.bottom + 12,
                right: Math.max(16, window.innerWidth - pillRect.right),
              }}
              className="bg-popover text-popover-foreground border-border fixed z-[100] w-80 rounded-xl border p-4 shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div
                style={{ right: Math.max(12, pillRect.width / 2 - 6) }}
                className="bg-popover border-border absolute -top-1.5 size-3 rotate-45 border-l border-t"
              />
              <div className="flex items-center gap-2 text-sm font-semibold">
                <SparklesIcon className="text-primary size-4 shrink-0" />
                <span>{spotlightReason === "new-task" ? "New Task Active" : "Operations Status Guide"}</span>
              </div>
              <p className="text-muted-foreground mt-1.5 text-xs leading-relaxed">
                {spotlightReason === "new-task" && newestTask
                  ? `Task #${newestTask.id} (${newestTask.name?.trim() || newestTask.description}) is ${isLiveTask(newestTask) ? "running live" : newestTask.status}. Watch this pill to see if tasks are Live or Stopped, and click any task to jump straight in.`
                  : "This pill shows whether background tasks are Live, Stopped, or Idle. Click it anytime to view progress or jump directly to a task."}
              </p>

              {ordered.length > 0 && (
                <div className="mt-3 max-h-40 space-y-1.5 overflow-y-auto">
                  {ordered.slice(0, 3).map((task) => (
                    <button
                      key={task.id}
                      type="button"
                      onClick={() => {
                        dismissSpotlight();
                        router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
                      }}
                      className="bg-muted/40 hover:bg-muted flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left transition-colors"
                    >
                      <span className="truncate text-xs font-medium">
                        #{task.id} · {task.name?.trim() || task.description || "Untitled"}
                      </span>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {taskStatusBadge(task)}
                        <ArrowRightIcon className="text-muted-foreground size-3" />
                      </div>
                    </button>
                  ))}
                </div>
              )}

              <div className="mt-3 flex items-center justify-end gap-2 border-t pt-2.5">
                {newestTask && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 px-2.5 text-xs"
                    onClick={() => {
                      dismissSpotlight();
                      router.push(`/function/tasks/detail?id=${encodeURIComponent(newestTask.id)}`);
                    }}
                  >
                    Open #{newestTask.id}
                  </Button>
                )}
                <Button size="sm" className="h-7 px-4 text-xs" onClick={dismissSpotlight}>
                  OK
                </Button>
              </div>
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
