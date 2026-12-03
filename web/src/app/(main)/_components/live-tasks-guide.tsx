"use client";

import * as React from "react";
import { usePathname, useRouter } from "next/navigation";
import { ActivityIcon, ArrowRightIcon, CircleDotIcon, PauseCircleIcon, SparklesIcon, StopCircleIcon, XIcon } from "lucide-react";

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

  const [open, setOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [spotlightOpen, setSpotlightOpen] = React.useState(false);
  const [spotlightReason, setSpotlightReason] = React.useState<"first" | "new-task">("first");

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

  // Show the blurred spotlight guide only on /dashboard on first visit or when a new task appears.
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

  const dismissSpotlight = React.useCallback(() => {
    setLocalStorageValue(GUIDE_SEEN_KEY, "1");
    if (newestTask) {
      setLocalStorageValue(LAST_TASK_ID_KEY, newestTask.id);
    }
    setSpotlightOpen(false);
  }, [newestTask]);

  const live = tasks.filter(isLiveTask);
  const stopped = tasks.filter(isStoppedTask);
  const ordered = React.useMemo(() => {
    const rest = tasks.filter((t) => !isLiveTask(t) && !isStoppedTask(t));
    return [...live, ...stopped, ...rest].slice(0, 6);
  }, [tasks, live, stopped]);

  const hasLive = live.length > 0;
  const hasStopped = !hasLive && stopped.length > 0;

  return (
    <>
      {spotlightOpen && isDashboard && (
        <div
          className="fixed inset-0 z-40 bg-black/55 backdrop-blur-sm transition-opacity"
          onClick={dismissSpotlight}
        />
      )}

      <div className={cn("relative", spotlightOpen && isDashboard && "z-50")}>
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <button
              type="button"
              title="Operator Operations Guide — click to view live or stopped tasks"
              onClick={() => {
                if (spotlightOpen) dismissSpotlight();
              }}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
                hasLive
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-500 hover:bg-emerald-500/20"
                  : hasStopped
                    ? "border-amber-500/35 bg-amber-500/10 text-amber-500 hover:bg-amber-500/20"
                    : "border-border bg-muted/40 text-muted-foreground hover:text-foreground",
                spotlightOpen && isDashboard && "ring-primary ring-2 ring-offset-2 ring-offset-background shadow-lg",
              )}
            >
              <span
                className={cn(
                  "size-1.5 rounded-full",
                  hasLive
                    ? "animate-pulse bg-emerald-500"
                    : hasStopped
                      ? "bg-amber-500"
                      : "bg-muted-foreground/60",
                )}
              />
              {hasLive
                ? `${live.length} Live`
                : hasStopped
                  ? `${stopped.length} Stopped`
                  : "Idle"}
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-80 p-3">
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="flex items-center gap-1.5 text-xs font-semibold">
                    {hasLive ? (
                      <ActivityIcon className="size-3.5 text-emerald-500" />
                    ) : hasStopped ? (
                      <PauseCircleIcon className="size-3.5 text-amber-500" />
                    ) : (
                      <StopCircleIcon className="text-muted-foreground size-3.5" />
                    )}
                    Operator Operations Guide
                  </p>
                  <p className="text-muted-foreground mt-0.5 text-[11px]">
                    {hasLive
                      ? `${live.length} task(s) actively running. Click any task below to inspect live progress.`
                      : hasStopped
                        ? `No live tasks. ${stopped.length} task(s) paused or stopped. Click to resume or inspect.`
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
          </PopoverContent>
        </Popover>

        {/* Pointing tooltip anchored to the Live/Stopped pill on /dashboard */}
        {spotlightOpen && isDashboard && (
          <div className="bg-popover text-popover-foreground border-primary/40 absolute right-0 top-full z-50 mt-2.5 w-72 rounded-lg border p-3 shadow-2xl">
            <div className="bg-popover border-primary/40 absolute -top-1.5 right-5 size-3 rotate-45 border-l border-t" />
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold">
                <SparklesIcon className="text-primary size-3.5 shrink-0" />
                <span>{spotlightReason === "new-task" ? "New Task Detected" : "Live Operations Pill"}</span>
              </div>
              <button
                type="button"
                onClick={dismissSpotlight}
                aria-label="Dismiss guide"
                className="text-muted-foreground hover:text-foreground"
              >
                <XIcon className="size-3.5" />
              </button>
            </div>
            <p className="text-muted-foreground mt-1 text-[11px] leading-relaxed">
              {spotlightReason === "new-task" && newestTask
                ? `Task #${newestTask.id} (${newestTask.name?.trim() || newestTask.description}) is ${isLiveTask(newestTask) ? "running live" : newestTask.status}. Watch this pill anytime to see if tasks are Live or Stopped, and click to jump straight in.`
                : "Watch this pill to see at a glance whether tasks are Live, Stopped, or Idle. Click it anytime to view and jump directly to any task."}
            </p>
            <div className="mt-2.5 flex items-center justify-end gap-1.5">
              <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={dismissSpotlight}>
                Got it
              </Button>
              {newestTask && (
                <Button
                  size="sm"
                  className="h-7 px-2.5 text-xs"
                  onClick={() => {
                    dismissSpotlight();
                    router.push(`/function/tasks/detail?id=${encodeURIComponent(newestTask.id)}`);
                  }}
                >
                  Open #{newestTask.id}
                  <ArrowRightIcon className="ml-1 size-3" />
                </Button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Mid-screen task spotlight card (only on /dashboard while blurred) */}
      {spotlightOpen && isDashboard && ordered.length > 0 && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="bg-card text-card-foreground border-primary/30 pointer-events-auto w-full max-w-md rounded-xl border p-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold">
                {hasLive ? (
                  <ActivityIcon className="size-4 text-emerald-500" />
                ) : (
                  <PauseCircleIcon className="size-4 text-amber-500" />
                )}
                <span>{hasLive ? "Live & Active Tasks" : "Recent Tasks"}</span>
              </div>
              <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" onClick={dismissSpotlight}>
                Dismiss
              </Button>
            </div>
            <div className="max-h-60 space-y-1.5 overflow-y-auto">
              {ordered.slice(0, 4).map((task) => (
                <button
                  key={task.id}
                  type="button"
                  onClick={() => {
                    dismissSpotlight();
                    router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
                  }}
                  className="bg-muted/40 hover:bg-muted flex w-full flex-col gap-1 rounded-lg border p-2.5 text-left transition-colors"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium">
                      #{task.id} · {task.name?.trim() || task.description || "Untitled task"}
                    </span>
                    {taskStatusBadge(task)}
                  </div>
                  <div className="text-muted-foreground flex items-center justify-between text-[11px]">
                    <span>
                      Goals: {task.goals_met ?? 0}/{task.goals_total ?? 0}
                      {typeof task.in_flight === "number" && task.in_flight > 0
                        ? ` · ${task.in_flight} worker(s) active`
                        : ""}
                    </span>
                    <span className="text-primary inline-flex items-center gap-0.5 font-medium">
                      Navigate <ArrowRightIcon className="size-3" />
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
