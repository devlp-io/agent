"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { ActivityIcon, ArrowRightIcon, CircleDotIcon, PauseCircleIcon, StopCircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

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
  const [open, setOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);

  React.useEffect(() => {
    let cancelled = false;
    const load = () => {
      if (typeof document !== "undefined" && document.hidden) return;
      api
        .tasks()
        .then((res) => {
          if (!cancelled) setTasks(res.tasks ?? []);
        })
        .catch(() => {});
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

  const live = tasks.filter(isLiveTask);
  const stopped = tasks.filter(isStoppedTask);
  const ordered = React.useMemo(() => {
    const rest = tasks.filter((t) => !isLiveTask(t) && !isStoppedTask(t));
    return [...live, ...stopped, ...rest].slice(0, 6);
  }, [tasks, live, stopped]);

  const hasLive = live.length > 0;
  const hasStopped = !hasLive && stopped.length > 0;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          title="Operator Operations Guide — click to view live or stopped tasks"
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
            hasLive
              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-500 hover:bg-emerald-500/20"
              : hasStopped
                ? "border-amber-500/35 bg-amber-500/10 text-amber-500 hover:bg-amber-500/20"
                : "border-border bg-muted/40 text-muted-foreground hover:text-foreground",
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
  );
}
