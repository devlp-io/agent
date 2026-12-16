"use client";

import * as React from "react";

import { RefreshCw, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { platformApi, type PlatformUser } from "@/lib/platform-api";

export default function AdminScopePage() {
  const currentUser = useCurrentUser();
  const [users, setUsers] = React.useState<PlatformUser[]>([]);
  const [selected, setSelected] = React.useState<PlatformUser | null>(null);
  const selectedId = React.useRef("");
  const [restricted, setRestricted] = React.useState(false);
  const [entries, setEntries] = React.useState("");
  const [commands, setCommands] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const [stopped, setStopped] = React.useState<boolean | null>(null);

  React.useEffect(() => {
    if (currentUser.role !== "admin") return;
    platformApi
      .adminEmergencyStop()
      .then((d) => setStopped(d.stopped))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to read the emergency stop"));
    platformApi
      .adminUsers()
      .then((data) => setUsers(data.users ?? []))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load users"));
  }, [currentUser.role]);

  async function toggleStop() {
    const next = !stopped;
    if (next && !window.confirm("Stop all agents for every user?")) return;
    setError("");
    setNotice("");
    try {
      const result = await platformApi.adminSetEmergencyStop(next);
      setStopped(result.stopped);
      setNotice(
        result.stopped
          ? `All agents are stopped. ${result.paused_tasks} task(s) paused.`
          : "Agents may run again. Resume paused tasks from the Tasks page.",
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to change the emergency stop");
    }
  }

  async function open(user: PlatformUser) {
    selectedId.current = user.id;
    setSelected(user);
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const { scope } = await platformApi.adminGetUserScope(user.id);
      // A slower answer for a user clicked earlier must not fill this form.
      if (selectedId.current !== user.id) return;
      setRestricted(scope.restricted);
      setEntries(scope.entries.join("\n"));
      setCommands(scope.blocked_commands.join("\n"));
      setBusy(false);
    } catch (e) {
      // The form stays disabled, so an unread policy cannot be overwritten.
      if (selectedId.current === user.id) setError(e instanceof Error ? e.message : "Failed to load scope");
    }
  }

  async function save(nextRestricted: boolean) {
    if (!selected) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const { scope } = await platformApi.adminSetUserScope(selected.id, {
        restricted: nextRestricted,
        entries: entries.split(/[\s,]+/).filter(Boolean),
        blocked_commands: commands.split(/[\n,]+/).filter((c) => c.trim()),
      });
      setRestricted(scope.restricted);
      setEntries(scope.entries.join("\n"));
      setCommands(scope.blocked_commands.join("\n"));
      setNotice(scope.restricted ? `${selected.email} is now restricted.` : `${selected.email} may test any target.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save scope");
    } finally {
      setBusy(false);
    }
  }

  if (currentUser.role !== "admin") {
    return (
      <div className="flex items-center gap-2 p-6 text-muted-foreground">
        <ShieldAlert className="size-4" /> Admin privileges required.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Target Scope</h1>
        <p className="text-sm text-muted-foreground">Choose which targets each user and their agents may test.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Emergency stop</CardTitle>
          <CardDescription>
            {stopped ? "All agents are stopped." : "Stops every user's agents and refuses new tasks."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button variant={stopped ? "outline" : "destructive"} disabled={stopped === null} onClick={() => void toggleStop()}>
            {stopped ? "Allow agents again" : "Stop all agents"}
          </Button>
        </CardContent>
      </Card>
      {error && <p className="text-sm text-destructive">{error}</p>}
      {notice && <p className="text-sm text-emerald-600">{notice}</p>}
      <div className="grid gap-4 md:grid-cols-[18rem_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>Users</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1">
            {users.map((u) => (
              <Button
                key={u.id}
                variant={selected?.id === u.id ? "secondary" : "ghost"}
                className="h-auto w-full justify-start py-2 text-left"
                onClick={() => void open(u)}
              >
                <span className="min-w-0">
                  <span className="block truncate">{u.display_name || u.username || u.email}</span>
                  <span className="block truncate text-xs text-muted-foreground">{u.email}</span>
                </span>
              </Button>
            ))}
          </CardContent>
        </Card>
        {selected && (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                {selected.email}
                <Badge variant={restricted ? "destructive" : "secondary"}>{restricted ? "Restricted" : "Open"}</Badge>
              </CardTitle>
              <CardDescription>
                One entry per line: a domain (includes its subdomains), an IP or a CIDR. A restricted user with an empty
                list can test nothing.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Textarea
                rows={8}
                value={entries}
                disabled={busy}
                placeholder={"beco.so\n10.0.0.0/24"}
                onChange={(e) => setEntries(e.target.value)}
              />
              <div className="space-y-1">
                <p className="text-sm font-medium">Blocked commands</p>
                <p className="text-sm text-muted-foreground">
                  One per line, such as sqlmap or nmap -sU. They stay blocked even when the targets are open.
                </p>
                <Textarea
                  rows={5}
                  value={commands}
                  disabled={busy}
                  placeholder={"sqlmap\nhydra"}
                  onChange={(e) => setCommands(e.target.value)}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button disabled={busy} onClick={() => void save(true)}>
                  {busy && <RefreshCw className="size-4 animate-spin" />}
                  Restrict to this list
                </Button>
                <Button variant="outline" disabled={busy} onClick={() => void save(false)}>
                  Remove restriction
                </Button>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
