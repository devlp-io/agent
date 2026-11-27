"use client";

import * as React from "react";

import { RefreshCw, Search, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import { formatUSD, platformApi, type PlatformUser } from "@/lib/platform-api";

export default function AdminUsersPage() {
  const currentUser = useCurrentUser();
  const [users, setUsers] = React.useState<PlatformUser[]>([]);
  const [query, setQuery] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");
  const [creditInputs, setCreditInputs] = React.useState<Record<string, string>>({});

  const load = React.useCallback(async (q = query) => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.adminUsers(q);
      setUsers(data.users ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load users");
    } finally {
      setLoading(false);
    }
  }, [query]);

  React.useEffect(() => {
    if (currentUser.role === "admin") {
      void load("");
    } else {
      setLoading(false);
    }
  }, [load, currentUser.role]);

  async function toggleStatus(target: PlatformUser) {
    setError("");
    setNotice("");
    const nextStatus = target.status === "active" ? "suspended" : "active";
    try {
      await platformApi.adminUpdateUser(target.id, { status: nextStatus });
      setNotice(`Updated ${target.email} status to ${nextStatus}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update user status");
    }
  }

  async function toggleRole(target: PlatformUser) {
    setError("");
    setNotice("");
    const nextRole = target.role === "admin" ? "operator" : "admin";
    try {
      await platformApi.adminUpdateUser(target.id, { role: nextRole });
      setNotice(`Updated ${target.email} role to ${nextRole}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update user role");
    }
  }

  async function adjustCredits(target: PlatformUser) {
    const raw = creditInputs[target.id] ?? "";
    const amount = Number(raw);
    if (!Number.isFinite(amount) || amount === 0) {
      setError("Enter a non-zero USD adjustment amount.");
      return;
    }
    setError("");
    setNotice("");
    try {
      await platformApi.adminAdjustCredits(target.id, amount, `Admin adjustment by ${currentUser.email || "admin"}`);
      setCreditInputs((prev) => ({ ...prev, [target.id]: "" }));
      setNotice(`Adjusted credits for ${target.email} by ${amount >= 0 ? "+" : ""}$${amount.toFixed(2)}.`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to adjust credits");
    }
  }

  if (currentUser.role !== "admin") {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-destructive" />
              Admin Access Required
            </CardTitle>
            <CardDescription>Only administrators can manage platform users and roles.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">User Management</h1>
          <p className="text-sm text-muted-foreground">
            Search users, manage roles and suspension status, and adjust credit balances.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              className="w-64 pl-8"
              placeholder="Search email or name..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void load(query);
              }}
            />
          </div>
          <Button variant="outline" size="sm" onClick={() => void load(query)} disabled={loading}>
            <RefreshCw className="mr-2 h-4 w-4" />
            Search
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-300">
          {notice}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Registered Accounts ({users.length})</CardTitle>
          <CardDescription>Server-authoritative roles, status, and ledger balances.</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Verified</TableHead>
                <TableHead className="text-right">Balance</TableHead>
                <TableHead className="text-right">Adjust USD</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-center text-muted-foreground">
                    No users found.
                  </TableCell>
                </TableRow>
              ) : (
                users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell>
                      <div className="font-medium">{u.display_name || u.email}</div>
                      <div className="font-mono text-xs text-muted-foreground">{u.email}</div>
                    </TableCell>
                    <TableCell>
                      <Badge variant={u.role === "admin" ? "default" : "secondary"}>{u.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={u.status === "active" ? "outline" : "destructive"}>{u.status}</Badge>
                    </TableCell>
                    <TableCell className="text-xs">{u.email_verified ? "Yes" : "No"}</TableCell>
                    <TableCell className="text-right font-mono">{formatUSD(u.credit_balance_micros)}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Input
                          className="h-8 w-20 text-right font-mono text-xs"
                          type="number"
                          step="0.01"
                          placeholder="10.00"
                          value={creditInputs[u.id] ?? ""}
                          onChange={(e) => setCreditInputs((prev) => ({ ...prev, [u.id]: e.target.value }))}
                        />
                        <Button size="sm" variant="outline" onClick={() => void adjustCredits(u)}>
                          Apply
                        </Button>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Button size="sm" variant="outline" onClick={() => void toggleRole(u)}>
                          {u.role === "admin" ? "Make Operator" : "Make Admin"}
                        </Button>
                        <Button
                          size="sm"
                          variant={u.status === "active" ? "destructive" : "default"}
                          onClick={() => void toggleStatus(u)}
                        >
                          {u.status === "active" ? "Suspend" : "Reactivate"}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
