"use client";

import * as React from "react";

import { KeyRound, Laptop, Plus, RefreshCw, Search, ShieldAlert, Trash2, UserCog } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import {
  type CLIDevice,
  type CreditTransaction,
  formatUSD,
  platformApi,
  type PlatformUser,
  type PublicUsageEvent,
} from "@/lib/platform-api";

export default function AdminUsersPage() {
  const currentUser = useCurrentUser();
  const [users, setUsers] = React.useState<PlatformUser[]>([]);
  const [query, setQuery] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  // Create User dialog
  const [createOpen, setCreateOpen] = React.useState(false);
  const [newUsername, setNewUsername] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [newEmail, setNewEmail] = React.useState("");
  const [newDisplayName, setNewDisplayName] = React.useState("");
  const [newRole, setNewRole] = React.useState<"operator" | "admin">("operator");
  const [newInitialCredits, setNewInitialCredits] = React.useState("0");
  const [creating, setCreating] = React.useState(false);

  // Full Manage User dialog
  const [manageOpen, setManageOpen] = React.useState(false);
  const [selectedUser, setSelectedUser] = React.useState<PlatformUser | null>(null);
  const [userTxs, setUserTxs] = React.useState<CreditTransaction[]>([]);
  const [userUsage, setUserUsage] = React.useState<PublicUsageEvent[]>([]);
  const [userDevices, setUserDevices] = React.useState<CLIDevice[]>([]);
  const [userTasks, setUserTasks] = React.useState<
    Array<{ id: string; name?: string; description: string; status: string; created_at: string }>
  >([]);
  const [manageTab, setManageTab] = React.useState<"profile" | "credits" | "devices" | "activity">("profile");

  // Profile edit fields
  const [editUsername, setEditUsername] = React.useState("");
  const [editEmail, setEditEmail] = React.useState("");
  const [editDisplayName, setEditDisplayName] = React.useState("");
  const [editRole, setEditRole] = React.useState<"operator" | "admin">("operator");
  const [editStatus, setEditStatus] = React.useState<"active" | "suspended">("active");
  const [resetPassword, setResetPassword] = React.useState("");

  // Credits add/debit fields
  const [creditAmount, setCreditAmount] = React.useState("10.00");
  const [creditReason, setCreditReason] = React.useState("");

  // CLI token / add device fields
  const [generatedCmd, setGeneratedCmd] = React.useState("");
  const [generatedToken, setGeneratedToken] = React.useState("");
  const [newDevName, setNewDevName] = React.useState("");
  const [newDevOS, setNewDevOS] = React.useState("linux");
  const [newDevArch, setNewDevArch] = React.useState("amd64");
  const [provisionedDevToken, setProvisionedDevToken] = React.useState("");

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

  async function openManage(target: PlatformUser) {
    setError("");
    setNotice("");
    setGeneratedCmd("");
    setGeneratedToken("");
    setProvisionedDevToken("");
    setResetPassword("");
    setManageTab("profile");
    setSelectedUser(target);
    setEditUsername(target.username ?? "");
    setEditEmail(target.email);
    setEditDisplayName(target.display_name);
    setEditRole(target.role);
    setEditStatus(target.status);
    setManageOpen(true);
    await refreshSelectedUser(target.id);
  }

  async function refreshSelectedUser(id: string) {
    try {
      const detail = await platformApi.adminGetUser(id);
      setSelectedUser(detail.user);
      setEditUsername(detail.user.username ?? "");
      setEditEmail(detail.user.email);
      setEditDisplayName(detail.user.display_name);
      setEditRole(detail.user.role);
      setEditStatus(detail.user.status);
      setUserTxs(detail.transactions ?? []);
      setUserUsage(detail.usage ?? []);
      setUserDevices(detail.devices ?? []);
      setUserTasks(detail.tasks ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load user profile");
    }
  }

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    if (!newUsername.trim() || newPassword.length < 4) {
      setError("Username and password (min 4 characters) are required.");
      return;
    }
    setCreating(true);
    setError("");
    setNotice("");
    try {
      const res = await platformApi.adminCreateUser({
        username: newUsername.trim(),
        password: newPassword,
        email: newEmail.trim() || undefined,
        display_name: newDisplayName.trim() || undefined,
        role: newRole,
        initial_credits_usd: Number(newInitialCredits) || 0,
      });
      setNotice(`Created ${res.user.role} account "${res.user.username || res.user.email}".`);
      setCreateOpen(false);
      setNewUsername("");
      setNewPassword("");
      setNewEmail("");
      setNewDisplayName("");
      setNewRole("operator");
      setNewInitialCredits("0");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create user");
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedUser) return;
    setError("");
    setNotice("");
    try {
      await platformApi.adminUpdateUser(selectedUser.id, {
        username: editUsername.trim() || undefined,
        email: editEmail.trim() || undefined,
        display_name: editDisplayName.trim() || undefined,
        role: editRole,
        status: editStatus,
        password: resetPassword || undefined,
      });
      setResetPassword("");
      setNotice(`Saved profile changes for ${editUsername || editEmail}.`);
      await refreshSelectedUser(selectedUser.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update profile");
    }
  }

  async function handleDeleteUser(u: PlatformUser) {
    const label = u.username || u.display_name || u.email;
    if (!window.confirm(`Permanently delete user "${label}" and all of their CLI devices and credit history?`)) {
      return;
    }
    setError("");
    setNotice("");
    try {
      await platformApi.adminDeleteUser(u.id);
      if (selectedUser?.id === u.id) {
        setManageOpen(false);
        setSelectedUser(null);
      }
      setNotice(`Deleted user "${label}".`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete user");
    }
  }

  async function handleCreditAction(sign: 1 | -1) {
    if (!selectedUser) return;
    const raw = Number(creditAmount);
    if (!Number.isFinite(raw) || raw <= 0) {
      setError("Enter a positive USD amount.");
      return;
    }
    const delta = sign * raw;
    setError("");
    setNotice("");
    try {
      await platformApi.adminAdjustCredits(
        selectedUser.id,
        delta,
        creditReason.trim() || `${sign > 0 ? "Admin credit" : "Admin debit"} ($${raw.toFixed(2)})`,
      );
      setCreditReason("");
      setNotice(`${sign > 0 ? "Added" : "Debited"} $${raw.toFixed(2)} ${sign > 0 ? "to" : "from"} ${selectedUser.username || selectedUser.email}.`);
      await refreshSelectedUser(selectedUser.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update credits");
    }
  }

  async function handleGenerateUserToken() {
    if (!selectedUser) return;
    setError("");
    try {
      const res = await platformApi.adminCreateUserConnectToken(selectedUser.id);
      setGeneratedToken(res.token);
      setGeneratedCmd(res.command);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate CLI token");
    }
  }

  async function handleAddDevice(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedUser) return;
    setError("");
    try {
      const res = await platformApi.adminAddUserDevice(selectedUser.id, {
        device_name: newDevName.trim() || "operator-workstation",
        os: newDevOS.trim() || "linux",
        arch: newDevArch.trim() || "amd64",
      });
      setProvisionedDevToken(res.device_token);
      setNewDevName("");
      setNotice(`Added device "${res.device.device_name}" for ${selectedUser.username || selectedUser.email}.`);
      await refreshSelectedUser(selectedUser.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add device");
    }
  }

  async function handleRevokeDevice(id: number) {
    if (!selectedUser) return;
    setError("");
    try {
      await platformApi.adminRevokeDevice(id);
      await refreshSelectedUser(selectedUser.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke device");
    }
  }

  async function handleRemoveDevice(id: number) {
    if (!selectedUser) return;
    setError("");
    try {
      await platformApi.adminDeleteDevice(id);
      await refreshSelectedUser(selectedUser.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove device");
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
            Create username/password accounts, manage full user profiles, add/debit credits, and provision CLI devices.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              className="w-64 pl-8"
              placeholder="Search username, email, name..."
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
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-2 h-4 w-4" />
            Create User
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
          <CardDescription>Click Manage on any account for full profile, credits, and CLI device controls.</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Username</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Balance</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-muted-foreground">
                    No users found.
                  </TableCell>
                </TableRow>
              ) : (
                users.map((u) => (
                  <TableRow key={u.id}>
                    <TableCell>
                      <div className="font-medium">{u.display_name || u.username || u.email}</div>
                      <div className="font-mono text-xs text-muted-foreground">{u.email}</div>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{u.username || "—"}</TableCell>
                    <TableCell>
                      <Badge variant={u.role === "admin" ? "default" : "secondary"}>{u.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant={u.status === "active" ? "outline" : "destructive"}>{u.status}</Badge>
                    </TableCell>
                    <TableCell className="text-right font-mono">{formatUSD(u.credit_balance_micros)}</TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-2">
                        <Button size="sm" variant="outline" onClick={() => void openManage(u)}>
                          <UserCog className="mr-2 h-4 w-4" />
                          Manage
                        </Button>
                        {u.id !== currentUser.id && u.id !== "local-admin" && (
                          <Button
                            size="sm"
                            variant="destructive"
                            title="Delete user"
                            onClick={() => void handleDeleteUser(u)}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Create User Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Create User Account</DialogTitle>
            <DialogDescription>Add a new operator or admin with username and password credentials.</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateUser} className="space-y-3">
            <div className="space-y-1">
              <Label htmlFor="new-username">Username</Label>
              <Input
                id="new-username"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="operator1"
                required
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="new-password">Password</Label>
              <Input
                id="new-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Min 4 characters"
                required
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="new-display">Display Name</Label>
                <Input
                  id="new-display"
                  value={newDisplayName}
                  onChange={(e) => setNewDisplayName(e.target.value)}
                  placeholder="Optional"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="new-email">Email</Label>
                <Input
                  id="new-email"
                  type="email"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="Optional"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="new-role">Role</Label>
                <select
                  id="new-role"
                  className="h-9 w-full rounded-md border bg-background px-3 text-sm"
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as "operator" | "admin")}
                >
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="new-credits">Initial Credits (USD)</Label>
                <Input
                  id="new-credits"
                  type="number"
                  step="0.01"
                  value={newInitialCredits}
                  onChange={(e) => setNewInitialCredits(e.target.value)}
                />
              </div>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creating}>
                {creating ? "Creating..." : "Create User"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Full Manage User Dialog */}
      <Dialog open={manageOpen} onOpenChange={setManageOpen}>
        <DialogContent className="max-h-[88vh] max-w-3xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              Manage User — {selectedUser?.display_name || selectedUser?.username || selectedUser?.email}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs">
              ID: {selectedUser?.id} · Balance: {formatUSD(selectedUser?.credit_balance_micros ?? 0)} · Reserved:{" "}
              {formatUSD(selectedUser?.reserved_balance_micros ?? 0)}
            </DialogDescription>
          </DialogHeader>

          <div className="flex gap-2 rounded-lg bg-muted p-1 text-xs">
            {(["profile", "credits", "devices", "activity"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setManageTab(tab)}
                className={`flex-1 rounded-md py-1.5 font-medium capitalize ${
                  manageTab === tab ? "bg-background shadow-xs" : "text-muted-foreground"
                }`}
              >
                {tab === "devices" ? `CLI Devices (${userDevices.length})` : tab}
              </button>
            ))}
          </div>

          {manageTab === "profile" && selectedUser && (
            <form onSubmit={handleSaveProfile} className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label>Username</Label>
                  <Input value={editUsername} onChange={(e) => setEditUsername(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label>Email</Label>
                  <Input value={editEmail} onChange={(e) => setEditEmail(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label>Display Name</Label>
                  <Input value={editDisplayName} onChange={(e) => setEditDisplayName(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <Label>Reset Password (optional)</Label>
                  <Input
                    type="password"
                    value={resetPassword}
                    onChange={(e) => setResetPassword(e.target.value)}
                    placeholder="Leave blank to keep current"
                  />
                </div>
                <div className="space-y-1">
                  <Label>Role</Label>
                  <select
                    className="h-9 w-full rounded-md border bg-background px-3 text-sm"
                    value={editRole}
                    onChange={(e) => setEditRole(e.target.value as "operator" | "admin")}
                  >
                    <option value="operator">operator</option>
                    <option value="admin">admin</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <Label>Account Status</Label>
                  <select
                    className="h-9 w-full rounded-md border bg-background px-3 text-sm"
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value as "active" | "suspended")}
                  >
                    <option value="active">active</option>
                    <option value="suspended">suspended</option>
                  </select>
                </div>
              </div>
              <div className="flex items-center justify-between gap-2">
                <div>
                  {selectedUser.id !== currentUser.id && selectedUser.id !== "local-admin" && (
                    <Button type="button" variant="destructive" onClick={() => void handleDeleteUser(selectedUser)}>
                      <Trash2 className="mr-2 h-4 w-4" />
                      Delete User
                    </Button>
                  )}
                </div>
                <Button type="submit">Save Profile Changes</Button>
              </div>
            </form>
          )}

          {manageTab === "credits" && selectedUser && (
            <div className="space-y-4">
              <div className="grid gap-3 rounded-lg border p-4 md:grid-cols-4">
                <div>
                  <Label>Amount (USD)</Label>
                  <Input
                    type="number"
                    step="0.01"
                    min="0.01"
                    value={creditAmount}
                    onChange={(e) => setCreditAmount(e.target.value)}
                  />
                </div>
                <div className="md:col-span-2">
                  <Label>Reason / Note</Label>
                  <Input
                    value={creditReason}
                    onChange={(e) => setCreditReason(e.target.value)}
                    placeholder="e.g. Monthly top-up or manual correction"
                  />
                </div>
                <div className="flex items-end gap-2">
                  <Button type="button" onClick={() => void handleCreditAction(1)} className="flex-1">
                    + Credit
                  </Button>
                  <Button type="button" variant="destructive" onClick={() => void handleCreditAction(-1)} className="flex-1">
                    - Debit
                  </Button>
                </div>
              </div>

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Time</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Description</TableHead>
                    <TableHead className="text-right">Amount</TableHead>
                    <TableHead className="text-right">Balance After</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {userTxs.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center text-muted-foreground">
                        No credit transactions yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    userTxs.slice(0, 15).map((tx) => (
                      <TableRow key={tx.id}>
                        <TableCell className="text-xs text-muted-foreground">
                          {new Date(tx.created_at).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{tx.tx_type}</Badge>
                        </TableCell>
                        <TableCell className="text-xs">{tx.description}</TableCell>
                        <TableCell className="text-right font-mono text-xs">{formatUSD(tx.amount_micros)}</TableCell>
                        <TableCell className="text-right font-mono text-xs">
                          {formatUSD(tx.balance_after_micros)}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          )}

          {manageTab === "devices" && selectedUser && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3">
                <div>
                  <div className="text-sm font-medium">Generate CLI Connect Token for User</div>
                  <div className="text-xs text-muted-foreground">
                    Single-use 30m token for connecting a shared or personal computer to this user&apos;s profile.
                  </div>
                </div>
                <Button type="button" size="sm" onClick={() => void handleGenerateUserToken()}>
                  <KeyRound className="mr-2 h-4 w-4" />
                  Generate Token
                </Button>
              </div>

              {generatedCmd && (
                <div className="space-y-1 rounded-md border bg-muted p-3 font-mono text-xs">
                  <div>Token: {generatedToken}</div>
                  <div>Command: {generatedCmd}</div>
                </div>
              )}

              <form onSubmit={handleAddDevice} className="grid gap-2 rounded-lg border p-3 md:grid-cols-4">
                <Input
                  placeholder="Device name (e.g. lab-ubuntu)"
                  value={newDevName}
                  onChange={(e) => setNewDevName(e.target.value)}
                />
                <Input placeholder="OS (linux)" value={newDevOS} onChange={(e) => setNewDevOS(e.target.value)} />
                <Input placeholder="Arch (amd64)" value={newDevArch} onChange={(e) => setNewDevArch(e.target.value)} />
                <Button type="submit" variant="outline">
                  <Laptop className="mr-2 h-4 w-4" />
                  Add Device
                </Button>
              </form>

              {provisionedDevToken && (
                <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 font-mono text-xs">
                  Provisioned Device Token (copy now, shown once): {provisionedDevToken}
                </div>
              )}

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Device</TableHead>
                    <TableHead>Platform</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Last Seen</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {userDevices.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center text-muted-foreground">
                        No CLI devices for this user.
                      </TableCell>
                    </TableRow>
                  ) : (
                    userDevices.map((d) => (
                      <TableRow key={d.id}>
                        <TableCell className="font-medium">{d.device_name || d.device_id}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {d.os}/{d.arch}
                        </TableCell>
                        <TableCell>
                          <Badge variant={d.status === "active" ? "default" : "destructive"}>{d.status}</Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {new Date(d.last_seen_at).toLocaleString()}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            {d.status === "active" && (
                              <Button size="sm" variant="outline" onClick={() => void handleRevokeDevice(d.id)}>
                                Revoke
                              </Button>
                            )}
                            <Button size="sm" variant="destructive" onClick={() => void handleRemoveDevice(d.id)}>
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          )}

          {manageTab === "activity" && (
            <div className="space-y-4">
              <div className="text-sm font-medium">Tasks ({userTasks.length}) · Usage Events ({userUsage.length})</div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Task ID</TableHead>
                    <TableHead>Name / Description</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {userTasks.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="text-center text-muted-foreground">
                        No tasks owned by this user.
                      </TableCell>
                    </TableRow>
                  ) : (
                    userTasks.slice(0, 15).map((t) => (
                      <TableRow key={t.id}>
                        <TableCell className="font-mono text-xs">{t.id}</TableCell>
                        <TableCell className="max-w-xs truncate text-xs">{t.name || t.description}</TableCell>
                        <TableCell>
                          <Badge variant="outline">{t.status}</Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {new Date(t.created_at).toLocaleString()}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
