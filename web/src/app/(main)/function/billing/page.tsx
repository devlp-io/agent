"use client";

import * as React from "react";

import { CreditCard, RefreshCw } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type CreditTransaction, formatUSD, type PaymentRecord, platformApi, type PublicUsageEvent } from "@/lib/platform-api";

const PRESETS = [4, 10, 20, 50, 100];

export default function BillingPage() {
  const [balanceMicros, setBalanceMicros] = React.useState(0);
  const [reservedMicros, setReservedMicros] = React.useState(0);
  const [transactions, setTransactions] = React.useState<CreditTransaction[]>([]);
  const [usage, setUsage] = React.useState<PublicUsageEvent[]>([]);
  const [payments, setPayments] = React.useState<PaymentRecord[]>([]);
  const [sandboxEnabled, setSandboxEnabled] = React.useState(false);
  const [stripeConfigured, setStripeConfigured] = React.useState(false);
  const [amountUSD, setAmountUSD] = React.useState("10");
  const [loading, setLoading] = React.useState(true);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.billing();
      setBalanceMicros(data.balance_micros);
      setReservedMicros(data.reserved_micros);
      setTransactions(data.transactions ?? []);
      setUsage(data.usage ?? []);
      setPayments(data.payments ?? []);
      setSandboxEnabled(data.sandbox_enabled);
      setStripeConfigured(data.stripe_configured);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load billing");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleCheckout(e: React.FormEvent) {
    e.preventDefault();
    const val = Number(amountUSD);
    if (!Number.isFinite(val) || val < 4) {
      setError("Minimum credit purchase is $4.00.");
      return;
    }
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const res = await platformApi.checkout(val);
      if (res.checkout_url) {
        window.location.href = res.checkout_url;
        return;
      }
      if (res.sandbox && res.payment?.id) {
        setNotice(`Pending sandbox payment #${res.payment.id} created. Confirm via server verification below.`);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Checkout failed");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSandboxConfirm(id: number) {
    setError("");
    try {
      await platformApi.sandboxComplete(id);
      setNotice(`Sandbox payment #${id} verified and credited.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sandbox verification failed");
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Billing &amp; Credits</h1>
          <p className="text-sm text-muted-foreground">
            Manage your assessment credit balance, purchases ($4.00 minimum), and per-model token charges.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className="mr-2 size-4" />
          Refresh
        </Button>
      </div>

      {error && <div className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">{error}</div>}
      {notice && <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-500">{notice}</div>}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Available Credit Balance</CardDescription>
            <CardTitle className="text-3xl font-semibold tabular-nums">{formatUSD(balanceMicros)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">Ready for new assessment tasks</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Reserved for Active Tasks</CardDescription>
            <CardTitle className="text-3xl font-semibold tabular-nums">{formatUSD(reservedMicros)}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">Unused reserves are released when tasks finish</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Payment Gateway</CardDescription>
            <CardTitle className="text-xl font-medium">
              {stripeConfigured ? "Stripe Checkout" : sandboxEnabled ? "Sandbox Mode" : "Not Configured"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">Minimum purchase: $4.00</CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CreditCard className="size-4" />
            Purchase Credits
          </CardTitle>
          <CardDescription>Select a preset or enter an amount ($4.00 minimum). Credits are added only after server verification.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <Button
                key={p}
                type="button"
                variant={Number(amountUSD) === p ? "default" : "outline"}
                size="sm"
                onClick={() => setAmountUSD(String(p))}
              >
                ${p}
              </Button>
            ))}
          </div>
          <form onSubmit={handleCheckout} className="flex max-w-sm items-center gap-2">
            <Input
              type="number"
              min={4}
              step="1"
              value={amountUSD}
              onChange={(e) => setAmountUSD(e.target.value)}
              placeholder="Amount in USD"
            />
            <Button type="submit" disabled={submitting}>
              {submitting ? "Processing..." : "Buy Credits"}
            </Button>
          </form>

          {payments.some((p) => p.status === "pending" && p.provider === "sandbox") && (
            <div className="space-y-2 pt-2">
              <p className="text-xs font-medium text-muted-foreground">Pending Sandbox Payments</p>
              {payments
                .filter((p) => p.status === "pending" && p.provider === "sandbox")
                .map((p) => (
                  <div key={p.id} className="flex items-center justify-between rounded-md border px-3 py-2 text-sm">
                    <span>
                      Payment #{p.id} · {formatUSD(p.amount_micros)}
                    </span>
                    <Button size="sm" variant="secondary" onClick={() => void handleSandboxConfirm(p.id)}>
                      Verify Sandbox Payment
                    </Button>
                  </div>
                ))}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Transaction Ledger</CardTitle>
            <CardDescription>Immutable record of purchases, task reservations, charges, and releases.</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Type</TableHead>
                  <TableHead>Amount</TableHead>
                  <TableHead>Balance</TableHead>
                  <TableHead>Description</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {transactions.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="text-center text-muted-foreground">
                      No transactions yet
                    </TableCell>
                  </TableRow>
                ) : (
                  transactions.map((tx) => (
                    <TableRow key={tx.id}>
                      <TableCell>
                        <Badge variant="outline">{tx.tx_type}</Badge>
                      </TableCell>
                      <TableCell className="tabular-nums">
                        {tx.amount_micros >= 0 ? "+" : ""}
                        {formatUSD(tx.amount_micros)}
                      </TableCell>
                      <TableCell className="tabular-nums">{formatUSD(tx.balance_after_micros)}</TableCell>
                      <TableCell className="max-w-xs truncate text-xs text-muted-foreground">{tx.description}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Model &amp; Token Usage</CardTitle>
            <CardDescription>Per-call input, output, and cached token charges.</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Model</TableHead>
                  <TableHead>Task</TableHead>
                  <TableHead>In / Out / Cached</TableHead>
                  <TableHead>Charged</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {usage.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="text-center text-muted-foreground">
                      No usage recorded yet
                    </TableCell>
                  </TableRow>
                ) : (
                  usage.map((u) => (
                    <TableRow key={u.id}>
                      <TableCell className="font-mono text-xs">{u.model}</TableCell>
                      <TableCell>{u.task_id ? `#${u.task_id}` : "—"}</TableCell>
                      <TableCell className="text-xs tabular-nums">
                        {u.input_tokens.toLocaleString()} / {u.output_tokens.toLocaleString()} / {u.cached_tokens.toLocaleString()}
                      </TableCell>
                      <TableCell className="tabular-nums">{formatUSD(u.user_charge_micros)}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

