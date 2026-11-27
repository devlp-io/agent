"use client";

import * as React from "react";

import { RefreshCw, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useCurrentUser } from "@/hooks/use-current-user";
import {
  type CreditTransaction,
  formatUSD,
  type ModelPricing,
  type PaymentRecord,
  platformApi,
  type PublicUsageEvent,
} from "@/lib/platform-api";

export default function AdminBillingPage() {
  const currentUser = useCurrentUser();
  const [summary, setSummary] = React.useState<{
    total_credits_sold_micros: number;
    total_user_charged_micros: number;
    total_provider_cost_micros: number;
    total_gross_margin_micros: number;
    total_user_balances_micros: number;
    pending_payments_count: number;
    failed_payments_count: number;
  } | null>(null);
  const [payments, setPayments] = React.useState<PaymentRecord[]>([]);
  const [transactions, setTransactions] = React.useState<CreditTransaction[]>([]);
  const [usage, setUsage] = React.useState<PublicUsageEvent[]>([]);
  const [pricing, setPricing] = React.useState<ModelPricing[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const [modelPattern, setModelPattern] = React.useState("");
  const [inputPrice, setInputPrice] = React.useState("1.00");
  const [outputPrice, setOutputPrice] = React.useState("3.00");
  const [cachedPrice, setCachedPrice] = React.useState("0.25");
  const [multiplier, setMultiplier] = React.useState("2.0");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await platformApi.adminBilling();
      setSummary(data.summary);
      setPayments(data.payments ?? []);
      setTransactions(data.transactions ?? []);
      setUsage(data.usage ?? []);
      setPricing(data.pricing ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load admin billing");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (currentUser.role === "admin") {
      void load();
    } else {
      setLoading(false);
    }
  }, [load, currentUser.role]);

  async function handleSavePricing(e: React.FormEvent) {
    e.preventDefault();
    if (!modelPattern.trim()) {
      setError("Model pattern is required.");
      return;
    }
    setError("");
    setNotice("");
    try {
      await platformApi.adminUpsertPricing({
        model_pattern: modelPattern.trim(),
        input_per_1m_usd: Number(inputPrice),
        output_per_1m_usd: Number(outputPrice),
        cached_input_per_1m_usd: Number(cachedPrice),
        multiplier: Number(multiplier),
      });
      setNotice(`Saved new pricing version for "${modelPattern.trim()}".`);
      setModelPattern("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save pricing");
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
            <CardDescription>Only administrators can view global billing, costs, and model pricing.</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Billing, Costs &amp; Pricing</h1>
          <p className="text-sm text-muted-foreground">
            Monitor provider API spend, user credit sales, gross margin, and versioned model pricing rules.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className="mr-2 h-4 w-4" />
          Refresh
        </Button>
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

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Credits Sold</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_credits_sold_micros ?? 0)}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Usage Billed</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_user_charged_micros ?? 0)}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Provider Cost</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_provider_cost_micros ?? 0)}</CardTitle>
          </CardHeader>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Gross Margin</CardDescription>
            <CardTitle className="text-2xl">{formatUSD(summary?.total_gross_margin_micros ?? 0)}</CardTitle>
          </CardHeader>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Versioned Model Pricing</CardTitle>
          <CardDescription>
            Saving a pattern publishes a new active version while preserving historical pricing records.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <form onSubmit={handleSavePricing} className="grid gap-3 md:grid-cols-6">
            <Input
              placeholder="Model pattern (e.g. gpt-4o)"
              value={modelPattern}
              onChange={(e) => setModelPattern(e.target.value)}
            />
            <Input
              type="number"
              step="0.01"
              placeholder="Input $/1M"
              value={inputPrice}
              onChange={(e) => setInputPrice(e.target.value)}
            />
            <Input
              type="number"
              step="0.01"
              placeholder="Output $/1M"
              value={outputPrice}
              onChange={(e) => setOutputPrice(e.target.value)}
            />
            <Input
              type="number"
              step="0.01"
              placeholder="Cached $/1M"
              value={cachedPrice}
              onChange={(e) => setCachedPrice(e.target.value)}
            />
            <Input
              type="number"
              step="0.1"
              placeholder="Multiplier (2.0)"
              value={multiplier}
              onChange={(e) => setMultiplier(e.target.value)}
            />
            <Button type="submit">Publish Version</Button>
          </form>

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Pattern</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Input / 1M</TableHead>
                <TableHead className="text-right">Output / 1M</TableHead>
                <TableHead className="text-right">Cached / 1M</TableHead>
                <TableHead className="text-right">Multiplier</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pricing.map((p) => (
                <TableRow key={p.id}>
                  <TableCell className="font-mono text-xs">{p.model_pattern}</TableCell>
                  <TableCell>v{p.version}</TableCell>
                  <TableCell>
                    <Badge variant={p.active ? "default" : "secondary"}>{p.active ? "active" : "archived"}</Badge>
                  </TableCell>
                  <TableCell className="text-right font-mono">{formatUSD(p.input_per_1m_micros)}</TableCell>
                  <TableCell className="text-right font-mono">{formatUSD(p.output_per_1m_micros)}</TableCell>
                  <TableCell className="text-right font-mono">{formatUSD(p.cached_input_per_1m_micros)}</TableCell>
                  <TableCell className="text-right font-mono">{p.multiplier.toFixed(2)}x</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Recent Payments ({payments.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>User</TableHead>
                  <TableHead>Provider</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Amount</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {payments.slice(0, 15).map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="font-mono text-xs">#{p.id}</TableCell>
                    <TableCell className="font-mono text-xs">{p.user_id}</TableCell>
                    <TableCell className="text-xs">{p.provider}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{p.status}</Badge>
                    </TableCell>
                    <TableCell className="text-right font-mono">{formatUSD(p.amount_micros)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Recent AI Usage &amp; Margin ({usage.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Model</TableHead>
                  <TableHead className="text-right">Tokens</TableHead>
                  <TableHead className="text-right">Provider</TableHead>
                  <TableHead className="text-right">Billed</TableHead>
                  <TableHead className="text-right">Margin</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {usage.slice(0, 15).map((u) => (
                  <TableRow key={u.id}>
                    <TableCell className="font-mono text-xs">{u.model}</TableCell>
                    <TableCell className="text-right font-mono text-xs">
                      {u.input_tokens + u.output_tokens}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">
                      {formatUSD(u.provider_cost_micros ?? 0)}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{formatUSD(u.user_charge_micros)}</TableCell>
                    <TableCell className="text-right font-mono text-xs">
                      {formatUSD(u.gross_margin_micros ?? 0)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Credit Ledger Transactions ({transactions.length})</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>User</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Description</TableHead>
                <TableHead className="text-right">Amount</TableHead>
                <TableHead className="text-right">Balance After</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {transactions.slice(0, 25).map((tx) => (
                <TableRow key={tx.id}>
                  <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                    {new Date(tx.created_at).toLocaleString()}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{tx.user_id}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{tx.tx_type}</Badge>
                  </TableCell>
                  <TableCell className="text-xs">{tx.description}</TableCell>
                  <TableCell className="text-right font-mono text-xs">{formatUSD(tx.amount_micros)}</TableCell>
                  <TableCell className="text-right font-mono text-xs">{formatUSD(tx.balance_after_micros)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
