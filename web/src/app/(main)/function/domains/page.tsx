"use client";

import * as React from "react";

import { RefreshCw } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { platformApi } from "@/lib/platform-api";

export default function DomainsPage() {
  const [entries, setEntries] = React.useState<string[]>([]);
  const [domain, setDomain] = React.useState("");
  const [record, setRecord] = React.useState<{ domain: string; record_name: string; record_value: string } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const load = React.useCallback(() => {
    platformApi
      .myDomains()
      .then((d) => setEntries(d.entries ?? []))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load domains"));
  }, []);
  React.useEffect(() => load(), [load]);

  async function submit(name: string, verify: boolean) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await platformApi.verifyDomain(name, verify);
      if (result.verified) {
        setRecord(null);
        setDomain("");
        setNotice(`${result.domain} is verified.`);
        load();
      } else {
        setRecord(result);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to verify the domain");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-2xl space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">My Domains</h1>
        <p className="text-sm text-muted-foreground">Prove that you control a domain to add it to your scope.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Allowed targets</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          {entries.length === 0 && <p className="text-sm text-muted-foreground">None yet.</p>}
          {entries.map((e) => (
            <Badge key={e} variant="secondary">
              {e}
            </Badge>
          ))}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Add a domain</CardTitle>
          <CardDescription>Add the TXT record at your DNS provider, then verify.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void submit(domain, false);
            }}
          >
            <Input
              value={domain}
              required
              placeholder="example.so"
              disabled={busy}
              onChange={(e) => {
                setDomain(e.target.value);
                setRecord(null);
              }}
            />
            <Button type="submit" disabled={busy}>
              Get record
            </Button>
          </form>
          {record && (
            <div className="space-y-2 rounded-md border p-3 text-sm">
              <p>
                Type: <b>TXT</b>
              </p>
              <p className="break-all">
                Name: <code>{record.record_name}</code>
              </p>
              <p className="break-all">
                Value: <code>{record.record_value}</code>
              </p>
              <Button disabled={busy} onClick={() => void submit(record.domain, true)}>
                {busy && <RefreshCw className="size-4 animate-spin" />}
                Verify
              </Button>
            </div>
          )}
          {error && <p className="text-sm text-destructive">{error}</p>}
          {notice && <p className="text-sm text-emerald-600">{notice}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
