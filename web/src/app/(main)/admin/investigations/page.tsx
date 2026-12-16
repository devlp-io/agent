"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { RefreshCw, ShieldAlert } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { platformApi } from "@/lib/platform-api";

const KINDS = [
  { id: "phone", label: "Phone number", placeholder: "+252 61 0000000" },
  { id: "photo", label: "Photo", placeholder: "What you already know about the photo (optional)" },
  { id: "profile", label: "Profile", placeholder: "Profile URL or username" },
] as const;

export default function AdminInvestigationsPage() {
  const currentUser = useCurrentUser();
  const router = useRouter();
  const [kind, setKind] = React.useState<(typeof KINDS)[number]["id"]>("phone");
  const [value, setValue] = React.useState("");
  const [photo, setPhoto] = React.useState<File | null>(null);
  const [caseRef, setCaseRef] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  async function start(event: React.FormEvent) {
    event.preventDefault();
    if (kind === "photo" && !photo) {
      setError("Choose a photo first.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const opened = await platformApi.adminOpenInvestigation({ kind, value, case_ref: caseRef, reason });
      const id = opened.conversation_id;
      const attachments =
        kind === "photo" && photo ? (await api.chatUpload("session", String(id), [photo])).attachments : undefined;
      await api.sendConversationMessage(id, opened.message, attachments);
      router.push(`/chat?c=${id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to start the investigation");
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
    <div className="max-w-2xl space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Investigations</h1>
        <p className="text-sm text-muted-foreground">Open-source research for a crime or fraud case.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>New case</CardTitle>
          <CardDescription>
            Public sources only. Faces are not used to identify people. Every case is written to the audit log.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-3" onSubmit={start}>
            <div className="flex flex-wrap gap-2">
              {KINDS.map((k) => (
                <Button
                  key={k.id}
                  type="button"
                  variant={kind === k.id ? "default" : "outline"}
                  disabled={busy}
                  onClick={() => {
                    setKind(k.id);
                    setValue("");
                    setError("");
                  }}
                >
                  {k.label}
                </Button>
              ))}
            </div>
            {kind === "photo" && (
              <Input type="file" accept="image/*" disabled={busy} onChange={(e) => setPhoto(e.target.files?.[0] ?? null)} />
            )}
            <Input
              value={value}
              disabled={busy}
              required={kind !== "photo"}
              placeholder={KINDS.find((k) => k.id === kind)?.placeholder}
              onChange={(e) => setValue(e.target.value)}
            />
            <div className="space-y-1">
              <Label htmlFor="case-ref">Case number</Label>
              <Input id="case-ref" value={caseRef} disabled={busy} required onChange={(e) => setCaseRef(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="reason">Reason and authority</Label>
              <Textarea
                id="reason"
                rows={3}
                value={reason}
                disabled={busy}
                required
                minLength={20}
                placeholder="Who asked for this and why"
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button type="submit" disabled={busy}>
              {busy && <RefreshCw className="size-4 animate-spin" />}
              Start investigation
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
