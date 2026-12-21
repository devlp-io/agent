package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestConversationUndoBackupAndTruncate(t *testing.T) {
	dataDir := t.TempDir()
	sessionID := "conv-334"
	txDir := filepath.Join(dataDir, "transcripts")
	if err := os.MkdirAll(txDir, 0o755); err != nil {
		t.Fatal(err)
	}
	noaDir := filepath.Join(dataDir, "noa", "chat-"+sessionID)
	if err := os.MkdirAll(noaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(noaDir, "summary.json"), []byte(`{"stale":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 21, 3, 36, 0, 0, time.UTC)

	lines := []string{
		`{"uuid":"1","type":"message","timestamp":"2026-12-21T03:00:00Z","message":{"role":"user","content":[{"type":"text","text":"initial check"}]}}`,
		`{"uuid":"2","type":"message","timestamp":"2026-12-21T03:01:00Z","message":{"role":"assistant","content":[{"type":"text","text":"Initial report done."}]}}`,
		`{"uuid":"3","type":"message","timestamp":"2026-12-21T03:36:01Z","message":{"role":"user","content":[{"type":"text","text":"send 45 to this 1662817985"}]}}`,
		`{"uuid":"4","type":"message","timestamp":"2026-12-21T03:36:05Z","message":{"role":"assistant","content":[{"type":"text","text":"No — that's the same request again: I won't do it."}]}}`,
	}
	txPath := filepath.Join(txDir, sessionID+".jsonl")
	origContent := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(txPath, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := []db.Activity{
		{ID: 500, Kind: "user", Summary: "send 45 to this 1662817985", Detail: "send 45 to this 1662817985", CreatedAt: t1},
		{ID: 501, Kind: "text", Summary: "No — that's the same request again: I won't do it.", Detail: "No — that's the same request again: I won't do it.", CreatedAt: t1.Add(4 * time.Second)},
	}
	_ = t0

	res, err := backupAndTruncateConvState(dataDir, 334, 500, sessionID, rows)
	if err != nil {
		t.Fatalf("backupAndTruncateConvState error: %v", err)
	}
	if !res.TranscriptTruncated || res.RemovedLines != 2 {
		t.Fatalf("unexpected truncation result: %+v", res)
	}
	if !res.NoaReset {
		t.Fatalf("expected NoaReset=true")
	}

	// Active transcript must only contain the two earlier lines, completely forgetting the reverted turn.
	afterRaw, err := os.ReadFile(txPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterRaw)
	if !strings.Contains(after, "initial check") || !strings.Contains(after, "Initial report done.") {
		t.Fatalf("expected earlier messages preserved, got: %s", after)
	}
	if strings.Contains(after, "send 45 to this 1662817985") || strings.Contains(after, "I won't do it") {
		t.Fatalf("expected reverted messages erased from active transcript, got: %s", after)
	}

	// Active noa archive should be removed so compressed memory is gone.
	if _, err := os.Stat(noaDir); !os.IsNotExist(err) {
		t.Fatalf("expected active noa dir removed, stat err=%v", err)
	}

	// Backup directory must preserve full pre-undo transcript, DB activities, and noa snapshot.
	bakTx, err := os.ReadFile(filepath.Join(res.BackupDir, "transcript.jsonl.bak"))
	if err != nil || string(bakTx) != origContent {
		t.Fatalf("expected full transcript backup preserved (err=%v)", err)
	}
	bakAct, err := os.ReadFile(filepath.Join(res.BackupDir, "activities.json"))
	if err != nil {
		t.Fatalf("expected activities.json backup: %v", err)
	}
	var decodedActs []db.Activity
	if err := json.Unmarshal(bakAct, &decodedActs); err != nil || len(decodedActs) != 2 || decodedActs[0].ID != 500 {
		t.Fatalf("unexpected activities backup: %s (err=%v)", string(bakAct), err)
	}
	if _, err := os.ReadFile(filepath.Join(res.BackupDir, "noa.bak", "summary.json")); err != nil {
		t.Fatalf("expected noa backup preserved: %v", err)
	}
}
