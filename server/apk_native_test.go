package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestNormalizeEngineType(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "web"},
		{"web", "web"},
		{"apk", "apk"},
		{"strix_app", "apk"},
		{"APK", "apk"},
	}
	for _, tc := range cases {
		if got := db.NormalizeEngineType(tc.in); got != tc.want {
			t.Fatalf("NormalizeEngineType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNativeAPKStagingDownloadAndScopeFilter(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	profID, err := m.PG().SaveProfile(&db.LLMProfile{
		Name:    fmt.Sprintf("test-apk-llm-%d", time.Now().UnixNano()),
		Format:  "openai",
		BaseURL: "https://example.invalid/v1",
		Model:   "deepseek/deepseek-chat",
		APIKey:  "sk-test-1234",
	})
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	t.Cleanup(func() { _ = m.PG().DeleteProfile(profID) })
	if err := m.PG().SetActiveProfile(profID); err != nil {
		t.Fatalf("activate profile: %v", err)
	}
	if _, err := m.PG().UpsertPlatformUser("local-admin", "admin@test.local", "Admin", true, true); err != nil {
		t.Fatalf("upsert platform user: %v", err)
	}
	if _, err := m.PG().Exec(`UPDATE platform_users SET credit_balance_micros = 5000000, reserved_balance_micros = 0, status = 'active' WHERE id IN ('local-admin', 'local-devlp')`); err != nil {
		t.Fatalf("seed credits: %v", err)
	}
	_, _ = m.PG().Exec(`DELETE FROM tasks`)

	// Mock remote .apks download server (simulating files.catbox.moe/<id>.apks).
	apksPayload := append([]byte("PK\x03\x04split-apk-bundle-"), bytes.Repeat([]byte("A"), 2048)...)
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/1ejww3.apks" {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(apksPayload)
			return
		}
		http.NotFound(w, r)
	}))
	defer dlSrv.Close()

	// Stage a dummy uploaded APK inside workDir/drafts/apkdraft/uploads/.
	stageDir := filepath.Join(workDir, "drafts", "apkdraft", "uploads")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	apkPath := filepath.Join(stageDir, "demo-wallet.apk")
	if err := os.WriteFile(apkPath, append([]byte("PK\x03\x04"), bytes.Repeat([]byte("B"), 2048)...), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()

	// Create a native APK task with uploaded APK, path traversal (must be ignored), and remote .apks URL.
	appBody, _ := json.Marshal(map[string]any{
		"name":        "Native APK + Split URL",
		"description": "Audit " + dlSrv.URL + "/1ejww3.apks and backend https://api.demowallet.example/v1/health",
		"goal":        "Decompile and inspect split APK + uploaded APK, and if backend APIs are found spawn a linked web pentest task.",
		"engine_type": "apk",
		"apk_files":   []string{apkPath, "../../etc/passwd"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(appBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create apk task status=%d body=%s", rec.Code, rec.Body.String())
	}
	var appDTO TaskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &appDTO)
	if appDTO.EngineType != "apk" {
		t.Fatalf("expected engine_type=apk, got %q", appDTO.EngineType)
	}

	taskObj, ok := s.m.Task(appDTO.ID)
	if !ok {
		t.Fatalf("task %s missing in manager", appDTO.ID)
	}

	// Verify both local upload and remote .apks landed inside tasks/<id>/apks/
	// and ../../etc/passwd was ignored.
	apkWorkspace := filepath.Join(workDir, "tasks", appDTO.ID, "apks")
	if _, err := os.Stat(filepath.Join(apkWorkspace, "demo-wallet.apk")); err != nil {
		t.Fatalf("staged local APK missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(apkWorkspace, "1ejww3.apks")); err != nil {
		t.Fatalf("downloaded .apks bundle missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(apkWorkspace, "passwd")); err == nil {
		t.Fatalf("unexpected passwd file copied from traversal path")
	}

	// Verify non-archive backend URL was seeded as a web target while download server host was filtered out.
	taskNum, _ := strconv.ParseInt(appDTO.ID, 10, 64)
	hosts, _ := m.Assets().HostsByTask(taskNum)
	joinedHosts := strings.ToLower(strings.Join(hosts, ","))
	if strings.Contains(joinedHosts, "127.0.0.1") {
		t.Fatalf("file download host should NOT be seeded as target asset: %s", joinedHosts)
	}
	if !strings.Contains(joinedHosts, "api.demowallet.example") {
		t.Fatalf("expected backend API domain seeded from description, got: %s", joinedHosts)
	}

	// Verify initial confirmed Fact records staged paths & split-APK / spawn_task guidance.
	facts, _ := taskObj.Store.ListByKind(db.KindFact, 20)
	var foundAPKFact bool
	for _, f := range facts {
		s := string(f.Payload)
		if strings.Contains(s, "1ejww3.apks") && strings.Contains(s, "demo-wallet.apk") && strings.Contains(s, "spawn_task") {
			foundAPKFact = true
			break
		}
	}
	if !foundAPKFact {
		t.Fatalf("expected confirmed Fact describing staged APKs and spawn_task guidance, got %+v", facts)
	}
}
