package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestStrixNativeAPKTaskAndIngestion(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	// Seed an active OpenAI-compatible profile so task creation & Strix launch succeed.
	profID, err := m.PG().SaveProfile(&db.LLMProfile{
		Name:    fmt.Sprintf("test-strix-llm-%d", time.Now().UnixNano()),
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

	// Stage a dummy APK file inside workDir/drafts/strixdraft/uploads/.
	stageDir := filepath.Join(workDir, "drafts", "strixdraft", "uploads")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	apkPath := filepath.Join(stageDir, "demo-wallet.apk")
	if err := os.WriteFile(apkPath, []byte("PK\x03\x04dummy-apk-payload"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	// Override Strix child process with a fast deterministic NDJSON emitter + pause/steer echo script.
	var capturedConfig string
	s.strix.cmdHook = func(rctx context.Context, cfgPath string, env []string) (*exec.Cmd, error) {
		b, _ := os.ReadFile(cfgPath)
		capturedConfig = string(b)
		pyScript := `
import json, sys, time
print(json.dumps({"type":"status","status":"running"}), flush=True)
print(json.dumps({"type":"phase","summary":"Phase 1: APK Decompilation & Manifest Audit"}), flush=True)
print(json.dumps({"type":"agent","agent_id":"root-1","parent_agent_id":"","name":"Orchestrator","status":"running","objective":"Coordinate APK security test"}), flush=True)
print(json.dumps({"type":"agent","agent_id":"apk-1","parent_agent_id":"root-1","name":"APK Recon Agent","status":"running","objective":"Decode AndroidManifest & extract endpoints"}), flush=True)
print(json.dumps({"type":"tool_call","agent_id":"apk-1","summary":"apktool(d demo-wallet.apk -o unpacked)"}), flush=True)
print(json.dumps({"type":"endpoint","endpoint":{"url":"https://api.demowallet.example/v1/transfer","method":"POST","classification":"api"}}), flush=True)
print(json.dumps({"type":"finding","finding":{"finding_key":"f-debuggable","title":"Application Debuggable Enabled","severity":"high","confidence":"high","validation_status":"validated","category":"MASVS-RESILIENCE","endpoint":"AndroidManifest.xml","description":"android:debuggable=true allows runtime debugging","discovering_agent":"apk-1"}}), flush=True)
print(json.dumps({"type":"usage","model":"deepseek/deepseek-chat","input_tokens":120,"output_tokens":45,"cached_tokens":10}), flush=True)
line = sys.stdin.readline().strip()
if line:
    cmd = json.loads(line)
    print(json.dumps({"type":"activity","agent_id":"apk-1","summary":"Ack steer: " + cmd.get("instruction","")}), flush=True)
print(json.dumps({"type":"agent","agent_id":"apk-1","parent_agent_id":"root-1","name":"APK Recon Agent","status":"completed","objective":"Done"}), flush=True)
print(json.dumps({"type":"status","status":"completed","summary":"APK Assessment Finished"}), flush=True)
`
		return exec.CommandContext(rctx, "python3", "-c", pyScript), nil
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()

	// 1. Create a standard Web Pentest task via default omitting engine_type
	webBody, _ := json.Marshal(map[string]any{
		"name":        "Standard Web Task",
		"description": "Assess https://example.com web application endpoints and authentication controls",
		"goal":        "Identify authentication, authorization, or session management vulnerabilities across example.com web routes with verified PoC.",
	})
	wReq := httptest.NewRequest("POST", "/api/tasks", bytes.NewReader(webBody))
	wReq.Header.Set("Authorization", "Bearer "+tok)
	wRec := httptest.NewRecorder()
	handler.ServeHTTP(wRec, wReq)
	if wRec.Code != http.StatusCreated {
		t.Fatalf("web task create status=%d body=%s", wRec.Code, wRec.Body.String())
	}
	var webDTO TaskDTO
	_ = json.Unmarshal(wRec.Body.Bytes(), &webDTO)
	if webDTO.EngineType != "web" {
		t.Fatalf("expected default engine_type=web, got %q", webDTO.EngineType)
	}

	// 2. Create a Strix Application / APK task with staged APK + traversal rejection test
	appBody, _ := json.Marshal(map[string]any{
		"name":        "Demo Wallet APK",
		"description": "Pentest uploaded demo-wallet.apk and backend https://api.demowallet.example",
		"goal":        "Decompile uploaded APK, extract hardcoded secrets and endpoints, audit AndroidManifest, and test transfer APIs for authorization flaws.",
		"engine_type": "strix_app",
		"apk_files":   []string{apkPath, "../../etc/passwd"},
	})
	aReq := httptest.NewRequest("POST", "/api/tasks", bytes.NewReader(appBody))
	aReq.Header.Set("Authorization", "Bearer "+tok)
	aRec := httptest.NewRecorder()
	handler.ServeHTTP(aRec, aReq)
	if aRec.Code != http.StatusCreated {
		t.Fatalf("strix_app task create status=%d body=%s", aRec.Code, aRec.Body.String())
	}
	var appDTO TaskDTO
	_ = json.Unmarshal(aRec.Body.Bytes(), &appDTO)
	if appDTO.EngineType != "strix_app" {
		t.Fatalf("expected engine_type=strix_app, got %q", appDTO.EngineType)
	}

	taskObj, ok := s.m.Task(appDTO.ID)
	if !ok {
		t.Fatalf("task %s missing in manager", appDTO.ID)
	}

	// Wait until sub-agent intent appears, then steer it!
	var intentID int64
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		intents, _ := taskObj.Store.ListByKind(db.KindIntent, 10)
		if len(intents) > 0 {
			intentID = intents[0].ID
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if intentID == 0 {
		acts, _, _ := taskObj.Store.ActivityList(nil, 0, 50)
		t.Fatalf("expected Strix sub-agent to register native intent node; activities=%+v", acts)
	}

	// Steer the running Strix worker via SOM-SCAN's native worker message endpoint
	steerBody, _ := json.Marshal(map[string]any{
		"message":    "Check deep links too",
		"request_id": "req-steer-1",
	})
	stReq := httptest.NewRequest("POST", "/api/tasks/"+appDTO.ID+"/intents/"+strconv.FormatInt(intentID, 10)+"/messages", bytes.NewReader(steerBody))
	stReq.Header.Set("Authorization", "Bearer "+tok)
	stRec := httptest.NewRecorder()
	handler.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("steer strix worker failed status=%d body=%s", stRec.Code, stRec.Body.String())
	}

	// Wait for completion ("done")
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if taskObj.lifecycleSnapshot().Status == "done" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st := taskObj.lifecycleSnapshot().Status; st != "done" {
		t.Fatalf("expected task status done, got %q", st)
	}

	// Verify APK staging stayed strictly sandboxed (demo-wallet.apk present, etc/passwd ignored)
	wsAPK := filepath.Join(workDir, "tasks", appDTO.ID, "strix_workspace", "demo-wallet.apk")
	if _, err := os.Stat(wsAPK); err != nil {
		t.Fatalf("staged APK missing in strix_workspace: %v", err)
	}
	if !strings.Contains(capturedConfig, `"demo-wallet.apk"`) || strings.Contains(capturedConfig, "passwd") {
		t.Fatalf("unexpected apk_files in scan_config: %s", capturedConfig)
	}

	// Verify native findings, intents, goals, and usage were persisted in PostgreSQL
	findings, err := m.PG().ListFindingsFiltered(db.FindingFilter{TaskID: appDTO.ID}, 20)
	if err != nil || len(findings) != 1 || findings[0].Name != "Application Debuggable Enabled" {
		t.Fatalf("expected 1 persisted finding, got %+v err=%v", findings, err)
	}
	goals, _ := taskObj.Store.ListByKind(db.KindGoal, 10)
	if len(goals) == 0 || goals[0].State != "met" {
		t.Fatalf("expected goal state=met after completion, got %+v", goals)
	}
	acts, _, _ := taskObj.Store.ActivityList(&intentID, 0, 50)
	if len(acts) < 3 {
		t.Fatalf("expected activities routed to intent #%d, got %d", intentID, len(acts))
	}
}

func TestStrixArchiveURLAndSpawnWebTask(t *testing.T) {
	if !isRemoteAppArchiveURL("https://files.catbox.moe/1ejww3.apks?dl=1") ||
		!isRemoteAppArchiveURL("https://example.com/app.APK") ||
		isRemoteAppArchiveURL("https://api.example.com/v1/users") {
		t.Fatalf("isRemoteAppArchiveURL classification mismatch")
	}

	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	profID, err := m.PG().SaveProfile(&db.LLMProfile{
		Name:    fmt.Sprintf("test-strix-spawn-%d", time.Now().UnixNano()),
		Format:  "openai",
		BaseURL: "https://example.invalid/v1",
		Model:   "deepseek/deepseek-chat",
		APIKey:  "sk-test-1234",
	})
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	t.Cleanup(func() { _ = m.PG().DeleteProfile(profID) })
	_ = m.PG().SetActiveProfile(profID)
	_, _ = m.PG().UpsertPlatformUser("local-admin", "admin@test.local", "Admin", true, true)
	_, _ = m.PG().Exec(`UPDATE platform_users SET credit_balance_micros = 5000000, reserved_balance_micros = 0, status = 'active' WHERE id IN ('local-admin', 'local-devlp')`)
	_, _ = m.PG().Exec(`DELETE FROM tasks`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	parentTask, err := s.m.CreateTaskWithOptions("APK pentest parent", "Inspect test APK and spawn web pentest", db.TaskCreateOptions{
		Name:       "Parent APK Task",
		EngineType: "strix_app",
	})
	if err != nil {
		t.Fatal(err)
	}

	handler := s.Handler()
	spawnBody := `{"name":"Backend API Pentest","description":"API discovered in APK","goal":"Test https://api.example.org/v1 auth and IDOR","urls":["https://api.example.org"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/internal/strix/"+parentTask.ID+"/spawn-web-task", strings.NewReader(spawnBody))
	req.Header.Set("Authorization", "Bearer "+s.strix.bridgeSecret)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("spawn-web-task status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK     bool   `json:"ok"`
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if !resp.OK || resp.TaskID == "" {
		t.Fatalf("unexpected spawn response: %s", rec.Body.String())
	}
	child, ok := s.m.Task(resp.TaskID)
	if !ok || child.EngineType != "web" {
		t.Fatalf("expected child web task, got ok=%v engine=%v", ok, child)
	}
	if srcs := child.lifecycleSnapshot().SourceTaskIDs; len(srcs) != 1 || strconv.FormatInt(srcs[0], 10) != parentTask.ID {
		t.Fatalf("expected child source_task_ids=[%s], got %v", parentTask.ID, srcs)
	}
}
