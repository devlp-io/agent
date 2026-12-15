package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingMonitorExtractionAndManualTest(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	if _, err := m.PG().UpsertPlatformUser("local-admin", "admin@test.local", "Admin", true, true); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	_, _ = m.PG().Exec(`DELETE FROM tasks`)

	// Mock upstream app server serving a leaked image, a login endpoint, and a bucket index.
	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/leaked/receipt.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		case "/api/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"demo.jwt.token","user":"alice@example.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	taskObj, err := m.CreateTaskWithOptions("Monitor Test Target", "Audit API and leaked data", db.TaskCreateOptions{
		Name: "Monitor Test",
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskNum := atoi64Default(taskObj.ID, 0)

	// Stage a workspace screenshot inside tasks/<id>/
	wsImg := filepath.Join(workDir, "tasks", taskObj.ID, "proof.png")
	if err := os.MkdirAll(filepath.Dir(wsImg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsImg, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	jwtSample := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"42","role":"admin"}`)) +
		".sig123456"

	evidence := strings.Join([]string{
		"Leaked image URL: " + upstream.URL + "/leaked/receipt.png",
		`Account login: ` + upstream.URL + `/api/login {"email":"alice@example.com","password":"Password123!"}`,
		"Token: " + jwtSample,
		"Bucket: deentire-application.appspot.com",
		"curl -X POST " + upstream.URL + `/api/login -H 'Content-Type: application/json' -d '{"email":"alice@example.com","password":"Password123!"}'`,
	}, "\n")

	fID, err := m.PG().AddFinding(taskNum, 0, "Information Disclosure", "Leaked customer account and receipt media", "high",
		"Exposed user account and receipt PNG", evidence, "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()

	// 1. Fetch monitor payload
	req := httptest.NewRequest(http.MethodGet, "/api/exploration/findings/"+int64Str(fID)+"/monitor", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("monitor status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload monitorPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Images) < 2 {
		t.Fatalf("expected >=2 images (remote + workspace), got %+v", payload.Images)
	}
	if len(payload.Accounts) == 0 || payload.Accounts[0].Username != "alice@example.com" || payload.Accounts[0].Password != "Password123!" {
		t.Fatalf("expected extracted account alice@example.com, got %+v", payload.Accounts)
	}
	if len(payload.Tokens) == 0 || payload.Tokens[0].ClaimsJSON["role"] != "admin" {
		t.Fatalf("expected decoded JWT role=admin, got %+v", payload.Tokens)
	}
	if len(payload.CurLs) == 0 || payload.CurLs[0].Method != "POST" {
		t.Fatalf("expected extracted curl POST command, got %+v", payload.CurLs)
	}
	if len(payload.Buckets) == 0 || payload.Buckets[0].Name != "deentire-application.appspot.com" {
		t.Fatalf("expected Firebase bucket detection, got %+v", payload.Buckets)
	}

	// 2. Proxy remote image safely & reject traversal workspace path
	imgReq := httptest.NewRequest(http.MethodGet, "/api/exploration/findings/"+int64Str(fID)+"/monitor/image?url="+upstream.URL+"/leaked/receipt.png", nil)
	imgReq.Header.Set("Authorization", "Bearer "+tok)
	imgRec := httptest.NewRecorder()
	handler.ServeHTTP(imgRec, imgReq)
	if imgRec.Code != http.StatusOK || !strings.HasPrefix(imgRec.Header().Get("Content-Type"), "image/png") {
		t.Fatalf("image proxy failed status=%d ct=%s", imgRec.Code, imgRec.Header().Get("Content-Type"))
	}

	travReq := httptest.NewRequest(http.MethodGet, "/api/exploration/findings/"+int64Str(fID)+"/monitor/image?path=../../etc/passwd", nil)
	travReq.Header.Set("Authorization", "Bearer "+tok)
	travRec := httptest.NewRecorder()
	handler.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusNotFound {
		t.Fatalf("expected traversal rejection 404, got %d", travRec.Code)
	}

	// 3. Execute manual HTTP request via Monitor sandbox runner
	execBody, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     upstream.URL + "/api/login",
		"headers": map[string]string{"Content-Type": "application/json"},
		"body":    `{"email":"alice@example.com","password":"Password123!"}`,
	})
	exReq := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+int64Str(fID)+"/monitor/request", bytes.NewReader(execBody))
	exReq.Header.Set("Authorization", "Bearer "+tok)
	exRec := httptest.NewRecorder()
	handler.ServeHTTP(exRec, exReq)
	if exRec.Code != http.StatusOK || !strings.Contains(exRec.Body.String(), "demo.jwt.token") {
		t.Fatalf("manual request execution failed status=%d body=%s", exRec.Code, exRec.Body.String())
	}
}

func atoi64Default(s string, d int64) int64 {
	var v int64
	_ = json.Unmarshal([]byte(s), &v)
	if v == 0 {
		return d
	}
	return v
}

func int64Str(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func init() {
	_ = time.Now()
}

func TestMonitorFindingToolAndCRUD(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	if _, err := m.PG().UpsertPlatformUser("local-admin", "admin@test.local", "Admin", true, true); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	_, _ = m.PG().Exec(`DELETE FROM tasks`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	taskObj, err := m.CreateTaskWithOptions("Agent Monitor Test", "Verify monitor_finding tool", db.TaskCreateOptions{Name: "Agent Monitor"})
	if err != nil {
		t.Fatal(err)
	}
	fID, err := m.PG().AddFinding(atoi64Default(taskObj.ID, 0), 0, "IDOR", "Account takeover", "critical", "Test", "Evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	tool := s.toolMonitorFinding()
	// 1. Agent adds an account with embedded login URL
	addIn, _ := json.Marshal(map[string]any{
		"action":     "add",
		"finding_id": fID,
		"item_type":  "account",
		"label":      "Admin Account",
		"username":   "root@example.com",
		"password":   "S3cret!",
		"login_url":  "https://app.example.com/login",
	})
	addRes, err := tool.Call(ctx, addIn, nil)
	if err != nil || addRes.IsError {
		t.Fatalf("tool add failed: err=%v res=%+v", err, addRes)
	}
	var added db.FindingMonitorItem
	_ = json.Unmarshal([]byte(addRes.Flatten()), &added)
	if added.ID <= 0 || added.ItemType != "account" {
		t.Fatalf("unexpected added item: %+v", added)
	}

	// 2. Verify monitor_finding is bound to all operational agents
	tools, err := m.PG().ListTools()
	if err != nil {
		t.Fatal(err)
	}
	var agentSet = map[string]bool{}
	for _, tl := range tools {
		if tl.Key == "monitor_finding" {
			for _, ag := range tl.Agents {
				agentSet[ag] = true
			}
			break
		}
	}
	for _, agentKey := range []string{"auto", "mainagent", "planner", "worker", "pentest", "reporter", "toolkiter"} {
		if !agentSet[agentKey] {
			t.Fatalf("expected agent %q to have monitor_finding bound in %+v", agentKey, agentSet)
		}
	}

	// 3. Agent updates and deletes item cleanly
	updIn, _ := json.Marshal(map[string]any{
		"action":     "update",
		"finding_id": fID,
		"item_id":    added.ID,
		"label":      "SuperAdmin Account",
	})
	updRes, err := tool.Call(ctx, updIn, nil)
	if err != nil || updRes.IsError || !strings.Contains(updRes.Flatten(), "SuperAdmin Account") {
		t.Fatalf("tool update failed: %+v err=%v", updRes, err)
	}

	delIn, _ := json.Marshal(map[string]any{
		"action":     "delete",
		"finding_id": fID,
		"item_id":    added.ID,
	})
	delRes, err := tool.Call(ctx, delIn, nil)
	if err != nil || delRes.IsError {
		t.Fatalf("tool delete failed: %+v err=%v", delRes, err)
	}
}
