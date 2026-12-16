package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestAndroidABIToFridaMapping(t *testing.T) {
	cases := []struct {
		abi  string
		want string
	}{
		{"arm64-v8a", "arm64"},
		{"armeabi-v7a", "arm"},
		{"armeabi", "arm"},
		{"x86_64", "x86_64"},
		{"x86", "x86"},
		{"", "arm64"},
	}
	for _, tc := range cases {
		if got := mapAndroidABIToFrida(tc.abi); got != tc.want {
			t.Errorf("mapAndroidABIToFrida(%q) = %q, want %q", tc.abi, got, tc.want)
		}
	}
}

func TestAndroidResolveAPKPathConfinement(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	// Traversal outside workspace must fail.
	if _, err := s.resolveAPKPath("../../etc/passwd"); err == nil {
		t.Fatalf("expected traversal path to be rejected")
	}
	if _, err := s.resolveAPKPath("/etc/passwd"); err == nil {
		t.Fatalf("expected outside absolute path to be rejected")
	}

	// Valid APK inside workspace must succeed.
	apkDir := filepath.Join(workDir, "uploads")
	if err := os.MkdirAll(apkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	apkFile := filepath.Join(apkDir, "app.apk")
	if err := os.WriteFile(apkFile, []byte("PK\x03\x04"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := s.resolveAPKPath("uploads/app.apk")
	if err != nil {
		t.Fatalf("expected valid relative path to resolve, got %v", err)
	}
	want, _ := filepath.Abs(apkFile)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAndroidRoutesAndTools(t *testing.T) {
	workDir := t.TempDir()
	m, err := NewManager(workDir, "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, "", workDir, workDir)
	defer stopTestServer(t, s, cancel)

	mux := http.NewServeMux()
	s.registerAndroidRoutes(mux)
	s.registerEmulatorRoutes(mux)

	// GET /api/android/emulator/status should return 200 with sdk_installed boolean.
	req := httptest.NewRequest(http.MethodGet, "/api/android/emulator/status", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/android/emulator/status status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// GET /api/android/devices should return 200 with adb_available boolean.
	req = httptest.NewRequest(http.MethodGet, "/api/android/devices", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/android/devices status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var devResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &devResp); err != nil {
		t.Fatalf("unmarshal /api/android/devices: %v", err)
	}
	if _, ok := devResp["adb_available"]; !ok {
		t.Fatalf("expected adb_available field in response: %v", devResp)
	}

	// POST /api/android/pair with invalid address must return 400.
	req = httptest.NewRequest(http.MethodPost, "/api/android/pair", bytes.NewBufferString(`{"address":"invalid","code":"123456"}`))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/android/pair invalid address status = %d, want 400", rec.Code)
	}

	// POST /api/android/connect with invalid address must return 400.
	req = httptest.NewRequest(http.MethodPost, "/api/android/connect", bytes.NewBufferString(`{"address":"not-host-port"}`))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/android/connect invalid address status = %d, want 400", rec.Code)
	}

	// POST /api/android/devices/{serial}/frida/run with invalid package_name must return 400.
	req = httptest.NewRequest(http.MethodPost, "/api/android/devices/emulator-5554/frida/run", bytes.NewBufferString(`{"package_name":"bad;pkg","script_name":"ssl_bypass"}`))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST frida/run invalid pkg status = %d, want 400", rec.Code)
	}

	// POST /api/android/devices/{serial}/pin-port with invalid serial must return 400.
	req = httptest.NewRequest(http.MethodPost, "/api/android/devices/bad;serial/pin-port", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST pin-port invalid serial status = %d, want 400", rec.Code)
	}

	// Verify emulator profiles recommendation and Play Store catalog.
	profs := buildEmulatorProfiles(emulatorHostSpecs{RAMTotalMB: 7800, CPUCores: 8, KVMAccessible: false}, []string{"somscan_avd"})
	if len(profs) < 4 {
		t.Fatalf("expected >= 4 emulator profiles, got %d", len(profs))
	}
	var hasRec, hasPlay, hasHighIncompat bool
	for _, p := range profs {
		if p.Recommended && p.Installed {
			hasRec = true
		}
		if p.GooglePlay {
			hasPlay = true
		}
		if p.Tier == "high" && !p.Compatible {
			hasHighIncompat = true
		}
	}
	if !hasRec || !hasPlay || !hasHighIncompat {
		t.Fatalf("profile checks failed: rec=%v play=%v highIncompat=%v", hasRec, hasPlay, hasHighIncompat)
	}

	// Verify agent tools are defined and seeded to operational agents.
	if s.toolAndroidDevice() == nil || s.toolAndroidFrida() == nil || s.toolAndroidEmulator() == nil {
		t.Fatalf("expected toolAndroidDevice, toolAndroidFrida, and toolAndroidEmulator to be non-nil")
	}

	for _, toolKey := range []string{"android_device", "android_frida", "android_emulator"} {
		var agentsRaw []byte
		if err := s.m.pg.QueryRow(`SELECT agents FROM tools WHERE key = $1`, toolKey).Scan(&agentsRaw); err != nil {
			t.Fatalf("query tools(%s): %v", toolKey, err)
		}
		var bound []string
		if err := json.Unmarshal(agentsRaw, &bound); err != nil {
			t.Fatalf("unmarshal agents for %s: %v", toolKey, err)
		}
		boundSet := map[string]bool{}
		for _, a := range bound {
			boundSet[a] = true
		}
		for _, role := range []string{"toolkiter", "auto", "mainagent", "pentest", "worker", "planner"} {
			if !boundSet[role] {
				t.Fatalf("tool %s missing agent binding for %s (got %v)", toolKey, role, bound)
			}
		}
	}
}
