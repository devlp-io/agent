package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestComputeTokenCosts(t *testing.T) {
	p := db.ModelPricing{
		ModelPattern:           "deepseek-chat",
		InputPer1MMicros:       270_000,
		OutputPer1MMicros:      1_100_000,
		CachedInputPer1MMicros: 70_000,
		Multiplier:             2.0,
		Version:                1,
	}
	// 1M uncached input ($0.27) + 1M cached input ($0.07) + 1M output ($1.10) = $1.44 provider -> $2.88 user
	prov, user := db.ComputeTokenCosts(p, 2_000_000, 1_000_000, 1_000_000)
	if prov != 1_440_000 {
		t.Fatalf("providerCostMicros = %d, want 1440000", prov)
	}
	if user != 2_880_000 {
		t.Fatalf("userChargeMicros = %d, want 2880000 (2x)", user)
	}
}

func TestVerifyStripeSignature(t *testing.T) {
	payload := []byte(`{"type":"checkout.session.completed"}`)
	secret := "whsec_test_secret"
	ts := "1700000000"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(payload)
	sig := "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))

	if !verifyStripeSignature(payload, sig, secret) {
		t.Fatal("expected valid Stripe signature to verify")
	}
	if verifyStripeSignature(payload, sig, "wrong_secret") {
		t.Fatal("expected wrong secret to fail")
	}
	if verifyStripeSignature([]byte(`{"tampered":true}`), sig, secret) {
		t.Fatal("expected tampered payload to fail")
	}
}

func TestAdminOnlyRoute(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{"GET", "/api/admin/overview", true},
		{"POST", "/api/admin/users/1/credits", true},
		{"POST", "/api/llm", true},
		{"POST", "/api/agents", true},
		{"DELETE", "/api/skills/rea", true},
		{"PUT", "/api/settings", true},
		{"GET", "/api/llm", false},
		{"GET", "/api/skills", false},
		{"POST", "/api/tasks", false},
		{"POST", "/api/platform/payments/checkout", false},
	}
	for _, tc := range cases {
		if got := isAdminOnlyRoute(tc.method, tc.path); got != tc.want {
			t.Errorf("isAdminOnlyRoute(%s, %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestCORSOrigin(t *testing.T) {
	t.Setenv("SOMSCAN_CORS_ORIGINS", "https://somscan.vercel.app,https://*.vercel.app")
	if got := allowedCORSOrigin("https://somscan.vercel.app"); got != "https://somscan.vercel.app" {
		t.Fatalf("exact origin = %q", got)
	}
	if got := allowedCORSOrigin("https://preview-123.vercel.app"); got != "https://preview-123.vercel.app" {
		t.Fatalf("wildcard origin = %q", got)
	}
	if got := allowedCORSOrigin("https://evil.example.com"); got != "" {
		t.Fatalf("unexpectedly allowed evil origin: %q", got)
	}
}

