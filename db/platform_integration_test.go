package db

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestPlatformBillingAndCLIIntegration(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set; skipping live PostgreSQL integration test")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	ctx := context.Background()
	uid := "test-op-int-001"
	_, _ = d.Exec(`DELETE FROM audit_logs WHERE actor_user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM cli_devices WHERE user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM cli_connect_tokens WHERE user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM billing_usage_events WHERE user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM credit_transactions WHERE user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM payments WHERE user_id = $1`, uid)
	_, _ = d.Exec(`DELETE FROM platform_users WHERE id = $1`, uid)

	u, err := d.UpsertPlatformUser(uid, "int-operator@somscan.test", "Integration Operator", true, false)
	if err != nil {
		t.Fatalf("UpsertPlatformUser: %v", err)
	}
	if u.Role != "operator" || u.CreditBalanceMicros != 0 {
		t.Fatalf("unexpected initial user: role=%s balance=%d", u.Role, u.CreditBalanceMicros)
	}

	// Minimum purchase & idempotent payment completion ($10.00).
	pay, err := d.CreatePayment(uid, 10*MicrosPerDollar, "sandbox", "ref-int-1", "")
	if err != nil {
		t.Fatalf("CreatePayment: %v", err)
	}
	if _, err := d.CompletePaymentIdempotent(ctx, pay.ID, "ref-int-1"); err != nil {
		t.Fatalf("CompletePaymentIdempotent 1: %v", err)
	}
	if _, err := d.CompletePaymentIdempotent(ctx, pay.ID, "ref-int-1"); err != nil {
		t.Fatalf("CompletePaymentIdempotent 2: %v", err)
	}
	uAfterPay, err := d.GetPlatformUser(uid)
	if err != nil {
		t.Fatalf("GetPlatformUser: %v", err)
	}
	if uAfterPay.CreditBalanceMicros != 10*MicrosPerDollar {
		t.Fatalf("expected 10 USD after idempotent double-complete, got %d", uAfterPay.CreditBalanceMicros)
	}

	// Reserve, charge 2x provider cost, and release.
	if err := d.ReserveTaskCredits(ctx, uid, 999901, DefaultTaskReserveMicros); err != nil {
		t.Fatalf("ReserveTaskCredits: %v", err)
	}
	insufficient, err := d.ChargeTaskUsage(ctx, uid, 999901, "deepseek-chat", 1000000, 1000000, 0, "int-usage-1")
	if err != nil {
		t.Fatalf("ChargeTaskUsage: %v", err)
	}
	if insufficient {
		t.Fatalf("expected ChargeTaskUsage not to report insufficient credits")
	}
	uAfterCharge, err := d.GetPlatformUser(uid)
	if err != nil {
		t.Fatalf("GetPlatformUser after charge: %v", err)
	}
	if uAfterCharge.CreditBalanceMicros >= 10*MicrosPerDollar {
		t.Fatalf("expected balance to decrease after ChargeTaskUsage, still %d", uAfterCharge.CreditBalanceMicros)
	}
	if err := d.ReleaseTaskReservation(ctx, 999901); err != nil {
		t.Fatalf("ReleaseTaskReservation: %v", err)
	}

	// Insufficient reserve should fail cleanly without going negative.
	if err := d.ReserveTaskCredits(ctx, uid, 999902, 500*MicrosPerDollar); err == nil {
		t.Fatalf("expected error reserving more than available balance")
	}

	// CLI connect token: single use, device verification, and revocation.
	plainTok, _, err := d.CreateCLIConnectToken(uid, 10*time.Minute)
	if err != nil {
		t.Fatalf("CreateCLIConnectToken: %v", err)
	}
	devTok, gotUID, dev, err := d.ExchangeCLIConnectToken(ctx, plainTok, "dev-int-1", "wsl-box", "linux", "amd64")
	if err != nil {
		t.Fatalf("ExchangeCLIConnectToken: %v", err)
	}
	if gotUID != uid || devTok == "" {
		t.Fatalf("unexpected device exchange result")
	}
	if _, _, _, err := d.ExchangeCLIConnectToken(ctx, plainTok, "dev-int-1", "wsl-box", "linux", "amd64"); err == nil {
		t.Fatalf("expected second use of single-use connect token to fail")
	}
	verDev, verUser, err := d.VerifyCLIDeviceToken(devTok)
	if err != nil || verUser.ID != uid || verDev.ID != dev.ID {
		t.Fatalf("VerifyCLIDeviceToken failed: %v", err)
	}
	if err := d.RevokeCLIDevice(dev.ID, uid); err != nil {
		t.Fatalf("RevokeCLIDevice: %v", err)
	}
	if _, _, err := d.VerifyCLIDeviceToken(devTok); err == nil {
		t.Fatalf("expected revoked device token to fail verification")
	}
}
