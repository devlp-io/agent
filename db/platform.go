package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// MicrosPerDollar = $1.00 = 1,000,000 microdollars for exact integer billing math.
	MicrosPerDollar int64 = 1_000_000
	// MinPurchaseMicros = $4.00 minimum credit purchase.
	MinPurchaseMicros int64 = 4_000_000
	// DefaultTaskReserveMicros = $0.25 reserved when starting a task.
	DefaultTaskReserveMicros int64 = 250_000
)

var (
	ErrInsufficientCredits = errors.New("insufficient credit balance")
	ErrAccountSuspended    = errors.New("account is suspended")
	ErrInvalidCLIToken     = errors.New("invalid, expired, or already-used CLI connection token")
	ErrPaymentBelowMin     = errors.New("minimum credit purchase is $4.00")
)

type PlatformUser struct {
	ID                    string    `json:"id"`
	Username              string    `json:"username"`
	Email                 string    `json:"email"`
	DisplayName           string    `json:"display_name"`
	Role                  string    `json:"role"`
	Status                string    `json:"status"`
	EmailVerified         bool      `json:"email_verified"`
	CreditBalanceMicros   int64     `json:"credit_balance_micros"`
	ReservedBalanceMicros int64     `json:"reserved_balance_micros"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type CreditTransaction struct {
	ID                 int64     `json:"id"`
	UserID             string    `json:"user_id"`
	TxType             string    `json:"tx_type"`
	AmountMicros       int64     `json:"amount_micros"`
	BalanceAfterMicros int64     `json:"balance_after_micros"`
	Description        string    `json:"description"`
	PaymentID          *int64    `json:"payment_id,omitempty"`
	TaskID             *int64    `json:"task_id,omitempty"`
	IdempotencyKey     string    `json:"idempotency_key,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
}

type ModelPricing struct {
	ID                     int64     `json:"id"`
	ModelPattern           string    `json:"model_pattern"`
	InputPer1MMicros       int64     `json:"input_per_1m_micros"`
	OutputPer1MMicros      int64     `json:"output_per_1m_micros"`
	CachedInputPer1MMicros int64     `json:"cached_input_per_1m_micros"`
	Multiplier             float64   `json:"multiplier"`
	Version                int       `json:"version"`
	Active                 bool      `json:"active"`
	CreatedAt              time.Time `json:"created_at"`
}

type BillingUsageEvent struct {
	ID                 int64     `json:"id"`
	UserID             string    `json:"user_id"`
	TaskID             *int64    `json:"task_id,omitempty"`
	Model              string    `json:"model"`
	PricingVersion     int       `json:"pricing_version"`
	InputTokens        int       `json:"input_tokens"`
	OutputTokens       int       `json:"output_tokens"`
	CachedTokens       int       `json:"cached_tokens"`
	ProviderCostMicros int64     `json:"provider_cost_micros"`
	UserChargeMicros   int64     `json:"user_charge_micros"`
	GrossMarginMicros  int64     `json:"gross_margin_micros"`
	CreatedAt          time.Time `json:"created_at"`
}

type PaymentRecord struct {
	ID           int64      `json:"id"`
	UserID       string     `json:"user_id"`
	AmountMicros int64      `json:"amount_micros"`
	Status       string     `json:"status"`
	Provider     string     `json:"provider"`
	ProviderRef  string     `json:"provider_ref,omitempty"`
	CheckoutURL  string     `json:"checkout_url,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

type CLIDevice struct {
	ID         int64     `json:"id"`
	UserID     string    `json:"user_id"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	Status     string    `json:"status"`
	LastSeenAt time.Time `json:"last_seen_at"`
	CreatedAt  time.Time `json:"created_at"`
}

type AuditLog struct {
	ID          int64     `json:"id"`
	ActorUserID string    `json:"actor_user_id"`
	Action      string    `json:"action"`
	TargetType  string    `json:"target_type"`
	TargetID    string    `json:"target_id"`
	Detail      string    `json:"detail"`
	IP          string    `json:"ip"`
	CreatedAt   time.Time `json:"created_at"`
}

type AdminBillingSummary struct {
	TotalCreditsSoldMicros     int64 `json:"total_credits_sold_micros"`
	TotalUserChargedMicros     int64 `json:"total_user_charged_micros"`
	TotalProviderCostMicros    int64 `json:"total_provider_cost_micros"`
	TotalGrossMarginMicros     int64 `json:"total_gross_margin_micros"`
	TotalUserBalancesMicros    int64 `json:"total_user_balances_micros"`
	PendingPaymentsCount       int64 `json:"pending_payments_count"`
	FailedPaymentsCount        int64 `json:"failed_payments_count"`
	ActiveUsersCount           int64 `json:"active_users_count"`
	ActiveCLIDevicesCount      int64 `json:"active_cli_devices_count"`
}

func HashTokenSHA256(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

func GenerateSecureToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// UpsertPlatformUser creates or updates a user on sign-in/signup.
// New users are always created with role='operator', credit_balance_micros=0.
// Role is never accepted from client input.
func (d *DB) UpsertPlatformUser(id, email, displayName string, emailVerified bool, forceAdmin bool) (*PlatformUser, error) {
	role := "operator"
	if forceAdmin {
		role = "admin"
	}
	var u PlatformUser
	err := d.QueryRow(`
INSERT INTO platform_users (id, username, email, display_name, role, status, email_verified)
VALUES ($1, '', $2, $3, $4, 'active', $5)
ON CONFLICT (id) DO UPDATE SET
	email = EXCLUDED.email,
	display_name = CASE WHEN EXCLUDED.display_name <> '' THEN EXCLUDED.display_name ELSE platform_users.display_name END,
	email_verified = EXCLUDED.email_verified,
	role = CASE WHEN $6 THEN 'admin' ELSE platform_users.role END,
	updated_at = now()
RETURNING id, username, email, display_name, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at`,
		id, strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(displayName), role, emailVerified, forceAdmin,
	).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) GetPlatformUser(id string) (*PlatformUser, error) {
	var u PlatformUser
	err := d.QueryRow(`
SELECT id, username, email, display_name, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at
FROM platform_users WHERE id = $1`, id,
	).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) ListPlatformUsers(search string, limit int) ([]PlatformUser, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := "%" + strings.ToLower(strings.TrimSpace(search)) + "%"
	rows, err := d.Query(`
SELECT id, username, email, display_name, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at
FROM platform_users
WHERE $1 = '%%' OR lower(username) LIKE $1 OR lower(email) LIKE $1 OR lower(display_name) LIKE $1 OR lower(id) LIKE $1
ORDER BY created_at DESC LIMIT $2`, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PlatformUser
	for rows.Next() {
		var u PlatformUser
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateLocalPlatformUser creates a username/password user account with optional initial credits.
func (d *DB) CreateLocalPlatformUser(ctx context.Context, username, email, displayName, passwordHash, role string, initialCreditsMicros int64) (*PlatformUser, error) {
	uname := strings.TrimSpace(username)
	if uname == "" {
		return nil, fmt.Errorf("username is required")
	}
	if role != "admin" && role != "operator" {
		role = "operator"
	}
	if strings.TrimSpace(email) == "" {
		email = strings.ToLower(uname) + "@somscan.local"
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = uname
	}
	tok, err := GenerateSecureToken(8)
	if err != nil {
		return nil, err
	}
	id := "local-" + tok
	var u PlatformUser
	err = d.QueryRowContext(ctx, `
INSERT INTO platform_users (id, username, email, display_name, password_hash, role, status, email_verified)
VALUES ($1, $2, $3, $4, $5, $6, 'active', true)
RETURNING id, username, email, display_name, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at`,
		id, uname, strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(displayName), passwordHash, role,
	).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if initialCreditsMicros > 0 {
		bal, err := d.AddCreditsIdempotent(ctx, u.ID, "admin_grant", initialCreditsMicros, "Initial credit grant on account creation", nil, "init-"+u.ID)
		if err == nil {
			u.CreditBalanceMicros = bal
		}
	}
	return &u, nil
}

// SeedAdminAccount ensures a local admin account with the given username exists.
func (d *DB) SeedAdminAccount(ctx context.Context, username, passwordHash string) error {
	uname := strings.TrimSpace(username)
	if uname == "" || passwordHash == "" {
		return nil
	}
	id := "local-" + strings.ToLower(uname)
	email := strings.ToLower(uname) + "@somscan.local"
	_, err := d.ExecContext(ctx, `
INSERT INTO platform_users (id, username, email, display_name, password_hash, role, status, email_verified)
VALUES ($1, $2, $3, $4, $5, 'admin', 'active', true)
ON CONFLICT (lower(username)) WHERE username <> '' DO UPDATE SET
	role = 'admin',
	password_hash = CASE WHEN platform_users.password_hash = '' THEN EXCLUDED.password_hash ELSE platform_users.password_hash END,
	updated_at = now()`,
		id, uname, email, uname, passwordHash)
	return err
}

// GetPlatformUserByUsername looks up a user by username (case-insensitive) or email, returning the user and password_hash.
func (d *DB) GetPlatformUserByUsername(username string) (*PlatformUser, string, error) {
	q := strings.ToLower(strings.TrimSpace(username))
	var u PlatformUser
	var pwHash string
	err := d.QueryRow(`
SELECT id, username, email, display_name, password_hash, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at
FROM platform_users
WHERE (username <> '' AND lower(username) = $1) OR lower(email) = $1
LIMIT 1`, q,
	).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &pwHash, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, "", err
	}
	return &u, pwHash, nil
}

// UpdatePlatformUserProfile updates editable profile fields and optionally resets password.
func (d *DB) UpdatePlatformUserProfile(userID, username, email, displayName, role, status, newPasswordHash string) (*PlatformUser, error) {
	if role != "" && role != "admin" && role != "operator" {
		return nil, fmt.Errorf("invalid role %q", role)
	}
	if status != "" && status != "active" && status != "suspended" {
		return nil, fmt.Errorf("invalid status %q", status)
	}
	var u PlatformUser
	err := d.QueryRow(`
UPDATE platform_users
SET username = CASE WHEN $2 <> '' THEN $2 ELSE username END,
    email = CASE WHEN $3 <> '' THEN lower($3) ELSE email END,
    display_name = CASE WHEN $4 <> '' THEN $4 ELSE display_name END,
    role = COALESCE(NULLIF($5,''), role),
    status = COALESCE(NULLIF($6,''), status),
    password_hash = CASE WHEN $7 <> '' THEN $7 ELSE password_hash END,
    updated_at = now()
WHERE id = $1
RETURNING id, username, email, display_name, role, status, email_verified, credit_balance_micros, reserved_balance_micros, created_at, updated_at`,
		userID, strings.TrimSpace(username), strings.TrimSpace(email), strings.TrimSpace(displayName), role, status, newPasswordHash,
	).Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (d *DB) UpdatePlatformUserAdmin(userID, role, status string) error {
	if role != "" && role != "admin" && role != "operator" {
		return fmt.Errorf("invalid role %q", role)
	}
	if status != "" && status != "active" && status != "suspended" {
		return fmt.Errorf("invalid status %q", status)
	}
	_, err := d.Exec(`
UPDATE platform_users
SET role = COALESCE(NULLIF($2,''), role),
    status = COALESCE(NULLIF($3,''), status),
    updated_at = now()
WHERE id = $1`, userID, role, status)
	return err
}

// DeletePlatformUser deletes a platform user and cascades its devices, tokens,
// payments, usage events, and credit transactions.
func (d *DB) DeletePlatformUser(userID string) error {
	res, err := d.Exec(`DELETE FROM platform_users WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// AddCreditsIdempotent adds credits inside a transaction guarded by idempotency_key.
func (d *DB) AddCreditsIdempotent(ctx context.Context, userID, txType string, amountMicros int64, desc string, paymentID *int64, idempotencyKey string) (int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if idempotencyKey != "" {
		var existingBalance int64
		err := tx.QueryRowContext(ctx, `SELECT balance_after_micros FROM credit_transactions WHERE idempotency_key = $1`, idempotencyKey).Scan(&existingBalance)
		if err == nil {
			return existingBalance, tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}

	var cur int64
	if err := tx.QueryRowContext(ctx, `SELECT credit_balance_micros FROM platform_users WHERE id = $1 FOR UPDATE`, userID).Scan(&cur); err != nil {
		return 0, err
	}
	next := cur + amountMicros
	if next < 0 {
		return 0, ErrInsufficientCredits
	}
	if _, err := tx.ExecContext(ctx, `UPDATE platform_users SET credit_balance_micros = $2, updated_at = now() WHERE id = $1`, userID, next); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO credit_transactions (user_id, tx_type, amount_micros, balance_after_micros, description, payment_id, idempotency_key)
VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7,''))`,
		userID, txType, amountMicros, next, desc, paymentID, idempotencyKey); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// ReserveTaskCredits atomically verifies balance and moves reserveMicros from available
// credit_balance_micros into reserved_balance_micros.
func (d *DB) ReserveTaskCredits(ctx context.Context, userID string, taskID, reserveMicros int64) error {
	if reserveMicros <= 0 {
		reserveMicros = DefaultTaskReserveMicros
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var bal, res int64
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT credit_balance_micros, reserved_balance_micros, status FROM platform_users WHERE id = $1 FOR UPDATE`, userID).Scan(&bal, &res, &status); err != nil {
		return err
	}
	if status != "active" {
		return ErrAccountSuspended
	}
	if bal < reserveMicros {
		return ErrInsufficientCredits
	}
	newBal := bal - reserveMicros
	newRes := res + reserveMicros
	if _, err := tx.ExecContext(ctx, `UPDATE platform_users SET credit_balance_micros = $2, reserved_balance_micros = $3, updated_at = now() WHERE id = $1`, userID, newBal, newRes); err != nil {
		return err
	}
	if taskID > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET owner_user_id = $2, reserved_credits_micros = reserved_credits_micros + $3 WHERE id = $1`, taskID, userID, reserveMicros); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO credit_transactions (user_id, tx_type, amount_micros, balance_after_micros, description, task_id, idempotency_key)
VALUES ($1, 'reserve', $2, $3, $4, NULLIF($5,0), $6)`,
		userID, -reserveMicros, newBal, fmt.Sprintf("Credit reservation for task #%d", taskID), taskID, fmt.Sprintf("reserve:%s:%d", userID, taskID)); err != nil {
		return err
	}
	return tx.Commit()
}

// ResolveModelPricing returns the active pricing row matching model, or a safe default.
func (d *DB) ResolveModelPricing(model string) ModelPricing {
	m := strings.ToLower(strings.TrimSpace(model))
	rows, err := d.Query(`
SELECT id, model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active, created_at
FROM model_pricing WHERE active = TRUE ORDER BY length(model_pattern) DESC, version DESC`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var p ModelPricing
			if rows.Scan(&p.ID, &p.ModelPattern, &p.InputPer1MMicros, &p.OutputPer1MMicros, &p.CachedInputPer1MMicros, &p.Multiplier, &p.Version, &p.Active, &p.CreatedAt) == nil {
				if strings.Contains(m, strings.ToLower(p.ModelPattern)) {
					return p
				}
			}
		}
	}
	// Fallback: DeepSeek standard pricing at 2x multiplier
	return ModelPricing{
		ModelPattern:           "default",
		InputPer1MMicros:       270_000,
		OutputPer1MMicros:      1_100_000,
		CachedInputPer1MMicros: 70_000,
		Multiplier:             2.0,
		Version:                1,
		Active:                 true,
	}
}

// ComputeTokenCosts calculates exact providerCostMicros and userChargeMicros (multiplier * providerCost).
func ComputeTokenCosts(p ModelPricing, inputTokens, outputTokens, cachedTokens int) (providerMicros, userMicros int64) {
	uncachedIn := inputTokens - cachedTokens
	if uncachedIn < 0 {
		uncachedIn = 0
	}
	inCost := float64(uncachedIn) * float64(p.InputPer1MMicros) / 1_000_000.0
	cachedCost := float64(cachedTokens) * float64(p.CachedInputPer1MMicros) / 1_000_000.0
	outCost := float64(outputTokens) * float64(p.OutputPer1MMicros) / 1_000_000.0
	providerMicros = int64(math.Round(inCost + cachedCost + outCost))
	if providerMicros < 0 {
		providerMicros = 0
	}
	mult := p.Multiplier
	if mult < 1.0 {
		mult = 2.0
	}
	userMicros = int64(math.Round(float64(providerMicros) * mult))
	return providerMicros, userMicros
}

// ChargeTaskUsage atomically records billing_usage_events and deducts userChargeMicros
// from the task's reserved balance first, then available credit_balance_micros.
// Returns (insufficientFunds, error). Idempotent by idempotencyKey.
func (d *DB) ChargeTaskUsage(ctx context.Context, userID string, taskID int64, model string, inputTokens, outputTokens, cachedTokens int, idempotencyKey string) (bool, error) {
	if userID == "" {
		return false, nil
	}
	pricing := d.ResolveModelPricing(model)
	providerMicros, userMicros := ComputeTokenCosts(pricing, inputTokens, outputTokens, cachedTokens)
	marginMicros := userMicros - providerMicros

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	if idempotencyKey != "" {
		var existing int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM billing_usage_events WHERE idempotency_key = $1`, idempotencyKey).Scan(&existing)
		if err == nil {
			return false, tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}

	var bal, res int64
	if err := tx.QueryRowContext(ctx, `SELECT credit_balance_micros, reserved_balance_micros FROM platform_users WHERE id = $1 FOR UPDATE`, userID).Scan(&bal, &res); err != nil {
		return false, err
	}

	var taskReserved int64
	if taskID > 0 {
		_ = tx.QueryRowContext(ctx, `SELECT reserved_credits_micros FROM tasks WHERE id = $1 FOR UPDATE`, taskID).Scan(&taskReserved)
	}

	// Deduct from task reservation first, then user's available balance (never go below 0).
	fromTaskRes := userMicros
	if fromTaskRes > taskReserved {
		fromTaskRes = taskReserved
	}
	if fromTaskRes > res {
		fromTaskRes = res
	}
	rem := userMicros - fromTaskRes
	fromBal := rem
	insufficient := false
	if fromBal > bal {
		fromBal = bal
		insufficient = true
	}
	actualDeducted := fromTaskRes + fromBal
	newBal := bal - fromBal
	newRes := res - fromTaskRes

	if _, err := tx.ExecContext(ctx, `UPDATE platform_users SET credit_balance_micros = $2, reserved_balance_micros = $3, updated_at = now() WHERE id = $1`, userID, newBal, newRes); err != nil {
		return false, err
	}
	if taskID > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET reserved_credits_micros = GREATEST(0, reserved_credits_micros - $2), actual_credits_micros = actual_credits_micros + $3 WHERE id = $1`, taskID, fromTaskRes, actualDeducted); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO billing_usage_events (user_id, task_id, model, pricing_version, input_tokens, output_tokens, cached_tokens, provider_cost_micros, user_charge_micros, gross_margin_micros, idempotency_key)
VALUES ($1, NULLIF($2,0), $3, $4, $5, $6, $7, $8, $9, $10, NULLIF($11,''))`,
		userID, taskID, model, pricing.Version, inputTokens, outputTokens, cachedTokens, providerMicros, actualDeducted, actualDeducted-providerMicros, idempotencyKey); err != nil {
		return false, err
	}
	if actualDeducted > 0 {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO credit_transactions (user_id, tx_type, amount_micros, balance_after_micros, description, task_id, idempotency_key)
VALUES ($1, 'charge', $2, $3, $4, NULLIF($5,0), NULLIF($6,''))`,
			userID, -actualDeducted, newBal, fmt.Sprintf("Model usage (%s) on task #%d", model, taskID), taskID, idempotencyKey); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	_ = marginMicros
	return insufficient || (newBal == 0 && newRes == 0), nil
}

// ReleaseTaskReservation returns any unspent reserved credits back to the user's available balance.
func (d *DB) ReleaseTaskReservation(ctx context.Context, taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var owner string
	var taskRes int64
	if err := tx.QueryRowContext(ctx, `SELECT owner_user_id, reserved_credits_micros FROM tasks WHERE id = $1 FOR UPDATE`, taskID).Scan(&owner, &taskRes); err != nil {
		return nil
	}
	if owner == "" || taskRes <= 0 {
		return tx.Commit()
	}
	var bal, res int64
	if err := tx.QueryRowContext(ctx, `SELECT credit_balance_micros, reserved_balance_micros FROM platform_users WHERE id = $1 FOR UPDATE`, owner).Scan(&bal, &res); err != nil {
		return err
	}
	release := taskRes
	if release > res {
		release = res
	}
	newBal := bal + release
	newRes := res - release
	if _, err := tx.ExecContext(ctx, `UPDATE platform_users SET credit_balance_micros = $2, reserved_balance_micros = $3, updated_at = now() WHERE id = $1`, owner, newBal, newRes); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET reserved_credits_micros = 0 WHERE id = $1`, taskID); err != nil {
		return err
	}
	if release > 0 {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO credit_transactions (user_id, tx_type, amount_micros, balance_after_micros, description, task_id)
VALUES ($1, 'release', $2, $3, $4, $5)`,
			owner, release, newBal, fmt.Sprintf("Released unused reservation for task #%d", taskID), taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) ListUserTransactions(userID string, limit int) ([]CreditTransaction, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, user_id, tx_type, amount_micros, balance_after_micros, description, payment_id, task_id, COALESCE(idempotency_key,''), created_at
FROM credit_transactions
WHERE ($1 = '' OR user_id = $1)
ORDER BY id DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CreditTransaction
	for rows.Next() {
		var t CreditTransaction
		if err := rows.Scan(&t.ID, &t.UserID, &t.TxType, &t.AmountMicros, &t.BalanceAfterMicros, &t.Description, &t.PaymentID, &t.TaskID, &t.IdempotencyKey, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) ListUserUsage(userID string, limit int) ([]BillingUsageEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, user_id, task_id, model, pricing_version, input_tokens, output_tokens, cached_tokens, provider_cost_micros, user_charge_micros, gross_margin_micros, created_at
FROM billing_usage_events
WHERE ($1 = '' OR user_id = $1)
ORDER BY id DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BillingUsageEvent
	for rows.Next() {
		var u BillingUsageEvent
		if err := rows.Scan(&u.ID, &u.UserID, &u.TaskID, &u.Model, &u.PricingVersion, &u.InputTokens, &u.OutputTokens, &u.CachedTokens, &u.ProviderCostMicros, &u.UserChargeMicros, &u.GrossMarginMicros, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) ListModelPricing() ([]ModelPricing, error) {
	rows, err := d.Query(`
SELECT id, model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active, created_at
FROM model_pricing ORDER BY active DESC, model_pattern ASC, version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModelPricing
	for rows.Next() {
		var p ModelPricing
		if err := rows.Scan(&p.ID, &p.ModelPattern, &p.InputPer1MMicros, &p.OutputPer1MMicros, &p.CachedInputPer1MMicros, &p.Multiplier, &p.Version, &p.Active, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) UpsertModelPricing(ctx context.Context, pattern string, inMicros, outMicros, cachedMicros int64, multiplier float64) (*ModelPricing, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil, fmt.Errorf("model_pattern is required")
	}
	if multiplier < 1.0 {
		multiplier = 2.0
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var maxVer int
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM model_pricing WHERE model_pattern = $1`, pattern).Scan(&maxVer)
	if _, err := tx.ExecContext(ctx, `UPDATE model_pricing SET active = FALSE WHERE model_pattern = $1 AND active = TRUE`, pattern); err != nil {
		return nil, err
	}
	var p ModelPricing
	if err := tx.QueryRowContext(ctx, `
INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
VALUES ($1, $2, $3, $4, $5, $6, TRUE)
RETURNING id, model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active, created_at`,
		pattern, inMicros, outMicros, cachedMicros, multiplier, maxVer+1,
	).Scan(&p.ID, &p.ModelPattern, &p.InputPer1MMicros, &p.OutputPer1MMicros, &p.CachedInputPer1MMicros, &p.Multiplier, &p.Version, &p.Active, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, tx.Commit()
}

func (d *DB) CreatePayment(userID string, amountMicros int64, provider, providerRef, checkoutURL string) (*PaymentRecord, error) {
	if amountMicros < MinPurchaseMicros {
		return nil, ErrPaymentBelowMin
	}
	var p PaymentRecord
	err := d.QueryRow(`
INSERT INTO payments (user_id, amount_micros, status, provider, provider_ref, checkout_url)
VALUES ($1, $2, 'pending', $3, NULLIF($4,''), $5)
RETURNING id, user_id, amount_micros, status, provider, COALESCE(provider_ref,''), checkout_url, created_at, completed_at`,
		userID, amountMicros, provider, providerRef, checkoutURL,
	).Scan(&p.ID, &p.UserID, &p.AmountMicros, &p.Status, &p.Provider, &p.ProviderRef, &p.CheckoutURL, &p.CreatedAt, &p.CompletedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (d *DB) CompletePaymentIdempotent(ctx context.Context, paymentID int64, providerRef string) (*PaymentRecord, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var p PaymentRecord
	err = tx.QueryRowContext(ctx, `
SELECT id, user_id, amount_micros, status, provider, COALESCE(provider_ref,''), checkout_url, created_at, completed_at
FROM payments WHERE ($1 > 0 AND id = $1) OR ($2 <> '' AND provider_ref = $2) FOR UPDATE`,
		paymentID, providerRef,
	).Scan(&p.ID, &p.UserID, &p.AmountMicros, &p.Status, &p.Provider, &p.ProviderRef, &p.CheckoutURL, &p.CreatedAt, &p.CompletedAt)
	if err != nil {
		return nil, err
	}
	if p.Status == "completed" {
		return &p, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE payments SET status = 'completed', completed_at = now() WHERE id = $1`, p.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	pid := p.ID
	if _, err := d.AddCreditsIdempotent(ctx, p.UserID, "purchase", p.AmountMicros, fmt.Sprintf("Credit purchase ($%.2f)", float64(p.AmountMicros)/float64(MicrosPerDollar)), &pid, fmt.Sprintf("payment:%d", p.ID)); err != nil {
		return nil, err
	}
	p.Status = "completed"
	return &p, nil
}

func (d *DB) ListPayments(userID string, limit int) ([]PaymentRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`
SELECT id, user_id, amount_micros, status, provider, COALESCE(provider_ref,''), checkout_url, created_at, completed_at
FROM payments WHERE ($1 = '' OR user_id = $1) ORDER BY id DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PaymentRecord
	for rows.Next() {
		var p PaymentRecord
		if err := rows.Scan(&p.ID, &p.UserID, &p.AmountMicros, &p.Status, &p.Provider, &p.ProviderRef, &p.CheckoutURL, &p.CreatedAt, &p.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (d *DB) GetAdminBillingSummary() (*AdminBillingSummary, error) {
	var s AdminBillingSummary
	_ = d.QueryRow(`SELECT COALESCE(SUM(amount_micros),0) FROM payments WHERE status = 'completed'`).Scan(&s.TotalCreditsSoldMicros)
	_ = d.QueryRow(`SELECT COALESCE(SUM(user_charge_micros),0), COALESCE(SUM(provider_cost_micros),0), COALESCE(SUM(gross_margin_micros),0) FROM billing_usage_events`).Scan(&s.TotalUserChargedMicros, &s.TotalProviderCostMicros, &s.TotalGrossMarginMicros)
	_ = d.QueryRow(`SELECT COALESCE(SUM(credit_balance_micros),0) FROM platform_users`).Scan(&s.TotalUserBalancesMicros)
	_ = d.QueryRow(`SELECT COUNT(*) FROM payments WHERE status = 'pending'`).Scan(&s.PendingPaymentsCount)
	_ = d.QueryRow(`SELECT COUNT(*) FROM payments WHERE status = 'failed'`).Scan(&s.FailedPaymentsCount)
	_ = d.QueryRow(`SELECT COUNT(*) FROM platform_users WHERE status = 'active'`).Scan(&s.ActiveUsersCount)
	_ = d.QueryRow(`SELECT COUNT(*) FROM cli_devices WHERE status = 'active'`).Scan(&s.ActiveCLIDevicesCount)
	return &s, nil
}

func (d *DB) CreateCLIConnectToken(userID string, ttl time.Duration) (rawToken string, expiresAt time.Time, err error) {
	raw, err := GenerateSecureToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().Add(ttl)
	_, err = d.Exec(`INSERT INTO cli_connect_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)`, userID, HashTokenSHA256(raw), exp)
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, exp, nil
}

// ExchangeCLIConnectToken validates a single-use connect token atomically, marks it used,
// and registers/updates the CLI device with a fresh device bearer token.
func (d *DB) ExchangeCLIConnectToken(ctx context.Context, rawConnectToken, deviceID, deviceName, osName, arch string) (deviceToken string, userID string, dev *CLIDevice, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", "", nil, err
	}
	defer func() { _ = tx.Rollback() }()

	hash := HashTokenSHA256(strings.TrimSpace(rawConnectToken))
	var tokenID int64
	var expiresAt time.Time
	var usedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT id, user_id, expires_at, used_at FROM cli_connect_tokens WHERE token_hash = $1 FOR UPDATE`, hash).Scan(&tokenID, &userID, &expiresAt, &usedAt)
	if err != nil || usedAt.Valid || time.Now().After(expiresAt) {
		return "", "", nil, ErrInvalidCLIToken
	}
	if _, err := tx.ExecContext(ctx, `UPDATE cli_connect_tokens SET used_at = now() WHERE id = $1`, tokenID); err != nil {
		return "", "", nil, err
	}

	rawDevTok, err := GenerateSecureToken(32)
	if err != nil {
		return "", "", nil, err
	}
	if deviceID == "" {
		deviceID, _ = GenerateSecureToken(8)
	}
	var rec CLIDevice
	err = tx.QueryRowContext(ctx, `
INSERT INTO cli_devices (user_id, device_id, device_name, os, arch, token_hash, status, last_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, 'active', now())
ON CONFLICT (user_id, device_id) DO UPDATE SET
	device_name = EXCLUDED.device_name,
	os = EXCLUDED.os,
	arch = EXCLUDED.arch,
	token_hash = EXCLUDED.token_hash,
	status = 'active',
	last_seen_at = now()
RETURNING id, user_id, device_id, device_name, os, arch, status, last_seen_at, created_at`,
		userID, deviceID, deviceName, osName, arch, HashTokenSHA256(rawDevTok),
	).Scan(&rec.ID, &rec.UserID, &rec.DeviceID, &rec.DeviceName, &rec.OS, &rec.Arch, &rec.Status, &rec.LastSeenAt, &rec.CreatedAt)
	if err != nil {
		return "", "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", "", nil, err
	}
	return rawDevTok, userID, &rec, nil
}

func (d *DB) VerifyCLIDeviceToken(rawDeviceToken string) (*CLIDevice, *PlatformUser, error) {
	hash := HashTokenSHA256(strings.TrimSpace(rawDeviceToken))
	var dev CLIDevice
	var u PlatformUser
	err := d.QueryRow(`
SELECT d.id, d.user_id, d.device_id, d.device_name, d.os, d.arch, d.status, d.last_seen_at, d.created_at,
       u.id, u.username, u.email, u.display_name, u.role, u.status, u.email_verified, u.credit_balance_micros, u.reserved_balance_micros
FROM cli_devices d
JOIN platform_users u ON u.id = d.user_id
WHERE d.token_hash = $1 AND d.status = 'active' AND u.status = 'active'`, hash,
	).Scan(&dev.ID, &dev.UserID, &dev.DeviceID, &dev.DeviceName, &dev.OS, &dev.Arch, &dev.Status, &dev.LastSeenAt, &dev.CreatedAt,
		&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Status, &u.EmailVerified, &u.CreditBalanceMicros, &u.ReservedBalanceMicros)
	if err != nil {
		return nil, nil, err
	}
	_, _ = d.Exec(`UPDATE cli_devices SET last_seen_at = now() WHERE id = $1`, dev.ID)
	return &dev, &u, nil
}

func (d *DB) ListCLIDevices(userID string) ([]CLIDevice, error) {
	rows, err := d.Query(`
SELECT id, user_id, device_id, device_name, os, arch, status, last_seen_at, created_at
FROM cli_devices WHERE ($1 = '' OR user_id = $1) ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CLIDevice
	for rows.Next() {
		var dev CLIDevice
		if err := rows.Scan(&dev.ID, &dev.UserID, &dev.DeviceID, &dev.DeviceName, &dev.OS, &dev.Arch, &dev.Status, &dev.LastSeenAt, &dev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, dev)
	}
	return out, rows.Err()
}

func (d *DB) RevokeCLIDevice(id int64, ownerOnlyUserID string) error {
	res, err := d.Exec(`UPDATE cli_devices SET status = 'revoked' WHERE id = $1 AND ($2 = '' OR user_id = $2)`, id, ownerOnlyUserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteCLIDevice permanently removes a CLI device record.
func (d *DB) DeleteCLIDevice(id int64, ownerOnlyUserID string) error {
	res, err := d.Exec(`DELETE FROM cli_devices WHERE id = $1 AND ($2 = '' OR user_id = $2)`, id, ownerOnlyUserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// AdminAddCLIDevice registers a CLI device directly for a specific user and returns its raw device token.
func (d *DB) AdminAddCLIDevice(ctx context.Context, userID, deviceName, osName, arch string) (string, *CLIDevice, error) {
	rawDevTok, err := GenerateSecureToken(32)
	if err != nil {
		return "", nil, err
	}
	devIDTok, err := GenerateSecureToken(8)
	if err != nil {
		return "", nil, err
	}
	deviceID := "dev-" + devIDTok
	if strings.TrimSpace(deviceName) == "" {
		deviceName = "admin-provisioned"
	}
	if strings.TrimSpace(osName) == "" {
		osName = "linux"
	}
	if strings.TrimSpace(arch) == "" {
		arch = "amd64"
	}
	var dev CLIDevice
	err = d.QueryRowContext(ctx, `
INSERT INTO cli_devices (user_id, device_id, device_name, os, arch, token_hash, status, last_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, 'active', now())
RETURNING id, user_id, device_id, device_name, os, arch, status, last_seen_at, created_at`,
		userID, deviceID, strings.TrimSpace(deviceName), strings.TrimSpace(osName), strings.TrimSpace(arch), HashTokenSHA256(rawDevTok),
	).Scan(&dev.ID, &dev.UserID, &dev.DeviceID, &dev.DeviceName, &dev.OS, &dev.Arch, &dev.Status, &dev.LastSeenAt, &dev.CreatedAt)
	if err != nil {
		return "", nil, err
	}
	return rawDevTok, &dev, nil
}

func (d *DB) InsertAuditLog(actorUserID, action, targetType, targetID, detail, ip string) {
	if d == nil {
		return
	}
	_, _ = d.Exec(`INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, detail, ip) VALUES ($1,$2,$3,$4,$5,$6)`,
		actorUserID, action, targetType, targetID, detail, ip)
}

func (d *DB) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, actor_user_id, action, target_type, target_id, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.ActorUserID, &a.Action, &a.TargetType, &a.TargetID, &a.Detail, &a.IP, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) GetTaskOwner(taskID int64) (string, error) {
	var owner string
	err := d.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM tasks WHERE id = $1`, taskID).Scan(&owner)
	return owner, err
}

func (d *DB) SetTaskOwner(taskID int64, userID string) error {
	_, err := d.Exec(`UPDATE tasks SET owner_user_id = $2 WHERE id = $1`, taskID, userID)
	return err
}

type ownerUserIDCtxKey struct{}

// WithOwnerUserID attaches the authenticated platform user ID to ctx so background
// agent tools (add_company_scope, spawn_task, billing) inherit the caller's tenant.
func WithOwnerUserID(ctx context.Context, userID string) context.Context {
	if ctx == nil || userID == "" {
		return ctx
	}
	return context.WithValue(ctx, ownerUserIDCtxKey{}, userID)
}

// OwnerUserIDFromContext returns the caller user ID attached via WithOwnerUserID.
func OwnerUserIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ownerUserIDCtxKey{}).(string)
	return v
}

