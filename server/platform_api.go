package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) registerPlatformRoutes(mux *http.ServeMux) {
	// Platform auth & profile
	mux.HandleFunc("POST /api/platform/auth/sync", s.platformAuthSync)
	mux.HandleFunc("GET /api/platform/me", s.platformMe)

	// Operator billing & payments
	mux.HandleFunc("GET /api/platform/billing", s.platformBilling)
	mux.HandleFunc("POST /api/platform/payments/checkout", s.platformCheckout)
	mux.HandleFunc("POST /api/platform/payments/webhook", s.platformPaymentWebhook)
	mux.HandleFunc("POST /api/platform/payments/{id}/sandbox-complete", s.platformSandboxComplete)

	// Operator connected CLI devices
	mux.HandleFunc("GET /api/platform/devices", s.platformListDevices)
	mux.HandleFunc("POST /api/platform/devices/connect-token", s.platformCreateConnectToken)
	mux.HandleFunc("POST /api/platform/devices/{id}/revoke", s.platformRevokeDevice)

	// Remote CLI endpoints (device token or connect token)
	mux.HandleFunc("POST /api/cli/connect", s.cliConnect)
	mux.HandleFunc("POST /api/cli/login", s.cliLogin)
	mux.HandleFunc("GET /api/cli/me", s.cliMe)
	mux.HandleFunc("GET /api/cli/tasks", s.cliTasks)
	mux.HandleFunc("POST /api/cli/tasks/{id}/events", s.cliTaskEvents)

	// Admin Console APIs (enforced server-side via requireAdmin)
	mux.HandleFunc("GET /api/admin/overview", s.adminOverview)
	mux.HandleFunc("GET /api/admin/users", s.adminListUsers)
	mux.HandleFunc("POST /api/admin/users", s.adminCreateUser)
	mux.HandleFunc("GET /api/admin/users/{id}", s.adminGetUser)
	mux.HandleFunc("PATCH /api/admin/users/{id}", s.adminUpdateUser)
	mux.HandleFunc("DELETE /api/admin/users/{id}", s.adminDeleteUser)
	mux.HandleFunc("GET /api/admin/users/{id}/scope", s.adminGetUserScope)
	mux.HandleFunc("PUT /api/admin/users/{id}/scope", s.adminSetUserScope)
	mux.HandleFunc("POST /api/admin/users/{id}/credits", s.adminAdjustCredits)
	mux.HandleFunc("POST /api/admin/users/{id}/connect-token", s.adminCreateUserConnectToken)
	mux.HandleFunc("POST /api/admin/users/{id}/devices", s.adminAddUserDevice)
	mux.HandleFunc("GET /api/admin/billing", s.adminBilling)
	mux.HandleFunc("GET /api/admin/emergency-stop", s.adminGetEmergencyStop)
	mux.HandleFunc("POST /api/admin/emergency-stop", s.adminSetEmergencyStop)
	mux.HandleFunc("GET /api/platform/domains", s.platformDomains)
	mux.HandleFunc("POST /api/platform/domains", s.platformVerifyDomain)
	mux.HandleFunc("POST /api/admin/investigations", s.adminCreateInvestigation)
	mux.HandleFunc("GET /api/admin/pricing", s.adminListPricing)
	mux.HandleFunc("POST /api/admin/pricing", s.adminUpsertPricing)
	mux.HandleFunc("GET /api/admin/tasks", s.adminListTasks)
	mux.HandleFunc("POST /api/admin/tasks/{id}/cancel", s.adminCancelTask)
	mux.HandleFunc("GET /api/admin/devices", s.adminListDevices)
	mux.HandleFunc("POST /api/admin/devices/{id}/revoke", s.adminRevokeDevice)
	mux.HandleFunc("DELETE /api/admin/devices/{id}", s.adminDeleteDevice)
	mux.HandleFunc("GET /api/admin/audit-logs", s.adminAuditLogs)

	// Red-Team Toolkit status & installation
	mux.HandleFunc("GET /api/system/toolkit", s.systemToolkitStatus)
	mux.HandleFunc("POST /api/system/toolkit/install", s.systemToolkitInstall)
}

func (s *Server) systemToolkitStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireActiveUser(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, ToolkitStatusReport())
}

func (s *Server) systemToolkitInstall(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Tools        []string `json:"tools"`
		SudoPassword string   `json:"sudo_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sudoPw := req.SudoPassword
	if strings.TrimSpace(sudoPw) == "" {
		sudoPw = s.savedSudoPassword()
	}
	report, logs := EnsureToolkitWithSudo(req.Tools, sudoPw)
	writeJSON(w, http.StatusOK, map[string]any{
		"report": report,
		"logs":   logs,
	})
}

func (s *Server) platformAuthSync(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if p.AuthMode == "local" && p.UserID == "local-admin" {
		u, err := pg.UpsertPlatformUser("local-admin", "admin@somscan.local", "SOM-SCAN Admin", true, true)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"user": u})
		return
	}
	u, err := pg.GetPlatformUser(p.UserID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u})
}

func (s *Server) platformMe(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if p.AuthMode == "local" && p.UserID == "local-admin" {
		u, err := pg.UpsertPlatformUser("local-admin", "admin@somscan.local", "SOM-SCAN Admin", true, true)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"user": u, "auth_mode": p.AuthMode})
		return
	}
	u, err := pg.GetPlatformUser(p.UserID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	writeJSON(w, 200, map[string]any{"user": u, "auth_mode": p.AuthMode})
}

func (s *Server) platformBilling(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	u, err := pg.GetPlatformUser(p.UserID)
	if err != nil {
		if p.AuthMode == "local" && p.UserID == "local-admin" {
			u, err = pg.UpsertPlatformUser("local-admin", "admin@somscan.local", "SOM-SCAN Admin", true, true)
		}
		if err != nil {
			writeErr(w, 404, "user not found")
			return
		}
	}
	txs, _ := pg.ListUserTransactions(u.ID, 50)
	usage, _ := pg.ListUserUsage(u.ID, 50)
	payments, _ := pg.ListPayments(u.ID, 50)
	pricing, _ := pg.ListModelPricing()

	// Operators only see user-facing rate (2x multiplier applied), never raw provider margin breakdown.
	type publicUsage struct {
		ID               int64     `json:"id"`
		TaskID           *int64    `json:"task_id,omitempty"`
		Model            string    `json:"model"`
		InputTokens      int       `json:"input_tokens"`
		OutputTokens     int       `json:"output_tokens"`
		CachedTokens     int       `json:"cached_tokens"`
		UserChargeMicros int64     `json:"user_charge_micros"`
		CreatedAt        time.Time `json:"created_at"`
	}
	pubUsage := make([]publicUsage, 0, len(usage))
	for _, ev := range usage {
		pubUsage = append(pubUsage, publicUsage{
			ID:               ev.ID,
			TaskID:           ev.TaskID,
			Model:            ev.Model,
			InputTokens:      ev.InputTokens,
			OutputTokens:     ev.OutputTokens,
			CachedTokens:     ev.CachedTokens,
			UserChargeMicros: ev.UserChargeMicros,
			CreatedAt:        ev.CreatedAt,
		})
	}

	writeJSON(w, 200, map[string]any{
		"balance_micros":     u.CreditBalanceMicros,
		"reserved_micros":    u.ReservedBalanceMicros,
		"min_purchase_usd":   4,
		"transactions":       txs,
		"usage":              pubUsage,
		"payments":           payments,
		"pricing":            pricing,
		"stripe_configured":  strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY")) != "",
		"sandbox_enabled":    os.Getenv("SOMSCAN_PAYMENT_SANDBOX") == "1",
	})
}

func (s *Server) platformCheckout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AmountUSD  float64 `json:"amount_usd"`
		SuccessURL string  `json:"success_url"`
		CancelURL  string  `json:"cancel_url"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	amountMicros := int64(req.AmountUSD * float64(db.MicrosPerDollar))
	if amountMicros < db.MinPurchaseMicros {
		writeErr(w, 400, "Minimum credit purchase is $4.00")
		return
	}

	stripeKey := strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY"))
	if stripeKey == "" {
		if os.Getenv("SOMSCAN_PAYMENT_SANDBOX") != "1" {
			writeErr(w, 503, "Payment gateway not configured (set STRIPE_SECRET_KEY or SOMSCAN_PAYMENT_SANDBOX=1)")
			return
		}
		ref := fmt.Sprintf("sandbox_%d_%s", time.Now().UnixNano(), p.UserID)
		pay, err := pg.CreatePayment(p.UserID, amountMicros, "sandbox", ref, "")
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"payment": pay, "sandbox": true})
		return
	}

	cents := amountMicros / 10_000
	successURL := req.SuccessURL
	if successURL == "" {
		successURL = "http://127.0.0.1:8787/function/billing?checkout=success"
	}
	cancelURL := req.CancelURL
	if cancelURL == "" {
		cancelURL = "http://127.0.0.1:8787/function/billing?checkout=cancelled"
	}

	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", successURL)
	form.Set("cancel_url", cancelURL)
	form.Set("line_items[0][price_data][currency]", "usd")
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(cents, 10))
	form.Set("line_items[0][price_data][product_data][name]", fmt.Sprintf("SOM-SCAN Credits ($%.2f)", req.AmountUSD))
	form.Set("line_items[0][quantity]", "1")
	form.Set("metadata[user_id]", p.UserID)
	form.Set("metadata[amount_micros]", strconv.FormatInt(amountMicros, 10))

	httpReq, err := http.NewRequest(http.MethodPost, "https://api.stripe.com/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+stripeKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(httpReq)
	if err != nil {
		writeErr(w, 502, "Stripe API unreachable")
		return
	}
	defer resp.Body.Close()
	var stripeResp struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&stripeResp)
	if resp.StatusCode >= 300 || stripeResp.ID == "" {
		writeErr(w, 502, "Stripe session creation failed")
		return
	}

	pay, err := pg.CreatePayment(p.UserID, amountMicros, "stripe", stripeResp.ID, stripeResp.URL)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"payment": pay, "checkout_url": stripeResp.URL})
}

func verifyStripeSignature(payload []byte, sigHeader, secret string) bool {
	if secret == "" || sigHeader == "" {
		return false
	}
	var timestamp, v1 string
	for _, part := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		if kv[0] == "t" {
			timestamp = kv[1]
		} else if kv[0] == "v1" {
			v1 = kv[1]
		}
	}
	if timestamp == "" || v1 == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(v1))
}

func (s *Server) platformPaymentWebhook(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	secret := strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET"))
	if !verifyStripeSignature(body, r.Header.Get("Stripe-Signature"), secret) {
		writeErr(w, 401, "Invalid webhook signature")
		return
	}
	var ev struct {
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID string `json:"id"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		writeErr(w, 400, "invalid json")
		return
	}
	if ev.Type == "checkout.session.completed" && ev.Data.Object.ID != "" {
		if _, err := pg.CompletePaymentIdempotent(r.Context(), 0, ev.Data.Object.ID); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"received": true})
}

func (s *Server) platformSandboxComplete(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("SOMSCAN_PAYMENT_SANDBOX") != "1" {
		writeErr(w, 403, "Sandbox payments are disabled")
		return
	}
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid payment id")
		return
	}
	// Verify ownership before completing sandbox payment
	payments, err := pg.ListPayments(p.UserID, 100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	owned := false
	for _, pay := range payments {
		if pay.ID == id {
			owned = true
			break
		}
	}
	if !owned && !p.IsAdmin() {
		writeErr(w, 403, "Forbidden")
		return
	}
	completed, err := pg.CompletePaymentIdempotent(r.Context(), id, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"payment": completed})
}

func (s *Server) platformListDevices(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	devs, err := pg.ListCLIDevices(p.UserID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"devices": devs})
}

func (s *Server) platformCreateConnectToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow("cli_gen:" + ip); wait > 0 {
		writeErr(w, 429, "Too many token requests, please wait")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	raw, exp, err := pg.CreateCLIConnectToken(p.UserID, 10*time.Minute)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pg.InsertAuditLog(p.UserID, "cli.connect_token.created", "user", p.UserID, "Generated 10m single-use CLI token", ip)
	writeJSON(w, 200, map[string]any{
		"token":      raw,
		"expires_at": exp,
		"command":    fmt.Sprintf("somscan connect %s --server %s", raw, requestOrigin(r)),
	})
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) platformRevokeDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid device id")
		return
	}
	ownerScope := p.UserID
	if p.IsAdmin() {
		ownerScope = ""
	}
	if err := pg.RevokeCLIDevice(id, ownerScope); err != nil {
		writeErr(w, 404, "device not found")
		return
	}
	pg.InsertAuditLog(p.UserID, "cli.device.revoked", "cli_device", strconv.FormatInt(id, 10), "Revoked CLI device", clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) cliConnect(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow("cli_exch:" + ip); wait > 0 {
		writeErr(w, 429, "Too many connection attempts, please wait")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Token      string `json:"token"`
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
	}
	if err := decode(w, r, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeErr(w, 400, "token is required")
		return
	}
	devToken, uid, dev, err := pg.ExchangeCLIConnectToken(r.Context(), req.Token, req.DeviceID, req.DeviceName, req.OS, req.Arch)
	if err != nil {
		writeErr(w, 401, "Invalid, expired, or already-used connection token")
		return
	}
	pg.InsertAuditLog(uid, "cli.device.connected", "cli_device", dev.DeviceID, dev.DeviceName, ip)
	writeJSON(w, 200, map[string]any{
		"device_token": devToken,
		"device":       dev,
	})
}

func (s *Server) cliMe(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	u, err := pg.GetPlatformUser(p.UserID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	devs, _ := pg.ListCLIDevices(p.UserID)
	writeJSON(w, 200, map[string]any{"user": u, "devices": devs})
}

func (s *Server) cliTasks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	all, err := pg.ListTasks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var out []*db.Task
	for _, t := range all {
		owner, _ := pg.GetTaskOwner(t.ID)
		if p.IsAdmin() || owner == "" || owner == p.UserID {
			out = append(out, t)
		}
	}
	writeJSON(w, 200, map[string]any{"tasks": out})
}

func (s *Server) cliTaskEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	owner, err := pg.GetTaskOwner(id)
	if err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !p.IsAdmin() && owner != "" && owner != p.UserID {
		writeErr(w, 403, "Forbidden")
		return
	}
	var req struct {
		Message string `json:"message"`
		Level   string `json:"level"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	pg.InsertAuditLog(p.UserID, "cli.task.event", "task", strconv.FormatInt(id, 10), req.Message, clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) cliLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow("cli_login:" + ip); wait > 0 {
		writeErr(w, 429, "Too many login attempts, please wait")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
	}
	if err := decode(w, r, &req); err != nil || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeErr(w, 400, "username and password are required")
		return
	}
	u, pwHash, err := pg.GetPlatformUserByUsername(req.Username)
	if err != nil || pwHash == "" || bcrypt.CompareHashAndPassword([]byte(pwHash), []byte(req.Password)) != nil {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	if u.Status != "active" {
		writeErr(w, 403, "Account suspended")
		return
	}
	rawTok, _, err := pg.CreateCLIConnectToken(u.ID, 5*time.Minute)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	devTok, _, dev, err := pg.ExchangeCLIConnectToken(r.Context(), rawTok, req.DeviceID, req.DeviceName, req.OS, req.Arch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.loginLimit.reset("cli_login:" + ip)
	pg.InsertAuditLog(u.ID, "cli.device.login", "cli_device", dev.DeviceID, dev.DeviceName, ip)
	writeJSON(w, 200, map[string]any{
		"device_token": devTok,
		"device":       dev,
		"user":         u,
	})
}

// ── Admin Console Handlers ───────────────────────────────────────────────────

func (s *Server) adminOverview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sum, err := pg.GetAdminBillingSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tasks, _ := pg.ListTasks()
	var runningTasks int
	for _, t := range tasks {
		if t.Status == "running" || t.Status == "created" {
			runningTasks++
		}
	}
	audits, _ := pg.ListAuditLogs(20)
	writeJSON(w, 200, map[string]any{
		"summary":       sum,
		"total_tasks":   len(tasks),
		"running_tasks": runningTasks,
		"recent_audit":  audits,
	})
}

func (s *Server) adminListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListPlatformUsers(r.URL.Query().Get("q"), 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": users})
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username          string  `json:"username"`
		Password          string  `json:"password"`
		Email             string  `json:"email"`
		DisplayName       string  `json:"display_name"`
		Role              string  `json:"role"`
		InitialCreditsUSD float64 `json:"initial_credits_usd"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(req.Username) == "" || len(req.Password) < 4 {
		writeErr(w, 400, "username and password (min 4 characters) are required")
		return
	}
	if len(req.Password) > maxPasswordBytes {
		writeErr(w, 400, "password too long")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "password encryption failed")
		return
	}
	initMicros := int64(req.InitialCreditsUSD * float64(db.MicrosPerDollar))
	u, err := pg.CreateLocalPlatformUser(r.Context(), req.Username, req.Email, req.DisplayName, string(hash), req.Role, initMicros)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.user.created", "user", u.ID, fmt.Sprintf("username=%s role=%s", u.Username, u.Role), clientIP(r, s.trustedProxies))
	writeJSON(w, 201, map[string]any{"user": u})
}

func (s *Server) adminGetUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := r.PathValue("id")
	u, err := pg.GetPlatformUser(targetID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	txs, _ := pg.ListUserTransactions(targetID, 50)
	usage, _ := pg.ListUserUsage(targetID, 50)
	devs, _ := pg.ListCLIDevices(targetID)
	allTasks, _ := pg.ListTasks()
	var userTasks []*db.Task
	for _, t := range allTasks {
		owner, _ := pg.GetTaskOwner(t.ID)
		if owner == targetID {
			userTasks = append(userTasks, t)
		}
	}
	writeJSON(w, 200, map[string]any{
		"user":         u,
		"transactions": txs,
		"usage":        usage,
		"devices":      devs,
		"tasks":        userTasks,
	})
}

func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := r.PathValue("id")
	var req struct {
		Username    string `json:"username"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Status      string `json:"status"`
		Password    string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	var newHash string
	if req.Password != "" {
		if len(req.Password) < 4 || len(req.Password) > maxPasswordBytes {
			writeErr(w, 400, "password must be 4-72 bytes")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "password encryption failed")
			return
		}
		newHash = string(h)
	}
	u, err := pg.UpdatePlatformUserProfile(targetID, req.Username, req.Email, req.DisplayName, req.Role, req.Status, newHash)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.user.updated", "user", targetID, fmt.Sprintf("role=%s status=%s pw_reset=%v", u.Role, u.Status, newHash != ""), clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"user": u})
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := strings.TrimSpace(r.PathValue("id"))
	if targetID == "" {
		writeErr(w, 400, "user id is required")
		return
	}
	if targetID == admin.UserID {
		writeErr(w, 400, "cannot delete your own signed-in admin account")
		return
	}
	if targetID == "local-admin" {
		writeErr(w, 400, "cannot delete built-in local-admin account")
		return
	}
	if err := pg.DeletePlatformUser(targetID); err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.user.deleted", "user", targetID, "Deleted user account", clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) adminAdjustCredits(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := r.PathValue("id")
	var req struct {
		AmountUSD   float64 `json:"amount_usd"`
		Description string  `json:"description"`
	}
	if err := decode(w, r, &req); err != nil || req.AmountUSD == 0 {
		writeErr(w, 400, "non-zero amount_usd is required")
		return
	}
	micros := int64(req.AmountUSD * float64(db.MicrosPerDollar))
	if micros < 0 {
		u, err := pg.GetPlatformUser(targetID)
		if err != nil {
			writeErr(w, 404, "user not found")
			return
		}
		if u.CreditBalanceMicros+micros < 0 {
			writeErr(w, 400, fmt.Sprintf("cannot debit $%.2f: available balance is $%.2f", -req.AmountUSD, float64(u.CreditBalanceMicros)/float64(db.MicrosPerDollar)))
			return
		}
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		if micros > 0 {
			desc = fmt.Sprintf("Admin credit (+$%.2f)", req.AmountUSD)
		} else {
			desc = fmt.Sprintf("Admin debit (-$%.2f)", -req.AmountUSD)
		}
	}
	next, err := pg.AddCreditsIdempotent(r.Context(), targetID, "admin_adjust", micros, desc, nil, "")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.credits.adjusted", "user", targetID, fmt.Sprintf("amount_micros=%d desc=%s", micros, desc), clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"balance_micros": next})
}

func (s *Server) adminCreateUserConnectToken(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := r.PathValue("id")
	u, err := pg.GetPlatformUser(targetID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	tok, exp, err := pg.CreateCLIConnectToken(targetID, 30*time.Minute)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.cli.token_created", "user", targetID, "Generated CLI connect token for user", clientIP(r, s.trustedProxies))
	profile := u.Username
	if profile == "" {
		profile = u.Email
	}
	writeJSON(w, 200, map[string]any{
		"token":      tok,
		"expires_at": exp,
		"profile":    profile,
		"command":    fmt.Sprintf("somscan connect --token %s --profile %s", tok, profile),
	})
}

func (s *Server) adminAddUserDevice(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	targetID := r.PathValue("id")
	if _, err := pg.GetPlatformUser(targetID); err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	var req struct {
		DeviceName string `json:"device_name"`
		OS         string `json:"os"`
		Arch       string `json:"arch"`
	}
	_ = decode(w, r, &req)
	devTok, dev, err := pg.AdminAddCLIDevice(r.Context(), targetID, req.DeviceName, req.OS, req.Arch)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.cli.device_added", "cli_device", strconv.FormatInt(dev.ID, 10), fmt.Sprintf("user=%s name=%s", targetID, dev.DeviceName), clientIP(r, s.trustedProxies))
	writeJSON(w, 201, map[string]any{"device": dev, "device_token": devTok})
}

func (s *Server) adminBilling(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sum, err := pg.GetAdminBillingSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	payments, _ := pg.ListPayments("", 100)
	txs, _ := pg.ListUserTransactions("", 100)
	usage, _ := pg.ListUserUsage("", 100)
	pricing, _ := pg.ListModelPricing()
	writeJSON(w, 200, map[string]any{
		"summary":      sum,
		"payments":     payments,
		"transactions": txs,
		"usage":        usage,
		"pricing":      pricing,
	})
}

func (s *Server) adminListPricing(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pricing, err := pg.ListModelPricing()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"pricing": pricing})
}

func (s *Server) adminUpsertPricing(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		ModelPattern       string  `json:"model_pattern"`
		InputPer1MUSD      float64 `json:"input_per_1m_usd"`
		OutputPer1MUSD     float64 `json:"output_per_1m_usd"`
		CachedInputPer1MUSD float64 `json:"cached_input_per_1m_usd"`
		Multiplier         float64 `json:"multiplier"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	p, err := pg.UpsertModelPricing(
		r.Context(),
		req.ModelPattern,
		int64(req.InputPer1MUSD*float64(db.MicrosPerDollar)),
		int64(req.OutputPer1MUSD*float64(db.MicrosPerDollar)),
		int64(req.CachedInputPer1MUSD*float64(db.MicrosPerDollar)),
		req.Multiplier,
	)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.pricing.updated", "model_pricing", p.ModelPattern, fmt.Sprintf("v%d mult=%.2f", p.Version, p.Multiplier), clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"pricing": p})
}

func (s *Server) adminListTasks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks})
}

func (s *Server) adminCancelTask(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.engine != nil {
		s.engine.Pause(id, nil)
	}
	if err := s.m.ApplyTaskPause(id); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if pg := s.m.PG(); pg != nil {
		if numID, err := strconv.ParseInt(id, 10, 64); err == nil {
			_ = pg.ReleaseTaskReservation(r.Context(), numID)
		}
		pg.InsertAuditLog(admin.UserID, "admin.task.paused", "task", id, "Paused by admin", clientIP(r, s.trustedProxies))
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) adminListDevices(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	devs, err := pg.ListCLIDevices("")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"devices": devs})
}

func (s *Server) adminRevokeDevice(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid device id")
		return
	}
	if err := pg.RevokeCLIDevice(id, ""); err != nil {
		writeErr(w, 404, "device not found")
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.device.revoked", "cli_device", strconv.FormatInt(id, 10), "Revoked by admin", clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) adminDeleteDevice(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid device id")
		return
	}
	if err := pg.DeleteCLIDevice(id, ""); err != nil {
		writeErr(w, 404, "device not found")
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.device.removed", "cli_device", strconv.FormatInt(id, 10), "Removed by admin", clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) adminAuditLogs(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	logs, err := pg.ListAuditLogs(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"logs": logs})
}
