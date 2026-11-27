package server

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const firebaseJWKSURL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"

type ctxKey string

const ctxUserKey ctxKey = "somscan_platform_user"

// PlatformPrincipal represents the authenticated caller attached to request context.
type PlatformPrincipal struct {
	UserID        string
	Email         string
	Role          string // "admin" | "operator"
	Status        string // "active" | "suspended"
	EmailVerified bool
	AuthMode      string // "firebase" | "local" | "cli"
}

func (p *PlatformPrincipal) IsAdmin() bool {
	return p != nil && p.Role == "admin"
}

type jwksCache struct {
	mu      sync.RWMutex
	keys    map[string]*rsa.PublicKey
	expires time.Time
}

var firebaseKeys = &jwksCache{keys: map[string]*rsa.PublicKey{}}

func firebaseProjectID() string {
	for _, k := range []string{"FIREBASE_PROJECT_ID", "NEXT_PUBLIC_FIREBASE_PROJECT_ID", "GOOGLE_CLOUD_PROJECT"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func isAdminEmail(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	raw := os.Getenv("SOMSCAN_ADMIN_EMAILS")
	for _, part := range strings.Split(raw, ",") {
		if strings.ToLower(strings.TrimSpace(part)) == email {
			return true
		}
	}
	return false
}

func fetchFirebasePublicKey(kid string) (*rsa.PublicKey, error) {
	firebaseKeys.mu.RLock()
	if time.Now().Before(firebaseKeys.expires) {
		if k, ok := firebaseKeys.keys[kid]; ok {
			firebaseKeys.mu.RUnlock()
			return k, nil
		}
	}
	firebaseKeys.mu.RUnlock()

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(firebaseJWKSURL)
	if err != nil {
		return nil, fmt.Errorf("fetch firebase jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("firebase jwks status %d", resp.StatusCode)
	}
	var payload struct {
		Keys []struct {
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	parsed := make(map[string]*rsa.PublicKey, len(payload.Keys))
	for _, k := range payload.Keys {
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		var eInt int
		for _, b := range eb {
			eInt = eInt<<8 + int(b)
		}
		parsed[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eInt}
	}
	firebaseKeys.mu.Lock()
	firebaseKeys.keys = parsed
	firebaseKeys.expires = time.Now().Add(1 * time.Hour)
	firebaseKeys.mu.Unlock()

	k, ok := parsed[kid]
	if !ok {
		return nil, fmt.Errorf("unknown firebase key id %q", kid)
	}
	return k, nil
}

type firebaseClaims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	jwt.RegisteredClaims
}

// verifyFirebaseIDToken validates a Firebase ID token RS256 signature and standard claims.
func verifyFirebaseIDToken(tokenStr string) (*firebaseClaims, error) {
	proj := firebaseProjectID()
	if proj == "" {
		return nil, errors.New("FIREBASE_PROJECT_ID is not configured")
	}
	var claims firebaseClaims
	tok, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid")
		}
		return fetchFirebasePublicKey(kid)
	}, jwt.WithAudience(proj), jwt.WithIssuer("https://securetoken.google.com/"+proj))
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("invalid firebase token: %w", err)
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("firebase token missing subject")
	}
	return &claims, nil
}

func principalFromContext(ctx context.Context) *PlatformPrincipal {
	p, _ := ctx.Value(ctxUserKey).(*PlatformPrincipal)
	return p
}

// resolvePrincipal checks local session JWT, Firebase ID token, or CLI device token.
func (s *Server) resolvePrincipal(r *http.Request) (*PlatformPrincipal, bool) {
	if devTok := strings.TrimSpace(r.Header.Get("X-SOMSCAN-Device-Token")); devTok != "" {
		if pg := s.m.PG(); pg != nil {
			if _, u, err := pg.VerifyCLIDeviceToken(devTok); err == nil {
				return &PlatformPrincipal{
					UserID:        u.ID,
					Email:         u.Email,
					Role:          u.Role,
					Status:        u.Status,
					EmailVerified: u.EmailVerified,
					AuthMode:      "cli",
				}, true
			}
		}
		return nil, false
	}

	tok := extractToken(r)
	if tok == "" {
		return nil, false
	}

	// 1. Local HS256 JWT (legacy SOM-SCAN/ARTEX admin OR local platform_users account)
	if s.sessionOK(tok) {
		sub := jwtSubject(tok, s.jwtKey)
		if sub == "" || sub == "SOM-SCAN" || sub == "ARTEX" || sub == "local-admin" {
			return &PlatformPrincipal{
				UserID:        "local-admin",
				Email:         "admin@somscan.local",
				Role:          "admin",
				Status:        "active",
				EmailVerified: true,
				AuthMode:      "local",
			}, true
		}
		if pg := s.m.PG(); pg != nil {
			if u, err := pg.GetPlatformUser(sub); err == nil {
				return &PlatformPrincipal{
					UserID:        u.ID,
					Email:         u.Email,
					Role:          u.Role,
					Status:        u.Status,
					EmailVerified: u.EmailVerified,
					AuthMode:      "local",
				}, true
			}
		}
		return nil, false
	}

	// 2. Firebase RS256 ID token
	if firebaseProjectID() != "" {
		if claims, err := verifyFirebaseIDToken(tok); err == nil {
			pg := s.m.PG()
			if pg == nil {
				return nil, false
			}
			u, err := pg.UpsertPlatformUser(claims.Subject, claims.Email, claims.Name, claims.EmailVerified, isAdminEmail(claims.Email))
			if err != nil {
				return nil, false
			}
			return &PlatformPrincipal{
				UserID:        u.ID,
				Email:         u.Email,
				Role:          u.Role,
				Status:        u.Status,
				EmailVerified: u.EmailVerified,
				AuthMode:      "firebase",
			}, true
		}
	}

	return nil, false
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*PlatformPrincipal, bool) {
	p := principalFromContext(r.Context())
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return nil, false
	}
	if p.Status != "active" {
		writeErr(w, 403, "Account suspended")
		return nil, false
	}
	if !p.IsAdmin() {
		writeErr(w, 403, "Admin privileges required")
		return nil, false
	}
	return p, true
}

func (s *Server) requireActiveUser(w http.ResponseWriter, r *http.Request) (*PlatformPrincipal, bool) {
	p := principalFromContext(r.Context())
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return nil, false
	}
	if p.Status != "active" {
		writeErr(w, 403, "Account suspended")
		return nil, false
	}
	return p, true
}

// isAdminOnlyRoute enforces backend read-only protection for operators on global platform configuration.
func isAdminOnlyRoute(method, path string) bool {
	if strings.HasPrefix(path, "/api/admin/") {
		return true
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return false
	}
	adminPrefixes := []string{
		"/api/llm",
		"/api/agents",
		"/api/skills",
		"/api/mcp",
		"/api/tools",
		"/api/intercept/rules",
		"/api/asset-intercept",
		"/api/settings",
		"/api/notify",
	}
	for _, pref := range adminPrefixes {
		if strings.HasPrefix(path, pref) {
			return true
		}
	}
	return false
}
