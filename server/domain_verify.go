package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/intercept"
)

// Domain ownership: a user publishes a TXT record that only they and this
// server can derive, and the domain joins their allowlist.

const domainSecretKey = "domain_verify_secret"

// ownableDomain accepts a registrable domain or a name under one; a public
// suffix (com, com.so) and an IP address are refused.
func ownableDomain(raw string) (string, error) {
	t, ok := intercept.NormalizeTarget(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
	if !ok || t.Kind != intercept.TargetDomain || len(intercept.BareDomains(t.Host)) != 1 {
		return "", fmt.Errorf("enter a domain such as example.so")
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(t.Host); err != nil {
		return "", fmt.Errorf("%s is a public suffix, not a domain you can own", t.Host)
	}
	return t.Host, nil
}

func domainRecord(secret, userID, domain string) (name, value string) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(userID + "\x00" + domain))
	return "_somscan." + domain, "somscan-verify=" + hex.EncodeToString(mac.Sum(nil)[:16])
}

func (s *Server) platformDomains(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	scope, err := pg.GetUserTargetScope(p.UserID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"restricted": scope.Restricted, "entries": scope.Entries})
}

// POST /api/platform/domains {domain, verify}: without verify it returns the
// record to publish; with verify it looks the record up.
func (s *Server) platformVerifyDomain(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActiveUser(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Verify bool   `json:"verify"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	domain, err := ownableDomain(req.Domain)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	secret, found, err := pg.GetSetting(domainSecretKey)
	if err == nil && (!found || secret == "") {
		b := make([]byte, 32)
		if _, err = rand.Read(b); err == nil {
			secret = hex.EncodeToString(b)
			err = pg.SetSetting(domainSecretKey, secret)
		}
	}
	if err != nil {
		writeErr(w, 500, "domain verification is unavailable")
		return
	}
	name, value := domainRecord(secret, p.UserID, domain)
	out := map[string]any{"domain": domain, "record_name": name, "record_value": value, "verified": false}
	if req.Verify {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		records, err := net.DefaultResolver.LookupTXT(ctx, name)
		for _, rec := range records {
			if strings.TrimSpace(rec) == value {
				if err := pg.AddUserScopeEntry(p.UserID, domain, p.UserID); err != nil {
					writeErr(w, 500, err.Error())
					return
				}
				pg.InsertAuditLog(p.UserID, "user.domain.verified", "domain", domain, name, clientIP(r, s.trustedProxies))
				out["verified"] = true
				writeJSON(w, 200, out)
				return
			}
		}
		if err != nil {
			writeErr(w, 409, fmt.Sprintf("no TXT record found at %s yet; DNS changes can take some minutes", name))
			return
		}
		writeErr(w, 409, fmt.Sprintf("the TXT record at %s does not have the expected value", name))
		return
	}
	writeJSON(w, 200, out)
}
