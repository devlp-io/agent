package server

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func generateBridgeSecret() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("strix-%d", time.Now().UnixNano())
}

func (s *Server) SetListenAddr(addr string) {
	s.cfgMu.Lock()
	s.listenAddr = strings.TrimSpace(addr)
	s.cfgMu.Unlock()
}

func (s *Server) internalLoopbackAddr() string {
	s.cfgMu.Lock()
	addr := strings.TrimSpace(s.listenAddr)
	s.cfgMu.Unlock()
	if addr == "" {
		return "127.0.0.1:8787"
	}
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	if strings.HasPrefix(addr, "0.0.0.0:") {
		return "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	return addr
}

func (s *Server) validStrixBridgeAuth(r *http.Request) bool {
	if s == nil || s.strix == nil || s.strix.bridgeSecret == "" {
		return false
	}
	tok := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if tok == "" {
		tok = strings.TrimSpace(r.Header.Get("X-Somscan-Bridge-Secret"))
	}
	if tok == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(s.strix.bridgeSecret)) == 1
}

func (s *Server) registerStrixInternalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/internal/strix/{taskID}/v1/chat/completions", s.handleStrixLLMProxy)
	mux.HandleFunc("POST /api/internal/strix/{taskID}/spawn-web-task", s.handleStrixSpawnWebTask)
	mux.HandleFunc("POST /api/internal/strix/{taskID}/emulator", s.handleStrixEmulator)
}

func (s *Server) orderedStrixProfiles(t *Task) []*db.LLMProfile {
	if s.m == nil || s.m.PG() == nil {
		return nil
	}
	pg := s.m.PG()
	seen := make(map[int64]bool)
	var out []*db.LLMProfile

	addProf := func(p *db.LLMProfile) {
		if p == nil || p.ID <= 0 || seen[p.ID] {
			return
		}
		if strings.TrimSpace(p.APIKey) == "" || strings.TrimSpace(p.BaseURL) == "" {
			return
		}
		if p.Format == "anthropic" {
			return
		}
		seen[p.ID] = true
		out = append(out, p)
	}

	if t != nil {
		snap := t.llmStateSnapshot()
		if snap.ActiveID != nil && *snap.ActiveID > 0 {
			if p, err := pg.ProfileByID(*snap.ActiveID); err == nil {
				addProf(p)
			}
		}
		for _, pid := range snap.ProfileIDs {
			if p, err := pg.ProfileByID(pid); err == nil {
				addProf(p)
			}
		}
	}
	if p, err := pg.ActiveProfile(); err == nil {
		addProf(p)
	}
	if pool, err := pg.PoolProfiles(); err == nil {
		sort.SliceStable(pool, func(i, j int) bool {
			return pool[i].Priority > pool[j].Priority
		})
		for _, p := range pool {
			addProf(p)
		}
	}

	// Put non-tripped profiles ahead of tripped ones while preserving priority order.
	if s.llmHealth != nil && len(out) > 1 {
		var healthy, cooling []*db.LLMProfile
		for _, p := range out {
			if s.llmHealth.IsOpen(p.ID) {
				cooling = append(cooling, p)
			} else {
				healthy = append(healthy, p)
			}
		}
		out = append(healthy, cooling...)
	}
	return out
}

func (s *Server) handleStrixLLMProxy(w http.ResponseWriter, r *http.Request) {
	if !s.validStrixBridgeAuth(r) {
		writeErr(w, 401, "unauthorized bridge request")
		return
	}
	taskID := strings.TrimSpace(r.PathValue("taskID"))
	t, _ := s.m.Task(taskID)

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeErr(w, 400, "read request body failed: "+err.Error())
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeErr(w, 400, "invalid json body: "+err.Error())
		return
	}

	candidates := s.orderedStrixProfiles(t)
	if len(candidates) == 0 {
		writeErr(w, 503, "no usable OpenAI-compatible LLM profiles configured")
		return
	}

	client := &http.Client{
		Transport: &http.Transport{
			ResponseHeaderTimeout: 45 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
		},
	}

	var lastStatus = 502
	var lastErrBody = "all LLM pool candidates failed"
	for i, cand := range candidates {
		base := strings.TrimRight(strings.TrimSpace(cand.BaseURL), "/")
		if !strings.HasSuffix(base, "/v1") && !strings.Contains(base, "/v1/") {
			base += "/v1"
		}
		targetURL := base + "/chat/completions"

		reqObj := make(map[string]any, len(payload))
		for k, v := range payload {
			reqObj[k] = v
		}
		reqObj["model"] = strings.TrimSpace(cand.Model)
		bodyBytes, err := json.Marshal(reqObj)
		if err != nil {
			continue
		}

		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			continue
		}
		upReq.Header.Set("Content-Type", "application/json")
		upReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cand.APIKey))
		if ua := strings.TrimSpace(cand.UserAgent); ua != "" {
			upReq.Header.Set("User-Agent", ua)
		}

		resp, err := client.Do(upReq)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			lastErrBody = err.Error()
			if s.llmHealth != nil {
				s.llmHealth.Trip(cand.ID, lastErrBody, false)
			}
			s.emitStrixFailover(t, cand, candidates, i, lastErrBody)
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusPaymentRequired ||
			resp.StatusCode >= 500 {
			errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastStatus = resp.StatusCode
			lastErrBody = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBytes)))
			if s.llmHealth != nil {
				s.llmHealth.Trip(cand.ID, lastErrBody, resp.StatusCode == http.StatusPaymentRequired)
			}
			s.emitStrixFailover(t, cand, candidates, i, lastErrBody)
			continue
		}

		// Success or client-level 4xx (pass through cleanly).
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && s.llmHealth != nil {
			s.llmHealth.Pass(cand.ID)
		}
		for hk, hvs := range resp.Header {
			if strings.EqualFold(hk, "Content-Length") || strings.EqualFold(hk, "Transfer-Encoding") {
				continue
			}
			for _, hv := range hvs {
				w.Header().Add(hk, hv)
			}
		}
		w.WriteHeader(resp.StatusCode)
		if fl, ok := w.(http.Flusher); ok {
			buf := make([]byte, 4096)
			for {
				n, rErr := resp.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					fl.Flush()
				}
				if rErr != nil {
					break
				}
			}
		} else {
			_, _ = io.Copy(w, resp.Body)
		}
		_ = resp.Body.Close()
		return
	}

	writeErr(w, lastStatus, lastErrBody)
}

func (s *Server) emitStrixFailover(t *Task, failed *db.LLMProfile, chain []*db.LLMProfile, idx int, reason string) {
	if idx+1 >= len(chain) {
		return
	}
	next := chain[idx+1]
	log.Printf("[strix-llmpool] task #%s failover: %q (%s) → %q (%s): %s",
		func() string {
			if t != nil {
				return t.ID
			}
			return "?"
		}(), failed.Name, failed.Model, next.Name, next.Model, reason)
	if t != nil && s.engine != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: fmt.Sprintf("LLM failover: %s → %s (%s)", failed.Name, next.Name, truncateLine(reason, 120)),
		})
	}
}

func truncateLine(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func (s *Server) handleStrixSpawnWebTask(w http.ResponseWriter, r *http.Request) {
	if !s.validStrixBridgeAuth(r) {
		writeErr(w, 401, "unauthorized bridge request")
		return
	}
	parentID := strings.TrimSpace(r.PathValue("taskID"))
	parentTask, ok := s.m.Task(parentID)
	if !ok {
		writeErr(w, 404, "parent task not found")
		return
	}

	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Goal        string   `json:"goal"`
		URLs        []string `json:"urls"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	desc := strings.TrimSpace(req.Description)
	goal := strings.TrimSpace(req.Goal)
	if len(req.URLs) > 0 {
		joined := strings.Join(req.URLs, ", ")
		if !strings.Contains(desc, req.URLs[0]) {
			desc = strings.TrimSpace(desc + " Target URLs: " + joined)
		}
		if !strings.Contains(goal, req.URLs[0]) {
			goal = strings.TrimSpace(goal + " Target URLs: " + joined)
		}
	}
	if desc == "" {
		desc = "Linked web pentest discovered from APK task #" + parentID
	}
	if len(goal) < 20 {
		goal = "Perform full web & API penetration testing against backend endpoints discovered from APK task #" + parentID + ": " + desc
	}

	dedupKey := parentID + "|" + strings.ToLower(strings.Join(req.URLs, ",")) + "|" + strings.ToLower(strings.TrimSpace(req.Name))
	s.strix.spawnMu.Lock()
	if s.strix.spawned[dedupKey] {
		s.strix.spawnMu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "deduplicated": true})
		return
	}
	s.strix.spawned[dedupKey] = true
	s.strix.spawnMu.Unlock()

	parentNum, _ := strconv.ParseInt(parentID, 10, 64)
	var sources []int64
	if parentNum > 0 {
		sources = []int64{parentNum}
	}
	ctx := db.WithOwnerUserID(r.Context(), parentTask.OwnerUserID)
	ownerID, creditCode, creditMsg := s.enforceAndReserveTaskCredits(ctx)
	if creditCode != 0 {
		writeErr(w, creditCode, creditMsg)
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Web Pentest (linked to #" + parentID + ")"
	}
	child, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
		Name:          name,
		CompanyIDs:    parentTask.lifecycleSnapshot().CompanyIDs,
		SourceTaskIDs: sources,
		EngineType:    "web",
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if childNum, parseErr := strconv.ParseInt(child.ID, 10, 64); parseErr == nil {
		s.finalizeTaskCreditReserve(ctx, ownerID, childNum)
	}
	s.launchTask(child, desc+" "+goal, false)

	s.engine.emitActivity(parentTask, db.Activity{
		Worker:  "planner",
		Kind:    "text",
		Summary: fmt.Sprintf("Spawned linked Web Pentest task #%s (%s) linked to #%s", child.ID, name, parentID),
	})
	writeJSON(w, 201, map[string]any{"ok": true, "task_id": child.ID, "name": name})
}

func (s *Server) handleStrixEmulator(w http.ResponseWriter, r *http.Request) {
	if !s.validStrixBridgeAuth(r) {
		writeErr(w, 401, "unauthorized bridge request")
		return
	}
	var req struct {
		Action string `json:"action"`
		AVD    string `json:"avd"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "", "status":
		writeJSON(w, 200, s.getEmulatorStatus(r.Context()))
	case "start":
		serial, err := s.startAndroidEmulator(r.Context(), req.AVD, false, false)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "serial": serial})
	case "stop":
		msg, err := s.stopAndroidEmulator(r.Context())
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "message": msg})
	case "wipe":
		serial, err := s.startAndroidEmulator(r.Context(), req.AVD, true, true)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "serial": serial})
	default:
		writeErr(w, 400, "action must be status|start|stop|wipe")
	}
}
