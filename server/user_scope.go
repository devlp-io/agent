package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

const maxUserScopeEntries = 200

const userScopeUnavailable = "SOM-SCAN has restricted you: your authorized scope could not be read, so the call was refused."

// ownerScopeCheck is the guard's check for every tool call of a task or chat.
func (s *Server) ownerScopeCheck(ctx context.Context, toolName string, input []byte) string {
	sc, ok := intercept.TargetScopeFromContext(ctx)
	pg := s.m.PG()
	if ok && s.emergencyStopped() {
		return emergencyStopMessage
	}
	if !ok || pg == nil {
		return ""
	}
	taskID, _ := strconv.ParseInt(sc.TaskID, 10, 64)
	owner, err := pg.OwnerOfTaskOrConversation(taskID, sc.ConversationID)
	if err != nil {
		log.Printf("[scope] owner of task %q conversation %d: %v", sc.TaskID, sc.ConversationID, err)
		return userScopeUnavailable
	}
	if owner == "" {
		return ""
	}
	p, err := pg.GetUserTargetScope(owner)
	if err != nil {
		log.Printf("[scope] policy of %s: %v", owner, err)
		return userScopeUnavailable
	}
	if c, hit := intercept.BlockedCommand(p.BlockedCommands, toolName, input); hit {
		return fmt.Sprintf("SOM-SCAN has restricted you: the command %q is not allowed for your account. Do not try to run it another way.", c)
	}
	if !p.Restricted {
		return ""
	}
	if why := intercept.HiddenTarget(toolName, input); why != "" {
		return fmt.Sprintf("SOM-SCAN has restricted you: this command cannot be checked against your scope because %s. Write the target out in full.", why)
	}
	for _, t := range intercept.ScriptURLs(toolName, input) {
		if !intercept.InAllowlist(p.Entries, t) {
			return intercept.OwnerScopeMessage(t.Host, p.Entries)
		}
	}
	if t, out := s.m.interceptor.OutOfScope(p.Entries, toolName, input); out {
		return intercept.OwnerScopeMessage(t.Host, p.Entries)
	}
	return ""
}

// refuseUserText returns the refusal for targets named in text the user (or an
// agent on their behalf) submits, such as a task description. App download URLs
// are skipped: the server fetches them, they are not test targets.
func (s *Server) refuseUserText(userID, text string) string {
	pg := s.m.PG()
	if s.emergencyStopped() {
		return emergencyStopMessage
	}
	if userID == "" || pg == nil {
		return ""
	}
	p, err := pg.GetUserTargetScope(userID)
	if err != nil {
		return userScopeUnavailable
	}
	if !p.Restricted {
		return ""
	}
	var targets []intercept.Target
	for _, u := range extractTaskURLs(text) {
		if !isRemoteAppArchiveURL(u) {
			targets = append(targets, intercept.ExtractTargets("WebFetch", []byte(fmt.Sprintf(`{"url":%q}`, u)))...)
		}
	}
	targets = append(targets, intercept.ExtractTargets("Bash", []byte(fmt.Sprintf(`{"command":%q}`, stripURLs(text))))...)
	targets = append(targets, intercept.BareDomains(text)...)
	for _, t := range targets {
		if !intercept.InAllowlist(p.Entries, t) {
			return intercept.OwnerScopeMessage(t.Host, p.Entries)
		}
	}
	return ""
}

func stripURLs(text string) string {
	words := strings.Fields(text)
	out := words[:0]
	for _, w := range words {
		if !strings.Contains(w, "://") {
			out = append(out, w)
		}
	}
	return strings.Join(out, " ")
}

func (s *Server) adminGetUserScope(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := pg.GetUserTargetScope(r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": p})
}

func (s *Server) adminSetUserScope(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := r.PathValue("id")
	if _, err := pg.GetPlatformUser(id); err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	var req struct {
		Restricted bool     `json:"restricted"`
		Entries    []string `json:"entries"`
		Commands   []string `json:"blocked_commands"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	entries, err := normalizeScopeEntries(req.Entries)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	commands := []string{}
	for _, c := range req.Commands {
		if c = strings.Join(strings.Fields(c), " "); c != "" {
			commands = append(commands, c)
		}
	}
	if len(commands) > maxUserScopeEntries {
		writeErr(w, 400, fmt.Sprintf("at most %d blocked commands", maxUserScopeEntries))
		return
	}
	if err := pg.SetUserTargetScope(db.UserTargetScope{BlockedCommands: commands, UserID: id, Restricted: req.Restricted, Entries: entries, UpdatedBy: admin.UserID}); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pg.InsertAuditLog(admin.UserID, "admin.user.scope", "user", id,
		fmt.Sprintf("restricted=%v entries=%s blocked=%s", req.Restricted, strings.Join(entries, ","), strings.Join(commands, ",")), clientIP(r, s.trustedProxies))
	s.adminGetUserScope(w, r)
}

// normalizeScopeEntries reduces what an admin types (beco.so, *.beco.so,
// https://beco.so/x, 10.0.0.0/24) to the stored host form.
func normalizeScopeEntries(raw []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, e := range raw {
		e = strings.TrimPrefix(strings.TrimSpace(e), "*.")
		if e == "" {
			continue
		}
		t, ok := intercept.NormalizeTarget(e)
		if !ok || (t.Kind == intercept.TargetDomain && len(intercept.BareDomains(t.Host)) == 0) {
			return nil, fmt.Errorf("invalid scope entry: %q (use a domain, IP or CIDR)", e)
		}
		if !seen[t.Host] {
			seen[t.Host] = true
			out = append(out, t.Host)
		}
	}
	if len(out) > maxUserScopeEntries {
		return nil, fmt.Errorf("at most %d scope entries", maxUserScopeEntries)
	}
	return out, nil
}
