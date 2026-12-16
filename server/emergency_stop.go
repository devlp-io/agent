package server

import (
	"fmt"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

const (
	emergencyStopKey     = "emergency_stop"
	emergencyStopMessage = "SOM-SCAN has restricted you: an administrator stopped all agent activity."
)

// emergencyStopped fails closed: an unreadable switch counts as on.
func (s *Server) emergencyStopped() bool {
	pg := s.m.PG()
	if pg == nil {
		return false
	}
	v, _, err := pg.GetSetting(emergencyStopKey)
	if err != nil {
		log.Printf("[emergency] read switch: %v", err)
		return true
	}
	return v == "true"
}

func (s *Server) adminGetEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"stopped": s.emergencyStopped()})
}

// POST /api/admin/emergency-stop {stopped}. While on, every tool call and new
// task is refused. Turning it on also pauses running tasks and chat turns;
// turning it off resumes nothing, so each task is restarted on purpose.
func (s *Server) adminSetEmergencyStop(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Stopped bool `json:"stopped"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	// The switch is set first, so nothing starts while tasks are being paused.
	if err := pg.SetSetting(emergencyStopKey, fmt.Sprint(req.Stopped)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	paused := 0
	if req.Stopped {
		for _, t := range s.m.List() {
			state := t.lifecycleSnapshot()
			if state.Paused || isTerminalStatus(state.Status) {
				continue
			}
			if _, err := s.applyTaskControl(t, "pause"); err != nil {
				log.Printf("[emergency] pause task %s: %v", t.ID, err)
				continue
			}
			paused++
		}
		s.chatMu.Lock()
		for _, cancel := range s.chatCancel {
			cancel(agent.AbortChatStoppedByUser)
		}
		s.chatMu.Unlock()
	}
	pg.InsertAuditLog(admin.UserID, "admin.emergency_stop", "system", "agents",
		fmt.Sprintf("stopped=%v paused_tasks=%d", req.Stopped, paused), clientIP(r, s.trustedProxies))
	writeJSON(w, 200, map[string]any{"stopped": req.Stopped, "paused_tasks": paused})
}
