package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func requestUserID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if p := principalFromContext(r.Context()); p != nil {
		return p.UserID
	}
	return ""
}

func (s *Server) defaultBillingOwner(d *db.DB) string {
	if d == nil {
		return "local-admin"
	}
	if _, err := d.GetPlatformUser("local-devlp"); err == nil {
		return "local-devlp"
	}
	return "local-admin"
}

func (s *Server) initBillingHooks() {
	agent.BeforeLLMCall = func(ctx context.Context) error {
		if s.m == nil || s.m.PG() == nil {
			return nil
		}
		pg := s.m.PG()
		owner := db.OwnerUserIDFromContext(ctx)
		if owner == "" {
			if p := principalFromContext(ctx); p != nil && p.UserID != "" {
				owner = p.UserID
			}
		}
		if owner == "" {
			owner = s.defaultBillingOwner(pg)
		}
		u, err := pg.GetPlatformUser(owner)
		if err != nil {
			return nil
		}
		if u.CreditBalanceMicros <= 0 {
			return fmt.Errorf("insufficient credit balance ($0.00 remaining). Please purchase credits in Billing to continue")
		}
		return nil
	}

	db.OnLLMUsageRecorded = func(d *db.DB, u *db.LLMUsage, usageID int64) {
		if d == nil || u == nil {
			return
		}
		var taskID int64
		owner := ""
		if u.TaskID != "" {
			if parsed, err := strconv.ParseInt(u.TaskID, 10, 64); err == nil && parsed > 0 {
				taskID = parsed
				if o, err := d.GetTaskOwner(taskID); err == nil && o != "" {
					owner = o
				}
			}
		}
		if owner == "" {
			var latestConvOwner string
			if err := d.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM conversations WHERE owner_user_id <> '' ORDER BY updated_at DESC, id DESC LIMIT 1`).Scan(&latestConvOwner); err == nil && latestConvOwner != "" {
				owner = latestConvOwner
			}
		}
		if owner == "" {
			owner = s.defaultBillingOwner(d)
		}
		insufficient, err := d.ChargeTaskUsage(
			context.Background(),
			owner,
			taskID,
			u.Model,
			u.InputTokens,
			u.OutputTokens,
			u.CacheRead,
			fmt.Sprintf("llm_usage:%d", usageID),
		)
		if err != nil {
			log.Printf("[billing] charge failed for task #%d: %v", taskID, err)
			return
		}
		if insufficient {
			if taskID > 0 && s.m != nil {
				log.Printf("[billing] task #%d paused due to insufficient credits (user=%s)", taskID, owner)
				if s.engine != nil {
					s.engine.Pause(u.TaskID, nil)
				}
				_ = s.m.ApplyTaskPause(u.TaskID)
				_ = d.ReleaseTaskReservation(context.Background(), taskID)
			}
			// Also immediately stop any in-flight /chat or conversation runs when credits hit $0.00.
			log.Printf("[billing] stopping active conversations due to $0.00 balance (user=%s)", owner)
			s.chatMu.Lock()
			cancels := make([]context.CancelCauseFunc, 0, len(s.chatCancel))
			for _, c := range s.chatCancel {
				if c != nil {
					cancels = append(cancels, c)
				}
			}
			s.chatMu.Unlock()
			for _, cancel := range cancels {
				cancel(agent.AbortChatStoppedByUser)
			}
		}
	}
}

// enforcePositiveCredits checks that the active user has >$0.00 before starting a /chat turn.
func (s *Server) enforcePositiveCredits(ctx context.Context) (int, string) {
	if s.m == nil || s.m.PG() == nil {
		return 0, ""
	}
	pg := s.m.PG()
	owner := ""
	if p := principalFromContext(ctx); p != nil {
		if p.Status != "active" {
			return 403, "Account suspended"
		}
		owner = p.UserID
	}
	if owner == "" {
		owner = s.defaultBillingOwner(pg)
	}
	u, err := pg.GetPlatformUser(owner)
	if err != nil {
		return 0, ""
	}
	if u.CreditBalanceMicros <= 0 {
		return 402, "Insufficient credit balance ($0.00 available). Please purchase credits in Billing."
	}
	return 0, ""
}

// enforceAndReserveTaskCredits checks balance and reserves credits when platform billing applies.
// Returns (ownerUserID, httpStatus, errorMessage). httpStatus == 0 means OK.
func (s *Server) enforceAndReserveTaskCredits(ctx context.Context) (string, int, string) {
	owner := ""
	p := principalFromContext(ctx)
	if p != nil {
		if p.Status != "active" {
			return "", 403, "Account suspended"
		}
		owner = p.UserID
	}
	if owner == "" {
		owner = db.OwnerUserIDFromContext(ctx)
	}
	if owner == "" {
		return "", 0, ""
	}
	pg := s.m.PG()
	if pg == nil {
		return owner, 0, ""
	}
	u, err := pg.GetPlatformUser(owner)
	if err != nil {
		return "", 403, "User profile not initialized"
	}
	if u.CreditBalanceMicros <= 0 || u.CreditBalanceMicros < db.DefaultTaskReserveMicros {
		return "", 402, fmt.Sprintf("Insufficient credit balance ($%.2f available, $%.2f minimum required to start a task). Please purchase credits in Billing.",
			float64(u.CreditBalanceMicros)/float64(db.MicrosPerDollar),
			float64(db.DefaultTaskReserveMicros)/float64(db.MicrosPerDollar))
	}
	return owner, 0, ""
}

func (s *Server) finalizeTaskCreditReserve(ctx context.Context, ownerID string, taskID int64) {
	if ownerID == "" || taskID <= 0 || s.m == nil || s.m.PG() == nil {
		return
	}
	pg := s.m.PG()
	_ = pg.SetTaskOwner(taskID, ownerID)
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
		t.OwnerUserID = ownerID
	}
	if err := pg.ReserveTaskCredits(ctx, ownerID, taskID, db.DefaultTaskReserveMicros); err != nil {
		log.Printf("[billing] reserve failed for task #%d (user=%s): %v", taskID, ownerID, err)
	}
}

func allowedCORSOrigin(origin string) string {
	allowed := strings.TrimSpace(os.Getenv("SOMSCAN_CORS_ORIGINS"))
	if allowed == "" {
		return "*"
	}
	for _, cand := range strings.Split(allowed, ",") {
		cand = strings.TrimSpace(cand)
		if cand == "*" || strings.EqualFold(cand, origin) {
			return origin
		}
		if strings.HasPrefix(cand, "https://*.") && strings.HasSuffix(strings.ToLower(origin), strings.ToLower(strings.TrimPrefix(cand, "https://*"))) {
			return origin
		}
	}
	return ""
}
