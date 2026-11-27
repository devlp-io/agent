package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) initBillingHooks() {
	db.OnLLMUsageRecorded = func(d *db.DB, u *db.LLMUsage, usageID int64) {
		if d == nil || u == nil || u.TaskID == "" {
			return
		}
		taskID, err := strconv.ParseInt(u.TaskID, 10, 64)
		if err != nil || taskID <= 0 {
			return
		}
		owner, err := d.GetTaskOwner(taskID)
		if err != nil || owner == "" {
			return
		}
		if owner == "local-admin" && os.Getenv("SOMSCAN_ENFORCE_BILLING") != "1" {
			return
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
		if insufficient && s.m != nil {
			log.Printf("[billing] task #%d paused due to insufficient credits (user=%s)", taskID, owner)
			if s.engine != nil {
				s.engine.Pause(u.TaskID, nil)
			}
			_ = s.m.ApplyTaskPause(u.TaskID)
			_ = d.ReleaseTaskReservation(context.Background(), taskID)
		}
	}
}

// enforceAndReserveTaskCredits checks balance and reserves credits when platform billing applies.
// Returns (ownerUserID, httpStatus, errorMessage). httpStatus == 0 means OK.
func (s *Server) enforceAndReserveTaskCredits(ctx context.Context) (string, int, string) {
	p := principalFromContext(ctx)
	if p == nil {
		return "", 0, ""
	}
	if p.Status != "active" {
		return "", 403, "Account suspended"
	}
	enforce := p.AuthMode == "firebase" || os.Getenv("SOMSCAN_ENFORCE_BILLING") == "1"
	if !enforce || p.IsAdmin() && os.Getenv("SOMSCAN_ENFORCE_BILLING") != "1" {
		return p.UserID, 0, ""
	}
	pg := s.m.PG()
	if pg == nil {
		return p.UserID, 0, ""
	}
	u, err := pg.GetPlatformUser(p.UserID)
	if err != nil {
		return "", 403, "User profile not initialized"
	}
	if u.CreditBalanceMicros < db.DefaultTaskReserveMicros {
		return "", 402, fmt.Sprintf("Insufficient credit balance ($%.2f available, $%.2f minimum required to start a task). Please purchase credits in Billing.",
			float64(u.CreditBalanceMicros)/float64(db.MicrosPerDollar),
			float64(db.DefaultTaskReserveMicros)/float64(db.MicrosPerDollar))
	}
	return p.UserID, 0, ""
}

func (s *Server) finalizeTaskCreditReserve(ctx context.Context, ownerID string, taskID int64) {
	if ownerID == "" || taskID <= 0 || s.m == nil || s.m.PG() == nil {
		return
	}
	pg := s.m.PG()
	_ = pg.SetTaskOwner(taskID, ownerID)
	p := principalFromContext(ctx)
	enforce := (p != nil && p.AuthMode == "firebase") || os.Getenv("SOMSCAN_ENFORCE_BILLING") == "1"
	if !enforce || (p != nil && p.IsAdmin() && os.Getenv("SOMSCAN_ENFORCE_BILLING") != "1") {
		return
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
