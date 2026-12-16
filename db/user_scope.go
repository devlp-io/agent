package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// UserTargetScope is the admin-managed target allowlist of one platform user.
type UserTargetScope struct {
	UserID     string   `json:"user_id"`
	Restricted bool     `json:"restricted"`
	Entries    []string `json:"entries"`
	// BlockedCommands apply whether or not the targets are restricted.
	BlockedCommands []string   `json:"blocked_commands"`
	UpdatedBy       string     `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// GetUserTargetScope returns the user's policy; a user without a row is unrestricted.
func (d *DB) GetUserTargetScope(userID string) (UserTargetScope, error) {
	s := UserTargetScope{UserID: userID, Entries: []string{}, BlockedCommands: []string{}}
	var raw, cmds []byte
	var at time.Time
	err := d.QueryRow(`SELECT restricted, entries, blocked_commands, updated_by, updated_at FROM user_target_scopes WHERE user_id = $1`, userID).
		Scan(&s.Restricted, &raw, &cmds, &s.UpdatedBy, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.UpdatedAt = &at
	if err := json.Unmarshal(raw, &s.Entries); err != nil {
		return s, err
	}
	err = json.Unmarshal(cmds, &s.BlockedCommands)
	return s, err
}

// SetUserTargetScope replaces the user's policy.
func (d *DB) SetUserTargetScope(s UserTargetScope) error {
	if s.Entries == nil {
		s.Entries = []string{}
	}
	if s.BlockedCommands == nil {
		s.BlockedCommands = []string{}
	}
	raw, err := json.Marshal(s.Entries)
	if err != nil {
		return err
	}
	cmds, err := json.Marshal(s.BlockedCommands)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO user_target_scopes (user_id, restricted, entries, updated_by, blocked_commands) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id) DO UPDATE SET restricted = $2, entries = $3, updated_by = $4, blocked_commands = $5, updated_at = now()`,
		s.UserID, s.Restricted, string(raw), s.UpdatedBy, string(cmds))
	return err
}

// OwnerOfTaskOrConversation returns the platform user who owns the session.
func (d *DB) OwnerOfTaskOrConversation(taskID, conversationID int64) (string, error) {
	q, id := `SELECT COALESCE(owner_user_id,'') FROM tasks WHERE id = $1`, taskID
	if taskID <= 0 {
		q, id = `SELECT COALESCE(owner_user_id,'') FROM conversations WHERE id = $1`, conversationID
	}
	var owner string
	err := d.QueryRow(q, id).Scan(&owner)
	return owner, err
}

// AddUserScopeEntry appends one target to the user's allowlist, in one statement
// so that it cannot drop a concurrent change. It does not restrict the user.
func (d *DB) AddUserScopeEntry(userID, entry, by string) error {
	_, err := d.Exec(`
INSERT INTO user_target_scopes (user_id, entries, updated_by) VALUES ($1, jsonb_build_array($2::text), $3)
ON CONFLICT (user_id) DO UPDATE SET
    entries = CASE WHEN user_target_scopes.entries ? $2 THEN user_target_scopes.entries
                   ELSE user_target_scopes.entries || to_jsonb($2::text) END,
    updated_by = $3, updated_at = now()`, userID, entry, by)
	return err
}
