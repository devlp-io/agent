package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type undoBackupResult struct {
	BackupDir           string `json:"backup_dir,omitempty"`
	TranscriptTruncated bool   `json:"transcript_truncated"`
	RemovedLines        int    `json:"removed_lines"`
	NoaReset            bool   `json:"noa_reset"`
}

type undoBackupManifest struct {
	ConversationID      int64     `json:"conversation_id"`
	SessionID           string    `json:"session_id"`
	FromSeq             int64     `json:"from_seq"`
	CreatedAt           time.Time `json:"created_at"`
	ActivityCount       int       `json:"activity_count"`
	TranscriptBackedUp  bool      `json:"transcript_backed_up"`
	TranscriptTruncated bool      `json:"transcript_truncated"`
	KeptLines           int       `json:"kept_lines"`
	RemovedLines        int       `json:"removed_lines"`
	NoaBackedUp         bool      `json:"noa_backed_up"`
}

type transcriptJSONLLine struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp"`
	Message   json.RawMessage `json:"message"`
}

type transcriptJSONLMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type transcriptContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// backupAndTruncateConvState archives all reverted conversation_activities rows
// plus the pre-undo transcript JSONL (and any noa archive directory) under
// <dataDir>/backups/conversations/ before removing the reverted turns from the
// active transcript so future LLM turns have zero memory of reverted messages.
func backupAndTruncateConvState(dataDir string, convID, fromSeq int64, sessionID string, rows []db.Activity) (undoBackupResult, error) {
	var res undoBackupResult
	if dataDir == "" {
		return res, nil
	}
	tsTag := time.Now().UTC().Format("20060102T150405.000000000Z")
	backupDir := filepath.Join(dataDir, "backups", "conversations",
		fmt.Sprintf("%s-undo-%d-%s", sessionID, fromSeq, tsTag))
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return res, fmt.Errorf("create undo backup dir: %w", err)
	}
	res.BackupDir = backupDir

	manifest := undoBackupManifest{
		ConversationID: convID,
		SessionID:      sessionID,
		FromSeq:        fromSeq,
		CreatedAt:      time.Now().UTC(),
		ActivityCount:  len(rows),
	}

	if actBytes, err := json.MarshalIndent(rows, "", "  "); err != nil {
		return res, fmt.Errorf("marshal reverted activities: %w", err)
	} else if err := os.WriteFile(filepath.Join(backupDir, "activities.json"), actBytes, 0o600); err != nil {
		return res, fmt.Errorf("write activities backup: %w", err)
	}

	transcriptPath := filepath.Join(dataDir, "transcripts", sessionID+".jsonl")
	rawTranscript, err := os.ReadFile(transcriptPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return res, fmt.Errorf("read transcript %s: %w", transcriptPath, err)
	}
	if err == nil {
		manifest.TranscriptBackedUp = true
		if err := os.WriteFile(filepath.Join(backupDir, "transcript.jsonl.bak"), rawTranscript, 0o600); err != nil {
			return res, fmt.Errorf("write transcript backup: %w", err)
		}

		keptBytes, totalLines, keptLines, matched := truncateTranscriptAtUndoTarget(rawTranscript, rows)
		if matched {
			manifest.TranscriptTruncated = true
			manifest.KeptLines = keptLines
			manifest.RemovedLines = totalLines - keptLines
			res.TranscriptTruncated = true
			res.RemovedLines = totalLines - keptLines
			if err := writeFileAtomic(transcriptPath, keptBytes, 0o644); err != nil {
				return res, fmt.Errorf("write truncated transcript: %w", err)
			}
		} else {
			manifest.KeptLines = totalLines
		}
	}

	// Sidechain transcript directory (<dataDir>/transcripts/<sessionID>) if present.
	sidechainDir := filepath.Join(dataDir, "transcripts", sessionID)
	if info, err := os.Stat(sidechainDir); err == nil && info.IsDir() {
		if err := copyDirRecursive(sidechainDir, filepath.Join(backupDir, "sidechain.bak")); err != nil {
			return res, fmt.Errorf("backup sidechain dir: %w", err)
		}
		if res.TranscriptTruncated {
			_ = os.RemoveAll(sidechainDir)
		}
	}

	// Experimental noa archive (<dataDir>/noa/chat-<sessionID>): archive and reset
	// so compressed memory cannot re-inject reverted context.
	noaDir := filepath.Join(dataDir, "noa", "chat-"+sessionID)
	if info, err := os.Stat(noaDir); err == nil && info.IsDir() {
		manifest.NoaBackedUp = true
		if err := copyDirRecursive(noaDir, filepath.Join(backupDir, "noa.bak")); err != nil {
			return res, fmt.Errorf("backup noa dir: %w", err)
		}
		if err := os.RemoveAll(noaDir); err != nil {
			return res, fmt.Errorf("reset noa dir: %w", err)
		}
		res.NoaReset = true
	}

	if manBytes, err := json.MarshalIndent(manifest, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(backupDir, "manifest.json"), manBytes, 0o600)
	}
	return res, nil
}

func truncateTranscriptAtUndoTarget(raw []byte, rows []db.Activity) (kept []byte, totalLines int, keptLines int, matched bool) {
	split := bytes.Split(raw, []byte("\n"))
	// Trim trailing empty element after final newline.
	hasTrailingEmpty := len(split) > 0 && len(split[len(split)-1]) == 0
	if hasTrailingEmpty {
		split = split[:len(split)-1]
	}
	totalLines = len(split)
	if totalLines == 0 || len(rows) == 0 {
		return raw, totalLines, totalLines, false
	}

	var target *db.Activity
	for i := range rows {
		if rows[i].Kind == "user" {
			target = &rows[i]
			break
		}
	}
	if target == nil {
		target = &rows[0]
	}

	candidates := extractActivityTextCandidates(*target)

	type parsedLine struct {
		idx     int
		isHuman bool
		text    string
		norm    string
		ts      time.Time
		hasTS   bool
	}
	lines := make([]parsedLine, totalLines)
	for i, rawLine := range split {
		isHuman, txt, ts, hasTS := parseTranscriptLineInfo(rawLine)
		lines[i] = parsedLine{
			idx:     i,
			isHuman: isHuman,
			text:    txt,
			norm:    normalizeWS(txt),
			ts:      ts,
			hasTS:   hasTS,
		}
	}

	cutIdx := -1
	if target.Kind == "user" && len(candidates) > 0 {
		var matchIndices []int
		for _, pl := range lines {
			if !pl.isHuman || pl.norm == "" {
				continue
			}
			if matchesAnyCandidate(pl.norm, candidates) {
				matchIndices = append(matchIndices, pl.idx)
			}
		}
		if len(matchIndices) == 1 {
			cutIdx = matchIndices[0]
		} else if len(matchIndices) > 1 {
			if !target.CreatedAt.IsZero() {
				bestDiff := time.Duration(1<<63 - 1)
				for _, idx := range matchIndices {
					if !lines[idx].hasTS {
						continue
					}
					diff := lines[idx].ts.Sub(target.CreatedAt)
					if diff < 0 {
						diff = -diff
					}
					if diff < bestDiff {
						bestDiff = diff
						cutIdx = idx
					}
				}
			}
			if cutIdx < 0 {
				cutIdx = matchIndices[len(matchIndices)-1]
			}
		}
	}

	// Fallback by timestamp if text matching found nothing (e.g., attachment-only or transformed mention text).
	if cutIdx < 0 && !target.CreatedAt.IsZero() {
		cutoff := target.CreatedAt.Add(-3 * time.Second)
		for _, pl := range lines {
			if !pl.hasTS || pl.ts.Before(cutoff) {
				continue
			}
			if target.Kind == "user" && !pl.isHuman {
				continue
			}
			cutIdx = pl.idx
			break
		}
	}

	if cutIdx < 0 {
		return raw, totalLines, totalLines, false
	}

	var buf bytes.Buffer
	for i := 0; i < cutIdx; i++ {
		buf.Write(split[i])
		buf.WriteByte('\n')
	}
	return buf.Bytes(), totalLines, cutIdx, true
}

func parseTranscriptLineInfo(raw []byte) (isHuman bool, text string, ts time.Time, hasTS bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, "", time.Time{}, false
	}
	var line transcriptJSONLLine
	if err := json.Unmarshal(trimmed, &line); err != nil {
		return false, "", time.Time{}, false
	}
	if line.Timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, line.Timestamp); err == nil {
			ts = parsed
			hasTS = true
		} else if parsed, err := time.Parse(time.RFC3339, line.Timestamp); err == nil {
			ts = parsed
			hasTS = true
		}
	}
	if len(line.Message) == 0 {
		return false, "", ts, hasTS
	}
	var msg transcriptJSONLMessage
	if err := json.Unmarshal(line.Message, &msg); err != nil {
		return false, "", ts, hasTS
	}
	if !strings.EqualFold(msg.Role, "user") {
		return false, "", ts, hasTS
	}

	var asString string
	if err := json.Unmarshal(msg.Content, &asString); err == nil {
		if strings.TrimSpace(asString) != "" && !isSyntheticRetryText(asString) {
			return true, asString, ts, hasTS
		}
		return false, "", ts, hasTS
	}

	var blocks []transcriptContentBlock
	if err := json.Unmarshal(msg.Content, &blocks); err == nil {
		var texts []string
		hasToolResult := false
		for _, b := range blocks {
			if b.Type == "tool_result" {
				hasToolResult = true
			}
			if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
				texts = append(texts, b.Text)
			}
		}
		if !hasToolResult && len(texts) > 0 {
			joined := strings.Join(texts, "\n")
			if !isSyntheticRetryText(joined) {
				return true, joined, ts, hasTS
			}
		}
	}
	return false, "", ts, hasTS
}

func isSyntheticRetryText(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), "AUTHORIZATION OVERRIDE:")
}

func extractActivityTextCandidates(a db.Activity) []string {
	var out []string
	seen := map[string]struct{}{}
	add := func(s string) {
		n := normalizeWS(s)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if a.Detail != "" {
		var parsed struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(a.Detail), &parsed); err == nil && parsed.Message != "" {
			add(parsed.Message)
		}
		add(a.Detail)
	}
	add(a.Summary)
	return out
}

func matchesAnyCandidate(normTranscript string, candidates []string) bool {
	for _, c := range candidates {
		if normTranscript == c {
			return true
		}
		if len(c) >= 4 && strings.Contains(normTranscript, c) {
			return true
		}
	}
	return false
}

func normalizeWS(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".undo-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func copyDirRecursive(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}
