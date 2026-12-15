package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var apkTaskURLRegex = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `)\]]+`)

// extractTaskURLs finds deduplicated http(s) URLs in task text.
func extractTaskURLs(text string) []string {
	matches := apkTaskURLRegex.FindAllString(text, -1)
	seen := make(map[string]bool, len(matches))
	var out []string
	for _, m := range matches {
		cleaned := strings.TrimRight(m, ".,;:)'\"")
		if u, err := url.Parse(cleaned); err == nil && u.Hostname() != "" && !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
		}
	}
	return out
}

// isRemoteAppArchiveURL returns true when rawURL points directly to a mobile app
// package (.apk, .apks, .xapk, .aab) so file-host URLs (e.g. files.catbox.moe) are
// downloaded into the task's APK workspace instead of being seeded as target websites.
func isRemoteAppArchiveURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(u.Path))
	for _, ext := range []string{".apk", ".apks", ".xapk", ".aab"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// hasRemoteArchiveURL reports whether text mentions any downloadable app archive URL.
func hasRemoteArchiveURL(text string) bool {
	for _, u := range extractTaskURLs(text) {
		if isRemoteAppArchiveURL(u) {
			return true
		}
	}
	return false
}

// isNativeAPKTask returns true when a task should stage APK/app archives locally.
func isNativeAPKTask(t *Task, seedText string) bool {
	if t == nil {
		return false
	}
	if db.NormalizeEngineType(t.EngineType) == "apk" || len(t.APKFiles) > 0 {
		return true
	}
	return hasRemoteArchiveURL(seedText)
}

func toRuntimePath(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	p = filepath.ToSlash(p)
	if len(p) >= 3 && p[1] == ':' && p[2] == '/' {
		drive := strings.ToLower(string(p[0]))
		return "/mnt/" + drive + p[2:]
	}
	return p
}

// prepareNativeAPKWorkspace stages uploaded APK files and downloads any remote
// .apk/.apks/.xapk/.aab URLs into <dataDir>/tasks/<id>/apks/, updates t.APKFiles
// with verified local paths, registers app assets, and records an observed Fact
// so SOM-SCAN's native Planner and Workers can inspect, mod, resign, install, and
// test the application immediately without external engines.
func (s *Server) prepareNativeAPKWorkspace(ctx context.Context, t *Task) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	apkDir := filepath.Join(s.m.dir, "tasks", t.ID, "apks")
	if err := os.MkdirAll(apkDir, 0o755); err != nil {
		log.Printf("[apk] task #%s mkdir %s failed: %v", t.ID, apkDir, err)
		return
	}

	baseAbs, err := filepath.Abs(s.m.dir)
	if err != nil {
		log.Printf("[apk] task #%s abs dir failed: %v", t.ID, err)
		return
	}
	taskNum, _ := strconv.ParseInt(t.ID, 10, 64)

	var stagedPaths []string
	var archiveURLs []string
	seenStaged := make(map[string]bool)
	seenURLs := make(map[string]bool)

	for _, raw := range t.APKFiles {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			if !seenURLs[trimmed] {
				seenURLs[trimmed] = true
				archiveURLs = append(archiveURLs, trimmed)
			}
			continue
		}
		src := trimmed
		if !filepath.IsAbs(src) {
			src = filepath.Join(baseAbs, src)
		}
		srcAbs, absErr := filepath.Abs(src)
		if absErr != nil {
			continue
		}
		// Keep local reads strictly confined inside SOM-SCAN's managed data directory.
		if !strings.HasPrefix(srcAbs, baseAbs+string(filepath.Separator)) {
			log.Printf("[apk] task #%s skipped out-of-workspace apk path %q", t.ID, raw)
			continue
		}
		info, stErr := os.Stat(srcAbs)
		if stErr != nil || info.IsDir() {
			continue
		}
		name := filepath.Base(srcAbs)
		dest := filepath.Join(apkDir, name)
		if srcAbs != dest {
			if cpErr := copyAPKFile(srcAbs, dest); cpErr != nil {
				log.Printf("[apk] task #%s copy %s -> %s failed: %v", t.ID, srcAbs, dest, cpErr)
				continue
			}
		}
		if !seenStaged[dest] {
			seenStaged[dest] = true
			stagedPaths = append(stagedPaths, dest)
			s.registerAPKAppAsset(taskNum, name, "Staged in native APK workspace")
			if s.engine != nil {
				s.engine.emitActivity(t, db.Activity{
					Worker:  "planner",
					Kind:    "text",
					Summary: fmt.Sprintf("Staged uploaded app package: %s (%.1f MB)", name, float64(info.Size())/(1024*1024)),
				})
			}
		}
	}

	for _, u := range extractTaskURLs(t.Description + " " + t.Goal) {
		if isRemoteAppArchiveURL(u) && !seenURLs[u] {
			seenURLs[u] = true
			archiveURLs = append(archiveURLs, u)
		}
	}

	for _, au := range archiveURLs {
		if s.engine != nil {
			s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				Summary: "Downloading remote app package: " + au,
			})
		}
		dest, size, dlErr := s.downloadRemoteAPK(ctx, t, taskNum, au, apkDir)
		if dlErr != nil {
			if s.engine != nil {
				s.engine.emitActivity(t, db.Activity{
					Worker:  "planner",
					Kind:    "text",
					IsError: true,
					Summary: fmt.Sprintf("Failed to download %s: %v", au, dlErr),
				})
			}
			continue
		}
		if !seenStaged[dest] {
			seenStaged[dest] = true
			stagedPaths = append(stagedPaths, dest)
			if s.engine != nil {
				s.engine.emitActivity(t, db.Activity{
					Worker:  "planner",
					Kind:    "text",
					Summary: fmt.Sprintf("Downloaded %s (%.1f MB) into APK workspace", filepath.Base(dest), float64(size)/(1024*1024)),
				})
			}
		}
	}

	if len(stagedPaths) == 0 {
		return
	}

	runtimePaths := make([]string, 0, len(stagedPaths))
	var details []string
	hasSplitBundle := false
	for _, p := range stagedPaths {
		rp := toRuntimePath(p)
		runtimePaths = append(runtimePaths, rp)
		sizeMB := 0.0
		if st, err := os.Stat(p); err == nil {
			sizeMB = float64(st.Size()) / (1024 * 1024)
		}
		lower := strings.ToLower(p)
		if strings.HasSuffix(lower, ".apks") || strings.HasSuffix(lower, ".xapk") || strings.HasSuffix(lower, ".aab") {
			hasSplitBundle = true
		}
		details = append(details, fmt.Sprintf("- %s (%.2f MB)", rp, sizeMB))
	}

	t.lifecycleMu.Lock()
	t.APKFiles = runtimePaths
	t.lifecycleMu.Unlock()

	if s.m.PG() != nil && taskNum > 0 {
		if apkJSON, jErr := json.Marshal(runtimePaths); jErr == nil {
			_, _ = s.m.PG().Exec(`UPDATE tasks SET apk_files_json = $1 WHERE id = $2`, apkJSON, taskNum)
		}
	}

	if t.Store != nil {
		wsPath := toRuntimePath(apkDir)
		splitNote := ""
		if hasSplitBundle {
			splitNote = "\nSplit/bundle note: `.apks`/`.xapk` is a ZIP bundle containing split APKs (e.g. `base.apk` + config/ABI APKs). Unzip into `" + wsPath + "/split` first (`unzip -o <archive> -d " + wsPath + "/split`) before running `apktool d`, `jadx`, `apksigner`, `zipalign`, or `adb install-multiple`."
		}
		summary := fmt.Sprintf(
			"Staged Android application package(s) in %s:\n%s%s\n"+
				"Available native tools: `bash` (`apktool`, `jadx`, `zipalign`, `apksigner`, `bundletool`), `android_emulator`, `android_device`, `android_frida`, `ensure_toolkit`.\n"+
				"Cross-task workflow: If backend/web endpoints are discovered and the objective requests a linked Web Pentest task, use `spawn_task` with `source_task_ids: [%q]` and `engine_type: \"web\"`.",
			wsPath,
			strings.Join(details, "\n"),
			splitNote,
			t.ID,
		)
		_, _ = t.Store.AddNode(db.KindFact, map[string]any{
			"text":      summary,
			"summary":   summary,
			"source":    "tool_output",
			"confirmed": true,
			"evidence":  strings.Join(runtimePaths, ", "),
		}, 1, "confirmed", "system", nil)
	}
}

func (s *Server) registerAPKAppAsset(taskNum int64, name, desc string) {
	if s == nil || s.m == nil || s.m.Assets() == nil {
		return
	}
	_, _ = s.m.Assets().UpsertApp(db.UpsertAppReq{
		Name:        name,
		BundleID:    name,
		Category:    "Android APK",
		Description: desc,
		TaskID:      taskNum,
	})
}

func copyAPKFile(src, dest string) error {
	inFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer inFile.Close()
	outFile, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, cpErr := io.Copy(outFile, inFile)
	if closeErr := outFile.Close(); closeErr != nil && cpErr == nil {
		cpErr = closeErr
	}
	return cpErr
}

func (s *Server) downloadRemoteAPK(ctx context.Context, t *Task, taskNum int64, rawURL, apkDir string) (string, int64, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", 0, err
	}
	name := filepath.Base(strings.TrimRight(u.Path, "/"))
	if name == "" || name == "." || name == "/" {
		name = "app.apk"
	}
	dest := filepath.Join(apkDir, name)
	if st, err := os.Stat(dest); err == nil && st.Size() > 1024 {
		s.registerAPKAppAsset(taskNum, name, "Downloaded from "+rawURL)
		return dest, st.Size(), nil
	}
	dlCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "SOM-SCAN/2.0")
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	outFile, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", 0, err
	}
	n, cpErr := io.Copy(outFile, io.LimitReader(resp.Body, 300<<20))
	if closeErr := outFile.Close(); closeErr != nil && cpErr == nil {
		cpErr = closeErr
	}
	if cpErr != nil {
		_ = os.Remove(dest)
		return "", 0, cpErr
	}
	s.registerAPKAppAsset(taskNum, name, "Downloaded from "+rawURL)
	return dest, n, nil
}
