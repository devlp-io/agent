package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

var (
	strixURLRegex = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `)\]]+`)
	strixSkills   = []string{
		"mobile/apk_pentest",
		"mobile/android_api_hunting",
	}
)

type strixAgentIntent struct {
	intentID int64
	token    string
	name     string
	settled  bool
}

type strixTaskRun struct {
	taskID       string
	mu           sync.Mutex
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	cancel       context.CancelFunc
	cfgDir       string
	workspaceDir string
	stopped      bool
	paused       bool
	completed    bool
	rootAgentID  string
	agentIntents map[string]*strixAgentIntent
	findingSeen  map[string]bool
	endpointSeen map[string]bool
	stderrTail   []string
	stderrMu     sync.Mutex
	goalsSeeded  bool
	modelName    string
	profileName  string
}

type strixBridgeEvent struct {
	Type          string `json:"type"`
	AgentID       string `json:"agent_id,omitempty"`
	ParentAgentID string `json:"parent_agent_id,omitempty"`
	Name          string `json:"name,omitempty"`
	AgentType     string `json:"agent_type,omitempty"`
	Objective     string `json:"objective,omitempty"`
	Status        string `json:"status,omitempty"`
	EventType     string `json:"event_type,omitempty"`
	Summary       string `json:"summary,omitempty"`
	Error         string `json:"error,omitempty"`
	Model         string `json:"model,omitempty"`
	InputTokens   int    `json:"input_tokens,omitempty"`
	OutputTokens  int    `json:"output_tokens,omitempty"`
	CachedTokens  int    `json:"cached_tokens,omitempty"`
	Finding       *struct {
		FindingKey        string `json:"finding_key"`
		Title             string `json:"title"`
		Severity          string `json:"severity"`
		Confidence        string `json:"confidence"`
		ValidationStatus  string `json:"validation_status"`
		Category          string `json:"category"`
		Target            string `json:"target"`
		Endpoint          string `json:"endpoint"`
		Description       string `json:"description"`
		TechnicalImpact   string `json:"technical_impact"`
		BusinessImpact    string `json:"business_impact"`
		ReproductionSteps string `json:"reproduction_steps"`
		POC               string `json:"poc"`
		Remediation       string `json:"remediation"`
		CVSSScore         float64 `json:"cvss_score"`
		DiscoveringAgent  string `json:"discovering_agent"`
		EvidenceJSON      map[string]any `json:"evidence_json"`
	} `json:"finding,omitempty"`
	Endpoint *struct {
		URL            string `json:"url"`
		Method         string `json:"method"`
		Classification string `json:"classification"`
	} `json:"endpoint,omitempty"`
	Report *struct {
		Title    string `json:"title"`
		Markdown string `json:"markdown"`
	} `json:"report,omitempty"`
}

// strixRunnerManager bridges SOM-SCAN native tasks (with engine_type="strix_app")
// to the Strix autonomous penetration-testing engine (runtime/strix_bridge.py)
// while writing all agent activity, worker intents, endpoints, findings, and
// token usage directly into SOM-SCAN's PostgreSQL store and SSE broadcaster.
type strixRunnerManager struct {
	s            *Server
	mu           sync.Mutex
	runs         map[string]*strixTaskRun
	cmdHook      func(ctx context.Context, cfgPath string, env []string) (*exec.Cmd, error)
	bridgeSecret string
	spawnMu      sync.Mutex
	spawned      map[string]bool
}

func newStrixRunnerManager(s *Server) *strixRunnerManager {
	return &strixRunnerManager{
		s:            s,
		runs:         make(map[string]*strixTaskRun),
		bridgeSecret: generateBridgeSecret(),
		spawned:      make(map[string]bool),
	}
}

func (s *Server) initStrix() {
	s.strix = newStrixRunnerManager(s)
	if s.engine != nil {
		s.engine.strixRun = func(ctx context.Context, t *Task) {
			s.strix.EnsureRunning(ctx, t)
		}
		s.engine.strixPause = func(taskID string) {
			s.strix.Pause(taskID)
		}
		s.engine.strixResume = func(t *Task) {
			if t != nil {
				s.strix.Resume(s.ctx, t)
			}
		}
		s.engine.strixStop = func(taskID string) {
			s.strix.Stop(taskID)
		}
		s.engine.strixSteer = func(intentID int64, msg string) bool {
			return s.strix.SteerByIntent(intentID, msg)
		}
	}
}

func (m *strixRunnerManager) IsRunning(taskID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[taskID]
	return ok && !r.stopped && !r.paused && !r.completed
}

func (m *strixRunnerManager) EnsureRunning(ctx context.Context, t *Task) {
	if m == nil || t == nil || t.EngineType != "strix_app" {
		return
	}
	if m.s.engine != nil && (m.s.engine.IsPaused(t.ID) || m.s.engine.IsDeleting(t.ID)) {
		return
	}
	lc := t.lifecycleSnapshot()
	if lc.Paused || lc.Queued || isTerminalStatus(lc.Status) {
		return
	}

	m.mu.Lock()
	if existing, ok := m.runs[t.ID]; ok && !existing.stopped && !existing.completed {
		if existing.paused {
			existing.paused = false
			m.mu.Unlock()
			_ = existing.sendCmd(map[string]any{"cmd": "resume"})
			return
		}
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	if err := m.startProcess(ctx, t); err != nil {
		log.Printf("[strix] task #%s failed to start: %v", t.ID, err)
		m.s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "text",
			IsError: true,
			Summary: "Strix engine failed to start: " + err.Error(),
		})
	}
}

func (m *strixRunnerManager) Pause(taskID string) {
	m.mu.Lock()
	r := m.runs[taskID]
	m.mu.Unlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	r.paused = true
	r.mu.Unlock()
	_ = r.sendCmd(map[string]any{"cmd": "pause"})
}

func (m *strixRunnerManager) Resume(ctx context.Context, t *Task) {
	if t == nil {
		return
	}
	m.mu.Lock()
	r := m.runs[t.ID]
	m.mu.Unlock()
	if r != nil && !r.stopped && !r.completed {
		r.mu.Lock()
		r.paused = false
		r.mu.Unlock()
		_ = r.sendCmd(map[string]any{"cmd": "resume"})
		return
	}
	m.EnsureRunning(ctx, t)
}

func (m *strixRunnerManager) Stop(taskID string) {
	m.mu.Lock()
	r := m.runs[taskID]
	if r != nil {
		delete(m.runs, taskID)
	}
	m.mu.Unlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	r.stopped = true
	cancel := r.cancel
	cmd := r.cmd
	r.mu.Unlock()
	_ = r.sendCmd(map[string]any{"cmd": "stop"})
	time.AfterFunc(400*time.Millisecond, func() {
		if cancel != nil {
			cancel()
		}
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
}

// SteerIntent sends a human/MainAgent instruction to a running Strix sub-agent or root orchestrator.
func (m *strixRunnerManager) SteerIntent(taskID string, intentID int64, instruction string) error {
	instruction = strings.TrimSpace(instruction)
	if instruction == "" {
		return fmt.Errorf("steering message must not be empty")
	}
	m.mu.Lock()
	r := m.runs[taskID]
	m.mu.Unlock()
	if r == nil || r.stopped || r.completed {
		return fmt.Errorf("Strix engine is not currently running for task %s", taskID)
	}
	agentID := ""
	r.mu.Lock()
	for aid, info := range r.agentIntents {
		if info.intentID == intentID {
			agentID = aid
			break
		}
	}
	if agentID == "" {
		agentID = r.rootAgentID
	}
	r.mu.Unlock()
	if err := r.sendCmd(map[string]any{
		"cmd":         "message",
		"agent_id":    agentID,
		"instruction": instruction,
	}); err != nil {
		return err
	}
	if t, ok := m.s.m.Task(taskID); ok {
		nid := intentID
		m.s.engine.emitActivity(t, db.Activity{
			NodeID:  &nid,
			Worker:  "user",
			Kind:    "user",
			Summary: instruction,
			Detail:  instruction,
		})
	}
	return nil
}

// SteerByIntent finds which running task owns intentID and forwards steering to Strix.
func (m *strixRunnerManager) SteerByIntent(intentID int64, instruction string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	var matchTaskID string
	for tid, r := range m.runs {
		r.mu.Lock()
		for _, info := range r.agentIntents {
			if info.intentID == intentID {
				matchTaskID = tid
				break
			}
		}
		r.mu.Unlock()
		if matchTaskID != "" {
			break
		}
	}
	m.mu.Unlock()
	if matchTaskID == "" {
		return false
	}
	return m.SteerIntent(matchTaskID, intentID, instruction) == nil
}

func (r *strixTaskRun) sendCmd(payload map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stdin == nil {
		return fmt.Errorf("strix bridge stdin closed")
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = r.stdin.Write(append(b, '\n'))
	return err
}

func (s *Server) startStrixTaskEngine(ctx context.Context, t *Task) {
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{
		Worker:  "planner",
		Kind:    "round",
		Summary: "Application / APK Pentesting (Strix Engine) — analyzing target",
	})
	s.engine.Run(s.ctx, t)
}

func (m *strixRunnerManager) startProcess(ctx context.Context, t *Task) error {
	if m.s.m == nil || m.s.m.PG() == nil {
		return fmt.Errorf("database unavailable")
	}
	if err := agent.BeforeLLMCall(db.WithOwnerUserID(ctx, t.OwnerUserID)); err != nil {
		return err
	}
	prof, err := m.resolveTaskLLMProfile(t)
	if err != nil {
		return err
	}

	taskDir := filepath.Join(m.s.m.dir, "tasks", t.ID)
	cfgDir := filepath.Join(taskDir, "strix_runtime")
	workspaceDir := filepath.Join(taskDir, "strix_workspace")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		return err
	}

	copiedAPKs, err := m.stageAPKFiles(t, workspaceDir)
	if err != nil {
		return err
	}
	rawURLs := extractTaskURLs(t.Description + " " + t.Goal)
	var urls []string
	var archiveURLs []string
	for _, u := range rawURLs {
		if isRemoteAppArchiveURL(u) {
			archiveURLs = append(archiveURLs, u)
		} else {
			urls = append(urls, u)
		}
	}
	for _, rawAPK := range t.APKFiles {
		trimmed := strings.TrimSpace(rawAPK)
		if strings.HasPrefix(strings.ToLower(trimmed), "http://") || strings.HasPrefix(strings.ToLower(trimmed), "https://") {
			archiveURLs = append(archiveURLs, trimmed)
		}
	}
	for _, au := range archiveURLs {
		m.s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "text",
			Summary: "Downloading remote app package: " + au,
		})
		dlName, dlSize, dlErr := m.downloadRemoteAPK(ctx, t, au, workspaceDir)
		if dlErr != nil {
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				IsError: true,
				Summary: fmt.Sprintf("Failed to download %s: %v", au, dlErr),
			})
			continue
		}
		copiedAPKs = append(copiedAPKs, dlName)
		m.s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "text",
			Summary: fmt.Sprintf("Downloaded %s (%.1f MB) into APK workspace", dlName, float64(dlSize)/(1024*1024)),
		})
	}

	if len(copiedAPKs) == 0 && len(urls) == 0 {
		// Still allow code/app testing with empty workspace if operator gave instructions,
		// Strix receives local workspace + description/objectives.
	}

	var targets []string
	targets = append(targets, urls...)
	primaryTarget := ""
	targetType := "local_code"
	if len(urls) > 0 && len(copiedAPKs) == 0 {
		primaryTarget = urls[0]
		targetType = "web_app"
	} else {
		primaryTarget = toRuntimePath(workspaceDir)
	}

	scanMode := "standard"
	if len(copiedAPKs) > 0 {
		scanMode = "deep"
	}

	cfg := map[string]any{
		"assessment_id": t.ID,
		"scan_id":       "somscan-task-" + t.ID,
		"name":          t.Name,
		"engine_mode":   "strix_local",
		"target":        primaryTarget,
		"target_type":   targetType,
		"targets":       targets,
		"workspace_dir": toRuntimePath(workspaceDir),
		"apk_files":     copiedAPKs,
		"description":   t.Description,
		"objectives":    t.Goal,
		"scan_mode":     scanMode,
		"skills":        strixSkills,
		"max_turns":     450,
	}
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(cfgDir, "scan_config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return err
	}

	runCtx, cancel := context.WithCancel(m.s.ctx)
	env := m.buildChildEnv(t, prof)
	var cmd *exec.Cmd
	if m.cmdHook != nil {
		cmd, err = m.cmdHook(runCtx, cfgPath, env)
		if err != nil {
			cancel()
			return err
		}
	} else {
		cmd, err = m.buildRealBridgeCmd(runCtx, toRuntimePath(cfgPath), env)
		if err != nil {
			cancel()
			return err
		}
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return err
	}

	run := &strixTaskRun{
		taskID:       t.ID,
		cmd:          cmd,
		stdin:        stdin,
		cancel:       cancel,
		cfgDir:       cfgDir,
		workspaceDir: workspaceDir,
		agentIntents: make(map[string]*strixAgentIntent),
		findingSeen:  make(map[string]bool),
		endpointSeen: make(map[string]bool),
		modelName:    prof.Model,
		profileName:  prof.Name,
	}

	m.mu.Lock()
	m.runs[t.ID] = run
	m.mu.Unlock()

	if err := cmd.Start(); err != nil {
		cancel()
		m.mu.Lock()
		delete(m.runs, t.ID)
		m.mu.Unlock()
		return err
	}

	m.s.engine.stampFirstRun(t)
	m.s.engine.emitActivity(t, db.Activity{
		Worker:  "planner",
		Kind:    "text",
		Summary: fmt.Sprintf("Strix Engine launched (model: %s, APKs: %d, URLs: %d)", prof.Model, len(copiedAPKs), len(urls)),
	})

	go m.readStderr(t, run, stderr)
	go m.readStdoutAndWait(t, run, stdout, cmd)
	return nil
}

func (m *strixRunnerManager) resolveTaskLLMProfile(t *Task) (*db.LLMProfile, error) {
	if cands := m.s.orderedStrixProfiles(t); len(cands) > 0 {
		return cands[0], nil
	}
	pg := m.s.m.PG()
	if p, err := pg.ActiveProfile(); err == nil && p != nil && strings.TrimSpace(p.APIKey) != "" {
		return p, nil
	}
	return nil, fmt.Errorf("no usable LLM profile with API key configured")
}

func (m *strixRunnerManager) buildChildEnv(t *Task, prof *db.LLMProfile) []string {
	env := append([]string(nil), os.Environ()...)
	model := strings.TrimSpace(prof.Model)
	if model == "" {
		model = "gpt-4o"
	}
	strixModel := model
	if prof.Format == "anthropic" {
		if !strings.Contains(strixModel, "/") {
			strixModel = "anthropic/" + strixModel
		}
	} else {
		if !strings.HasPrefix(strixModel, "openai/") {
			strixModel = "openai/" + strixModel
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(prof.BaseURL), "/")
	if baseURL != "" && prof.Format != "anthropic" && !strings.HasSuffix(baseURL, "/v1") && !strings.Contains(baseURL, "/v1/") {
		baseURL = baseURL + "/v1"
	}
	apiKey := prof.APIKey
	internalAPI := ""
	if m.s != nil && strings.TrimSpace(m.s.listenAddr) != "" && m.bridgeSecret != "" && t != nil {
		internalAPI = "http://" + m.s.internalLoopbackAddr() + "/api/internal/strix/" + t.ID
		if prof.Format != "anthropic" {
			baseURL = internalAPI + "/v1"
			apiKey = m.bridgeSecret
		}
	}

	overrides := map[string]string{
		"STRIX_LLM":                    strixModel,
		"SOMSCAN_LLM_MODEL":            model,
		"LLM_API_KEY":                  apiKey,
		"OPENAI_API_KEY":               apiKey,
		"LITELLM_LOCAL_MODEL_COST_MAP": "True",
		"STRIX_RUNTIME_BACKEND":        "local",
	}
	if internalAPI != "" {
		overrides["SOMSCAN_INTERNAL_API"] = internalAPI
		overrides["SOMSCAN_BRIDGE_SECRET"] = m.bridgeSecret
		overrides["SOMSCAN_TASK_ID"] = t.ID
	}
	if prof.Format != "anthropic" {
		overrides["STRIX_API_TYPE"] = "chat_completions"
	}
	if baseURL != "" {
		overrides["LLM_API_BASE"] = baseURL
		overrides["OPENAI_BASE_URL"] = baseURL
		overrides["OPENAI_API_BASE"] = baseURL
	}
	if skillsDir := resolveStrixSkillsDir(); skillsDir != "" {
		overrides["STRIX_SKILLS_DIR"] = toRuntimePath(skillsDir)
	}
	home, _ := os.UserHomeDir()
	localBin := "/home/devlp/.local/bin"
	if home != "" && runtime.GOOS == "linux" {
		localBin = filepath.Join(home, ".local", "bin")
	}
	curPath := os.Getenv("PATH")
	if !strings.Contains(curPath, localBin) {
		overrides["PATH"] = localBin + ":" + curPath
	}

	filtered := make([]string, 0, len(env)+len(overrides))
	for _, entry := range env {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		k := entry[:idx]
		if _, replaced := overrides[k]; replaced {
			continue
		}
		filtered = append(filtered, entry)
	}
	for k, v := range overrides {
		filtered = append(filtered, k+"="+v)
	}
	return filtered
}

func (m *strixRunnerManager) buildRealBridgeCmd(ctx context.Context, cfgPath string, env []string) (*exec.Cmd, error) {
	script := resolveStrixBridgeScript()
	if script == "" {
		return nil, fmt.Errorf("runtime/strix_bridge.py not found")
	}
	py := resolveStrixPython()
	if runtime.GOOS == "windows" {
		cmdStr := fmt.Sprintf("%s %s --config %s", py, toRuntimePath(script), cfgPath)
		c := exec.CommandContext(ctx, "wsl", "-e", "bash", "-lc", cmdStr)
		return c, nil
	}
	c := exec.CommandContext(ctx, py, script, "--config", cfgPath)
	c.Env = env
	return c, nil
}

func resolveStrixPython() string {
	if v := strings.TrimSpace(os.Getenv("STRIX_PYTHON_BIN")); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".strix-venv", "bin", "python")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return "/home/devlp/.strix-venv/bin/python"
}

func resolveStrixBridgeScript() string {
	candidates := []string{
		filepath.Join("runtime", "strix_bridge.py"),
		filepath.Join("..", "runtime", "strix_bridge.py"),
		"/mnt/c/Users/cxc/projects/agent/runtime/strix_bridge.py",
		`c:\Users\cxc\projects\agent\runtime\strix_bridge.py`,
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(dir, "runtime", "strix_bridge.py"),
			filepath.Join(dir, "..", "runtime", "strix_bridge.py"),
		}, candidates...)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	return ""
}

func resolveStrixSkillsDir() string {
	candidates := []string{
		filepath.Join("runtime", "skills"),
		filepath.Join("..", "runtime", "skills"),
		"/mnt/c/Users/cxc/projects/agent/runtime/skills",
		`c:\Users\cxc\projects\agent\runtime\skills`,
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(dir, "runtime", "skills"),
			filepath.Join(dir, "..", "runtime", "skills"),
		}, candidates...)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	return ""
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

func (m *strixRunnerManager) stageAPKFiles(t *Task, workspaceDir string) ([]string, error) {
	if len(t.APKFiles) == 0 {
		return nil, nil
	}
	baseAbs, err := filepath.Abs(m.s.m.dir)
	if err != nil {
		return nil, err
	}
	var copied []string
	taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
	for _, raw := range t.APKFiles {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		src := raw
		if !filepath.IsAbs(src) {
			src = filepath.Join(baseAbs, src)
		}
		srcAbs, err := filepath.Abs(src)
		if err != nil {
			continue
		}
		// Keep reads strictly inside SOM-SCAN's managed data directory (drafts/tasks/sessions).
		if !strings.HasPrefix(srcAbs, baseAbs+string(filepath.Separator)) {
			log.Printf("[strix] task #%s skipped out-of-workspace apk path %q", t.ID, raw)
			continue
		}
		info, err := os.Stat(srcAbs)
		if err != nil || info.IsDir() {
			continue
		}
		name := filepath.Base(srcAbs)
		dest := filepath.Join(workspaceDir, name)
		inFile, err := os.Open(srcAbs)
		if err != nil {
			return copied, err
		}
		outFile, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = inFile.Close()
			return copied, err
		}
		_, cpErr := io.Copy(outFile, inFile)
		_ = inFile.Close()
		_ = outFile.Close()
		if cpErr != nil {
			return copied, cpErr
		}
		copied = append(copied, name)
		if m.s.m.Assets() != nil {
			_, _ = m.s.m.Assets().UpsertApp(db.UpsertAppReq{
				Name:        name,
				BundleID:    name,
				Category:    "Android APK",
				Description: "Staged for Strix APK assessment",
				TaskID:      taskNum,
			})
		}
	}
	return copied, nil
}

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

func (m *strixRunnerManager) downloadRemoteAPK(ctx context.Context, t *Task, rawURL, workspaceDir string) (string, int64, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", 0, err
	}
	name := filepath.Base(strings.TrimRight(u.Path, "/"))
	if name == "" || name == "." || name == "/" {
		name = "app.apk"
	}
	dest := filepath.Join(workspaceDir, name)
	if st, err := os.Stat(dest); err == nil && st.Size() > 1024 {
		return name, st.Size(), nil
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
	_ = outFile.Close()
	if cpErr != nil {
		return "", 0, cpErr
	}
	if m.s != nil && m.s.m != nil && m.s.m.Assets() != nil && t != nil {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		_, _ = m.s.m.Assets().UpsertApp(db.UpsertAppReq{
			Name:        name,
			BundleID:    name,
			Category:    "Android APK",
			Description: "Downloaded from " + rawURL,
			TaskID:      taskNum,
		})
	}
	return name, n, nil
}

func extractTaskURLs(text string) []string {
	matches := strixURLRegex.FindAllString(text, -1)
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

func (m *strixRunnerManager) readStderr(t *Task, run *strixTaskRun, r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			log.Printf("[strix:%s stderr] %s", t.ID, preview(line, 240))
			run.stderrMu.Lock()
			run.stderrTail = append(run.stderrTail, line)
			if len(run.stderrTail) > 8 {
				run.stderrTail = run.stderrTail[len(run.stderrTail)-8:]
			}
			run.stderrMu.Unlock()
		}
	}
}

func (m *strixRunnerManager) readStdoutAndWait(t *Task, run *strixTaskRun, r io.Reader, cmd *exec.Cmd) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var ev strixBridgeEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		m.handleBridgeEvent(t, run, &ev)
	}
	waitErr := cmd.Wait()

	m.mu.Lock()
	cur := m.runs[t.ID]
	if cur == run {
		delete(m.runs, t.ID)
	}
	m.mu.Unlock()

	run.mu.Lock()
	stopped := run.stopped
	completed := run.completed
	for _, ai := range run.agentIntents {
		if !ai.settled {
			ai.settled = true
			finalState := "done"
			if waitErr != nil && !completed {
				finalState = "failed"
			}
			_ = t.Store.SettleIntentClaim(ai.intentID, ai.token, finalState)
		}
	}
	run.mu.Unlock()

	m.s.engine.started.Delete(t.ID)
	if !stopped && !completed {
		if waitErr != nil {
			run.stderrMu.Lock()
			tail := strings.Join(run.stderrTail, " | ")
			run.stderrMu.Unlock()
			errDetail := waitErr.Error()
			if tail != "" {
				errDetail += " — " + preview(tail, 400)
			}
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				IsError: true,
				Summary: "Strix exited unexpectedly: " + errDetail,
				Detail:  tail,
			})
			_, _ = m.s.m.SetTaskStatusGuarded(t.ID, "failed", "strix_exit_error")
		} else {
			_, _ = m.s.m.SetTaskStatusGuarded(t.ID, "done", "strix_completed")
		}
	}
	go m.s.reconcileConcurrency()
}

func (m *strixRunnerManager) handleBridgeEvent(t *Task, run *strixTaskRun, ev *strixBridgeEvent) {
	m.s.engine.touch(t.ID)
	switch ev.Type {
	case "phase":
		if strings.TrimSpace(ev.Summary) != "" {
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "round",
				Summary: ev.Summary,
			})
		}

	case "agent":
		if ev.AgentID == "" {
			return
		}
		// Once the orchestrator or first specialist agent starts with an objective after analyzing the target,
		// create the corresponding goal node if no goals exist yet (instead of pre-seeding before analysis).
		if strings.TrimSpace(ev.Objective) != "" {
			run.mu.Lock()
			shouldCreateGoal := !run.goalsSeeded
			if shouldCreateGoal {
				run.goalsSeeded = true
			}
			run.mu.Unlock()
			if shouldCreateGoal {
				existingGoals, _ := t.Store.ListByKind(db.KindGoal, 5)
				if len(existingGoals) == 0 {
					goalText := strings.TrimSpace(t.Goal)
					if goalText == "" {
						goalText = ev.Objective
					}
					origin, _ := t.Store.OriginFactID()
					if gid, err := t.Store.AddNode(db.KindGoal, map[string]any{"text": goalText}, 0, "open", "planner", nil); err == nil && origin > 0 && gid > 0 {
						_ = t.Store.Link(origin, db.RelSpawns, gid)
					}
					m.s.engine.emitActivity(t, db.Activity{
						Worker:  "planner",
						Kind:    "text",
						Summary: "Goal derived from analysis: " + goalText,
					})
				}
			}
		}
		run.mu.Lock()
		isRoot := ev.ParentAgentID == "" && (run.rootAgentID == "" || run.rootAgentID == ev.AgentID)
		if isRoot {
			run.rootAgentID = ev.AgentID
			run.mu.Unlock()
			if ev.Objective != "" {
				m.s.engine.emitActivity(t, db.Activity{
					Worker:  "planner",
					Kind:    "text",
					Summary: fmt.Sprintf("%s [%s]: %s", firstNonEmpty(ev.Name, "Orchestrator"), ev.Status, ev.Objective),
				})
			}
			return
		}
		info, exists := run.agentIntents[ev.AgentID]
		if !exists {
			run.mu.Unlock()
			summary := strings.TrimSpace(ev.Name)
			if ev.Objective != "" {
				if summary != "" {
					summary += ": " + ev.Objective
				} else {
					summary = ev.Objective
				}
			}
			if summary == "" {
				summary = "Strix Agent " + ev.AgentID
			}
			iid, err := t.Store.AddIntent(map[string]any{
				"summary":         summary,
				"strix_agent_id":  ev.AgentID,
				"strix_parent_id": ev.ParentAgentID,
				"agent_name":      ev.Name,
			}, 1, nil, "planner")
			if err != nil {
				log.Printf("[strix:%s] AddIntent failed for agent %s: %v", t.ID, ev.AgentID, err)
				return
			}
			if goals, gerr := t.Store.ListByKind(db.KindGoal, 1); gerr == nil && len(goals) > 0 {
				_ = t.Store.Link(goals[0].ID, db.RelSpawns, iid)
			}
			tok, claimErr := t.Store.ClaimIntentToken(iid, "strix:"+ev.AgentID)
			if claimErr != nil {
				tok = ""
			}
			info = &strixAgentIntent{intentID: iid, token: tok, name: firstNonEmpty(ev.Name, ev.AgentID)}
			run.mu.Lock()
			run.agentIntents[ev.AgentID] = info
			run.mu.Unlock()
			m.s.engine.emitActivity(t, db.Activity{
				NodeID:  &iid,
				Worker:  "strix",
				Kind:    "text",
				Summary: fmt.Sprintf("Spawned %s — %s", info.name, firstNonEmpty(ev.Objective, "Executing assessment")),
			})
			return
		}
		st := strings.ToLower(strings.TrimSpace(ev.Status))
		alreadySettled := info.settled
		iid := info.intentID
		tok := info.token
		if !alreadySettled && (st == "completed" || st == "done" || st == "stopped" || st == "failed" || st == "error") {
			info.settled = true
			run.mu.Unlock()
			targetState := "done"
			if st == "failed" || st == "error" {
				targetState = "failed"
			}
			_ = t.Store.SettleIntentClaim(iid, tok, targetState)
			m.s.engine.emitActivity(t, db.Activity{
				NodeID:  &iid,
				Worker:  "strix",
				Kind:    "text",
				IsError: targetState == "failed",
				Summary: fmt.Sprintf("%s finished (%s)", info.name, st),
			})
			return
		}
		run.mu.Unlock()

	case "tool_call":
		nid := m.nodeForAgent(run, ev.AgentID)
		workerName := "planner"
		if nid != nil {
			workerName = "strix"
		}
		toolName := "bash"
		if idx := strings.IndexByte(ev.Summary, '('); idx > 0 {
			toolName = strings.TrimSpace(ev.Summary[:idx])
		}
		m.s.engine.emitActivity(t, db.Activity{
			NodeID:  nid,
			Worker:  workerName,
			Kind:    "tool",
			Tool:    toolName,
			Summary: preview(ev.Summary, 400),
			Detail:  ev.Summary,
		})

	case "activity":
		if strings.TrimSpace(ev.Summary) == "" {
			return
		}
		nid := m.nodeForAgent(run, ev.AgentID)
		workerName := "planner"
		if nid != nil {
			workerName = "strix"
		}
		m.s.engine.emitActivity(t, db.Activity{
			NodeID:  nid,
			Worker:  workerName,
			Kind:    "text",
			Summary: preview(ev.Summary, 500),
			Detail:  ev.Summary,
		})

	case "endpoint":
		if ev.Endpoint == nil || strings.TrimSpace(ev.Endpoint.URL) == "" {
			return
		}
		u := strings.TrimSpace(ev.Endpoint.URL)
		run.mu.Lock()
		if run.endpointSeen[u] {
			run.mu.Unlock()
			return
		}
		run.endpointSeen[u] = true
		run.mu.Unlock()

		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		var anchors []int64
		if m.s.m.Assets() != nil {
			method := strings.ToUpper(firstNonEmpty(ev.Endpoint.Method, "GET"))
			if aid, aerr := m.s.m.Assets().UpsertEndpoint(db.UpsertEndpointReq{
				URL:    u,
				Method: method,
				TaskID: taskNum,
			}); aerr == nil && aid > 0 {
				anchors = []int64{aid}
			}
		}
		if fid, ferr := t.Store.AddNode(db.KindFact, map[string]any{
			"text": fmt.Sprintf("Discovered %s endpoint: %s", firstNonEmpty(ev.Endpoint.Classification, "app"), u),
			"url":  u,
		}, 1, "open", "strix", anchors); ferr == nil && fid > 0 {
			if origin, oerr := t.Store.OriginFactID(); oerr == nil && origin > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, fid)
			}
		}

	case "finding":
		if ev.Finding == nil {
			return
		}
		key := strings.TrimSpace(ev.Finding.FindingKey)
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(ev.Finding.Title + "|" + ev.Finding.Endpoint))
		}
		run.mu.Lock()
		if run.findingSeen[key] {
			run.mu.Unlock()
			return
		}
		run.findingSeen[key] = true
		run.mu.Unlock()

		sev := normalizeStrixSeverity(ev.Finding.Severity)
		vulnClass := firstNonEmpty(ev.Finding.Category, "Application Security")
		evidenceText := strings.TrimSpace(strings.Join([]string{
			ev.Finding.Endpoint,
			ev.Finding.Description,
			ev.Finding.TechnicalImpact,
			ev.Finding.ReproductionSteps,
			ev.Finding.POC,
		}, "\n\n"))
		nodeID, _ := t.Store.AddNode(db.KindFinding, map[string]any{
			"title":        ev.Finding.Title,
			"summary":      firstNonEmpty(ev.Finding.Description, ev.Finding.Title),
			"severity":     sev,
			"vulnclass":    vulnClass,
			"endpoint":     ev.Finding.Endpoint,
			"remediation":  ev.Finding.Remediation,
			"poc":          ev.Finding.POC,
			"cvss":         ev.Finding.CVSSScore,
			"verified_poc": ev.Finding.ValidationStatus == "validated",
		}, 0, "confirmed", "strix", nil)
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		_, _ = m.s.m.PG().AddFinding(
			taskNum,
			nodeID,
			vulnClass,
			ev.Finding.Title,
			sev,
			firstNonEmpty(ev.Finding.Description, ev.Finding.Title),
			evidenceText,
			firstNonEmpty(ev.Finding.DiscoveringAgent, "strix"),
			nil,
		)
		nid := m.nodeForAgent(run, ev.Finding.DiscoveringAgent)
		worker := "planner"
		var intentRef int64
		if nid != nil {
			worker = "strix"
			intentRef = *nid
		}
		summaryLine := fmt.Sprintf("[%s] Finding discovered: %s (%s)", strings.ToUpper(sev), ev.Finding.Title, ev.Finding.Endpoint)
		m.s.engine.emitActivity(t, db.Activity{
			NodeID:  nid,
			Worker:  worker,
			Kind:    "text",
			Summary: summaryLine,
		})
		t.NotifyFinding(intentRef, summaryLine)

	case "usage":
		modelName := firstNonEmpty(ev.Model, run.modelName)
		if m.s.m.PG() != nil {
			_ = m.s.m.PG().InsertLLMUsage(&db.LLMUsage{
				TaskID:        t.ID,
				ExplorationID: t.ExpID,
				Worker:        "planner",
				Model:         modelName,
				ProfileName:   run.profileName,
				InputTokens:   ev.InputTokens,
				OutputTokens:  ev.OutputTokens,
				CacheRead:     ev.CachedTokens,
				Status:        "ok",
			})
		}
		inT, outT, cacheT := ev.InputTokens, ev.OutputTokens, ev.CachedTokens
		m.s.engine.emitActivity(t, db.Activity{
			Worker:           "planner",
			Kind:             "result",
			InputTokens:      &inT,
			OutputTokens:     &outT,
			CacheReadTokens:  &cacheT,
			Summary:          fmt.Sprintf("Strix LLM step (%d in, %d out, %d cached)", inT, outT, cacheT),
		})
		if err := agent.BeforeLLMCall(db.WithOwnerUserID(m.s.ctx, t.OwnerUserID)); err != nil {
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "system",
				Kind:    "text",
				IsError: true,
				Summary: err.Error(),
			})
			go func() {
				_, _ = m.s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByUser)
			}()
		}

	case "report":
		if ev.Report != nil && strings.TrimSpace(ev.Report.Markdown) != "" {
			reportPath := filepath.Join(filepath.Dir(run.cfgDir), "strix_report.md")
			_ = os.WriteFile(reportPath, []byte(ev.Report.Markdown), 0o644)
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				Summary: firstNonEmpty(ev.Report.Title, "Final Strix Assessment Report Generated"),
				Detail:  ev.Report.Markdown,
			})
		}

	case "status":
		st := strings.ToLower(strings.TrimSpace(ev.Status))
		switch st {
		case "completed":
			run.mu.Lock()
			run.completed = true
			run.mu.Unlock()
			if goals, err := t.Store.ListByKind(db.KindGoal, 100); err == nil {
				for _, g := range goals {
					if g.State == "open" {
						_ = t.Store.SetNodeState(g.ID, "met")
					}
				}
			}
			_, _ = m.s.m.SetTaskStatusGuarded(t.ID, "done", "strix_completed")
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				Summary: firstNonEmpty(ev.Summary, "Assessment completed."),
			})
		case "failed":
			run.mu.Lock()
			run.completed = true
			run.mu.Unlock()
			_, _ = m.s.m.SetTaskStatusGuarded(t.ID, "failed", "strix_failed")
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "planner",
				Kind:    "text",
				IsError: true,
				Summary: firstNonEmpty(ev.Error, ev.Summary, "Strix assessment failed."),
			})
		case "paused":
			m.s.engine.emitActivity(t, db.Activity{
				Worker:  "system",
				Kind:    "text",
				Summary: "Strix engine paused.",
			})
		}
	}
}

func (m *strixRunnerManager) nodeForAgent(run *strixTaskRun, agentID string) *int64 {
	if agentID == "" {
		return nil
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if agentID == run.rootAgentID {
		return nil
	}
	if info := run.agentIntents[agentID]; info != nil && info.intentID > 0 {
		nid := info.intentID
		return &nid
	}
	return nil
}

func normalizeStrixSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
