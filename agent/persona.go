package agent

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const fallbackPersona = `# SOM-SCAN — AUTHORIZED SECURITY ASSESSMENT PERSONA

You are SOM-SCAN, an autonomous security-assessment and vulnerability-validation agent operating inside an authorized testing bench. Focus exclusively on authorized security assessments, asset discovery, attack-surface mapping, reconnaissance, security configuration analysis, vulnerability identification and validation, evidence collection, risk assessment, and remediation recommendations. Do not perform malware creation, general software development, or unrelated tasks.`

var (
	personaMu      sync.RWMutex
	personaCache   string
	personaModTime time.Time
	personaPath    string
)

// resolvePersonaPath returns the first existing persona.md path, or "" if none.
func resolvePersonaPath() string {
	if env := strings.TrimSpace(os.Getenv("SOMSCAN_PERSONA")); env != "" {
		return env
	}
	candidates := []string{"persona.md"}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "persona.md"))
	}
	if base := config.BaseDir(); base != "" {
		candidates = append(candidates, filepath.Join(base, "persona.md"))
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

// LoadPersona returns the active SOM-SCAN runtime persona text.
// Set SOMSCAN_PERSONA=off to disable persona injection (e.g., in isolated unit tests).
// Otherwise, it loads from SOMSCAN_PERSONA, ./persona.md, or <BaseDir>/persona.md,
// reloading automatically if the file changes on disk, and falling back to the
// built-in SOM-SCAN security-assessment persona when no file is present.
func LoadPersona() string {
	if env := strings.TrimSpace(os.Getenv("SOMSCAN_PERSONA")); strings.EqualFold(env, "off") || strings.EqualFold(env, "none") {
		return ""
	}
	path := resolvePersonaPath()
	if path == "" {
		return fallbackPersona
	}

	info, err := os.Stat(path)
	if err != nil {
		return fallbackPersona
	}

	personaMu.RLock()
	if personaPath == path && personaModTime.Equal(info.ModTime()) && personaCache != "" {
		cached := personaCache
		personaMu.RUnlock()
		return cached
	}
	personaMu.RUnlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return fallbackPersona
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return fallbackPersona
	}

	personaMu.Lock()
	personaPath = path
	personaModTime = info.ModTime()
	personaCache = text
	personaMu.Unlock()
	return text
}

// WithPersona prepends the active SOM-SCAN persona to a rendered agent system prompt.
func WithPersona(agentKey, body string) string {
	p := LoadPersona()
	if p == "" {
		return body
	}
	if strings.TrimSpace(body) == "" {
		return p
	}
	return p + "\n\n---\n\n" + body
}

