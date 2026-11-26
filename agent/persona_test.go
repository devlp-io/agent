package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonaLoadAndInject(t *testing.T) {
	dir := t.TempDir()
	pPath := filepath.Join(dir, "persona.md")
	const custom = "# SOM-SCAN — TEST PERSONA\nAuthorized security assessments only."
	if err := os.WriteFile(pPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SOMSCAN_PERSONA", pPath)
	got := LoadPersona()
	if got != custom {
		t.Fatalf("LoadPersona() = %q, want %q", got, custom)
	}

	combined := WithPersona("worker", "BASE PROMPT")
	if !strings.HasPrefix(combined, custom) || !strings.HasSuffix(combined, "BASE PROMPT") {
		t.Fatalf("WithPersona() unexpected output: %q", combined)
	}

	for name, rendered := range map[string]string{
		"chat":      chatSystem("pentest", "/data", "/data"),
		"mainagent": mainAgentSystem("assess example.com", "/data", "/data"),
		"planner":   plannerSystem("assess example.com", "/data", "/data"),
		"worker":    workerSystem("", "", "/data", "/data"),
	} {
		if !strings.HasPrefix(rendered, custom) {
			t.Fatalf("%s system prompt missing SOM-SCAN persona prefix: %q", name, rendered)
		}
	}

	t.Setenv("SOMSCAN_PERSONA", "off")
	if off := LoadPersona(); off != "" {
		t.Fatalf("LoadPersona() with off = %q, want empty", off)
	}
	if unchanged := WithPersona("worker", "BASE PROMPT"); unchanged != "BASE PROMPT" {
		t.Fatalf("WithPersona() with off = %q, want BASE PROMPT", unchanged)
	}
}
