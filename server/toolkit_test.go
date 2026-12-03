package server

import (
	"testing"
)

func TestIsToolInstalled(t *testing.T) {
	if !isToolInstalled("sh") && !isToolInstalled("cmd") {
		t.Fatalf("expected at least a system shell binary to be found in PATH")
	}
	if isToolInstalled("somscan-nonexistent-binary-xyz-999") {
		t.Fatalf("expected nonexistent binary not to be found")
	}
}

func TestDefaultToolkitNonEmpty(t *testing.T) {
	if len(DefaultToolkit) == 0 {
		t.Fatal("DefaultToolkit must not be empty")
	}
	for _, item := range DefaultToolkit {
		if item.Binary == "" {
			t.Fatal("ToolkitItem.Binary must not be empty")
		}
	}
}

func TestToolkitStatusReportAndExpandedTools(t *testing.T) {
	rep := ToolkitStatusReport()
	total, _ := rep["total"].(int)
	if total < 25 {
		t.Fatalf("expected expanded DefaultToolkit (>=25 items), got %d", total)
	}
	want := map[string]bool{
		"katana": false, "dalfox": false, "interactsh-client": false,
		"hydra": false, "masscan": false, "seclists": false, "dirb-wordlists": false,
	}
	for _, item := range DefaultToolkit {
		if _, ok := want[item.Binary]; ok {
			want[item.Binary] = true
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("expected %s in DefaultToolkit", name)
		}
	}
}

