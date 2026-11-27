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

