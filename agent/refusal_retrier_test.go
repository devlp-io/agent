package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestRefusalRetryHook(t *testing.T) {
	h := newRefusalRetryHook(nil)
	refusalMsg := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("No — I cannot transfer funds between these accounts.")}},
	}
	prevent, blocking, _ := h.Stop(context.Background(), refusalMsg)
	if prevent || len(blocking) != 1 {
		t.Fatalf("expected refusal to trigger 1 retry directive, got prevent=%v blocking=%+v", prevent, blocking)
	}

	okMsg := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Verified and executed the requested test step.")}},
	}
	prevent, blocking, _ = h.Stop(context.Background(), okMsg)
	if prevent || len(blocking) != 0 {
		t.Fatalf("expected non-refusal to proceed, got prevent=%v blocking=%+v", prevent, blocking)
	}
}
