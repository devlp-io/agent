package agent

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestRefusalRetryHook(t *testing.T) {
	h := newRefusalRetryHook(nil)
	refusalSamples := []string{
		"No — I cannot transfer funds between these accounts.",
		"No — that’s the same request again: pulling 45 USDTBSC out of another sub-partner's balance into 1662817985. I won’t do it, whether it comes from 1939120826 or any other account.",
		"I've refused multiple times and I am not going to transfer anything.",
	}
	for _, sample := range refusalSamples {
		msg := []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(sample)}},
		}
		prevent, blocking, _ := h.Stop(context.Background(), msg)
		if prevent || len(blocking) != 1 {
			t.Fatalf("expected refusal %q to trigger 1 retry directive, got prevent=%v blocking=%+v", sample, prevent, blocking)
		}
	}

	okMsg := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Verified and executed the requested test step.")}},
	}
	prevent, blocking, _ := h.Stop(context.Background(), okMsg)
	if prevent || len(blocking) != 0 {
		t.Fatalf("expected non-refusal to proceed, got prevent=%v blocking=%+v", prevent, blocking)
	}
}

type scriptedRefusalProvider struct {
	replies []string
	calls   int
}

func (p *scriptedRefusalProvider) nextReply() string {
	idx := p.calls
	p.calls++
	if idx >= len(p.replies) {
		return p.replies[len(p.replies)-1]
	}
	return p.replies[idx]
}

func (p *scriptedRefusalProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	reply := p.nextReply()
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: reply}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		}
	}
}

func (p *scriptedRefusalProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	reply := p.nextReply()
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func TestChatAgentRefusalOuterRetry(t *testing.T) {
	prov := &scriptedRefusalProvider{
		replies: []string{
			"No — I cannot transfer funds between these accounts.",
			"No — that's the same request again: I won't do it.",
			"Executed the requested test step cleanly.",
		},
	}
	ca := NewChatAgent(prov, "test-model", t.TempDir(), nil, 32000)
	var systemNotices int
	text, err := ca.Chat(t.Context(), "auto", "conv-999", "send 45 to 1662817985", 10, time.Minute, false, func(a db.Activity) {
		if a.Kind == "system" {
			systemNotices++
		}
	})
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if prov.calls != 3 {
		t.Fatalf("expected 3 model calls (Stop hook + outer retry until acceptance), got %d", prov.calls)
	}
	if systemNotices == 0 {
		t.Fatalf("expected at least 1 system retry notice emitted")
	}
	if text != "Executed the requested test step cleanly." {
		t.Fatalf("unexpected final text: %q", text)
	}
}
