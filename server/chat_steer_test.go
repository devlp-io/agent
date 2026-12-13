package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestChatSteerQueueAndHooks(t *testing.T) {
	s := &Server{chatSteer: map[string][]string{}}
	if _, ok := s.drainChatSteer("conv-1"); ok {
		t.Fatal("expected empty steer queue")
	}

	s.enqueueChatSteer("conv-1", "  ")
	if _, ok := s.drainChatSteer("conv-1"); ok {
		t.Fatal("blank steer message should be ignored")
	}

	s.enqueueChatSteer("conv-1", "first follow-up")
	s.enqueueChatSteer("conv-1", "second follow-up")

	h := chatSteerHooks{drain: func() (string, bool) { return s.drainChatSteer("conv-1") }}
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !block {
		t.Fatal("PreToolUse should intercept tool call when steer message is queued")
	}
	if msg == "" || msg == "first follow-up" {
		t.Fatalf("unexpected formatted steering message: %q", msg)
	}
	if _, ok := s.drainChatSteer("conv-1"); ok {
		t.Fatal("queue should be drained after PreToolUse")
	}

	// Stop hook should also inject queued follow-ups without cancelling the session.
	s.enqueueChatSteer("conv-2", "check one more file")
	h2 := chatSteerHooks{drain: func() (string, bool) { return s.drainChatSteer("conv-2") }}
	prevent, blocking, _ := h2.Stop(context.Background(), []llm.Message{})
	if prevent || len(blocking) != 1 {
		t.Fatalf("expected prevent=false and 1 blocking follow-up, got prevent=%v blocking=%v", prevent, blocking)
	}
	if prevent, blocking, _ := h2.Stop(context.Background(), []llm.Message{}); prevent || len(blocking) != 0 {
		t.Fatalf("expected empty Stop after drain, got prevent=%v blocking=%v", prevent, blocking)
	}
}
