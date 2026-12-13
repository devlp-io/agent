package server

import (
	"context"
	"strings"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

func (s *Server) enqueueChatSteer(key, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	s.chatMu.Lock()
	if s.chatSteer == nil {
		s.chatSteer = map[string][]string{}
	}
	s.chatSteer[key] = append(s.chatSteer[key], msg)
	s.chatMu.Unlock()
}

func (s *Server) drainChatSteer(key string) (string, bool) {
	s.chatMu.Lock()
	q := s.chatSteer[key]
	if len(q) == 0 {
		s.chatMu.Unlock()
		return "", false
	}
	delete(s.chatSteer, key)
	s.chatMu.Unlock()
	return strings.Join(q, "\n\n"), true
}

// chatSteerHooks injects live human follow-up messages mid-run into ChatAgent
// and MainAgent without cancelling the active turn or losing session state.
type chatSteerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
}

func (h chatSteerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.drain != nil {
		if msg, ok := h.drain(); ok {
			return true, "[User live steering / follow-up] " + msg +
				"\n(The user sent this follow-up instruction while you were running; this tool call was skipped so you can adapt immediately. Follow the user's latest instruction or adjust your next step accordingly.)", nil
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h chatSteerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h chatSteerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.drain != nil {
		if msg, ok := h.drain(); ok {
			return false, []string{"[User live follow-up] " + msg + "\nPlease address this follow-up instruction before finishing."}, ""
		}
	}
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
