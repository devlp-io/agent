package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func makeCountingTool(name, out string, calls *int) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "stub tool",
		Schema:      map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			*calls++
			return actool.Result{
				Content: []llm.ContentBlock{llm.TextBlock(out)},
			}, nil
		},
	})
}

func TestToolResultCacheDeduplicatesAndInvalidates(t *testing.T) {
	var readCalls, writeCalls, bashCalls int
	readTool := makeCountingTool("list_assets", `{"assets":[{"id":1,"host":"example.com"}]}`, &readCalls)
	writeTool := makeCountingTool("insert_assets", `{"inserted":1}`, &writeCalls)
	bashTool := makeCountingTool("Bash", "ok", &bashCalls)

	cache := NewToolResultCache(30 * time.Second)
	wrapped := WrapToolsWithCache([]actool.CoreTool{readTool, writeTool, bashTool}, cache)

	ctx := context.Background()
	in := json.RawMessage(`{"q":"example.com"}`)

	// First read -> miss, second identical read -> cache hit.
	if _, err := wrapped[0].Call(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped[0].Call(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	if readCalls != 1 {
		t.Fatalf("expected 1 underlying readTool call after 2 identical calls, got %d", readCalls)
	}
	hits, misses, saved := cache.Stats()
	if hits != 1 || misses != 1 || saved == 0 {
		t.Fatalf("unexpected cache stats: hits=%d misses=%d saved=%d", hits, misses, saved)
	}

	// Mutating write tool invalidates cache -> next read must re-execute.
	if _, err := wrapped[1].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped[0].Call(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	if readCalls != 2 {
		t.Fatalf("expected readTool to re-execute after insert_assets invalidation, got %d calls", readCalls)
	}

	// Bash is never cached.
	if _, err := wrapped[2].Call(ctx, json.RawMessage(`{"command":"id"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped[2].Call(ctx, json.RawMessage(`{"command":"id"}`), nil); err != nil {
		t.Fatal(err)
	}
	if bashCalls != 2 {
		t.Fatalf("expected Bash never to be cached, got %d calls", bashCalls)
	}
}
