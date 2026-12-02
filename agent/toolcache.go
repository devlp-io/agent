package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// ToolResultCache deduplicates identical read-only tool calls within a single
// agent run or task round and invalidates automatically on state-mutating calls.
type ToolResultCache struct {
	ttl time.Duration

	mu         sync.Mutex
	entries    map[string]cachedToolEntry
	hits       int64
	misses     int64
	bytesSaved int64
}

type cachedToolEntry struct {
	res       actool.Result
	expiresAt time.Time
}

// NewToolResultCache creates a per-run tool result cache with the given TTL
// (defaults to 30s when <= 0).
func NewToolResultCache(ttl time.Duration) *ToolResultCache {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &ToolResultCache{
		ttl:     ttl,
		entries: make(map[string]cachedToolEntry),
	}
}

var cacheableReadTools = map[string]bool{
	"list_assets":        true,
	"list_findings":      true,
	"list_task_findings": true,
	"list_facts":         true,
	"graph_overview":     true,
	"node_detail":        true,
	"asset_neighbors":    true,
	"get_task_graph":     true,
	"list_tasks":         true,
	"Read":               true,
	"LS":                 true,
}

var invalidatingWriteTools = map[string]bool{
	"insert_assets":         true,
	"record_fact":           true,
	"report_finding":        true,
	"add_intent":            true,
	"prove_goal":            true,
	"goal_met":              true,
	"update_finding_report": true,
	"Write":                 true,
	"Edit":                  true,
	"MultiEdit":             true,
}

// Stats returns (hits, misses, bytesSaved).
func (c *ToolResultCache) Stats() (hits, misses, bytesSaved int64) {
	if c == nil {
		return 0, 0, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.bytesSaved
}

func (c *ToolResultCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func cacheKey(name string, input json.RawMessage) string {
	return name + ":" + strings.TrimSpace(string(input))
}

// WrapToolsWithCache wraps read-only and mutating tools in tools with c,
// returning a new slice without mutating the input slice.
func WrapToolsWithCache(tools []actool.CoreTool, c *ToolResultCache) []actool.CoreTool {
	if c == nil || len(tools) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		name := t.Name()
		if cacheableReadTools[name] || invalidatingWriteTools[name] {
			out[i] = cachedTool{CoreTool: t, cache: c}
		} else {
			out[i] = t
		}
	}
	return out
}

type cachedTool struct {
	actool.CoreTool
	cache *ToolResultCache
}

func (ct cachedTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	name := ct.CoreTool.Name()
	if invalidatingWriteTools[name] {
		res, err := ct.CoreTool.Call(ctx, input, tc)
		ct.cache.InvalidateAll()
		return res, err
	}
	if !cacheableReadTools[name] {
		return ct.CoreTool.Call(ctx, input, tc)
	}

	key := cacheKey(name, input)
	now := time.Now()

	ct.cache.mu.Lock()
	if ent, ok := ct.cache.entries[key]; ok && now.Before(ent.expiresAt) {
		ct.cache.hits++
		ct.cache.bytesSaved += int64(len(blocksText(ent.res.Content)))
		ct.cache.mu.Unlock()
		return ent.res, nil
	}
	ct.cache.misses++
	ct.cache.mu.Unlock()

	res, err := ct.CoreTool.Call(ctx, input, tc)
	if err == nil && !res.IsError {
		ct.cache.mu.Lock()
		ct.cache.entries[key] = cachedToolEntry{
			res:       res,
			expiresAt: time.Now().Add(ct.cache.ttl),
		}
		ct.cache.mu.Unlock()
	}
	return res, err
}
