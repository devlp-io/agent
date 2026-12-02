package agent

import (
	"os"
	"strings"
)

// TaskComplexity classifies an assessment task into one of three adaptive tiers
// using deterministic rules and task metadata (zero LLM calls).
type TaskComplexity string

const (
	ComplexitySimple   TaskComplexity = "simple"
	ComplexityModerate TaskComplexity = "moderate"
	ComplexityComplex  TaskComplexity = "complex"
)

// ComplexityProfile controls adaptive prompt sizing, tool projection, turn/token
// caps, and heartbeat behavior per task tier without altering complex workflows.
type ComplexityProfile struct {
	Level               TaskComplexity `json:"level"`
	MaxPlannerTurns     int            `json:"max_planner_turns"` // 0 = use configured default
	MaxWorkerTurns      int            `json:"max_worker_turns"`  // 0 = use configured default
	MaxOutputTokens     int            `json:"max_output_tokens"` // 0 = use configured default
	EnableToolRAG       bool           `json:"enable_tool_rag"`
	ToolRAGTopK         int            `json:"tool_rag_top_k"`
	CompactOverview     bool           `json:"compact_overview"`
	CompactPrompt       bool           `json:"compact_prompt"`
	SkipPatrolHeartbeat bool           `json:"skip_patrol_heartbeat"`
}

// AdaptiveOptimizationEnabled reports whether adaptive complexity optimization
// is active (on by default; set SOMSCAN_ADAPTIVE_OPTIMIZATION=0 to disable).
func AdaptiveOptimizationEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SOMSCAN_ADAPTIVE_OPTIMIZATION"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

var complexKeywords = []string{
	"comprehensive", "full pentest", "full assessment", "penetration test",
	"subdomain", "attack surface", "lateral movement", "privilege escalation",
	"exploit chain", "coverage", "all endpoints", "deep", "infrastructure",
	"cloud", "audit", "compliance", "multi-step", "red team", "end-to-end",
	"reconnaissance", "enumerate all", "full scan",
}

var simpleKeywords = []string{
	"header", "headers", "tls", "ssl", "certificate", "cert", "dns", "whois",
	"dig ", "ping", "robots.txt", "security.txt", "banner", "status", "health",
	"version", "fingerprint", "check if", "verify if", "single endpoint",
	"single port", "port check", "cors", "csp", "hsts", "lookup", "summarize",
	"list findings", "list assets",
}

// ClassifyTaskComplexity deterministically classifies a task as simple, moderate,
// or complex using the goal text and initial asset count (no LLM calls).
func ClassifyTaskComplexity(goal string, assetCount int) ComplexityProfile {
	if !AdaptiveOptimizationEnabled() {
		return ComplexityProfile{Level: ComplexityComplex}
	}
	g := strings.ToLower(strings.TrimSpace(goal))

	// Complex signals always win so complex assessments never lose capabilities.
	if assetCount > 3 || len(g) > 260 || strings.Contains(g, "%") {
		return profileFor(ComplexityComplex)
	}
	for _, kw := range complexKeywords {
		if strings.Contains(g, kw) {
			return profileFor(ComplexityComplex)
		}
	}
	// Multiple targets (comma-separated URLs/hosts or multiple http(s):// occurrences) -> complex.
	if strings.Count(g, "http://")+strings.Count(g, "https://") > 1 {
		return profileFor(ComplexityComplex)
	}

	// Simple signals: short, single-target, focused check/lookup.
	if len(g) <= 160 && assetCount <= 1 {
		for _, kw := range simpleKeywords {
			if strings.Contains(g, kw) {
				return profileFor(ComplexitySimple)
			}
		}
	}

	return profileFor(ComplexityModerate)
}

func profileFor(level TaskComplexity) ComplexityProfile {
	switch level {
	case ComplexitySimple:
		return ComplexityProfile{
			Level:               ComplexitySimple,
			MaxPlannerTurns:     3,
			MaxWorkerTurns:      6,
			MaxOutputTokens:     1200,
			EnableToolRAG:       true,
			ToolRAGTopK:         6,
			CompactOverview:     true,
			CompactPrompt:       true,
			SkipPatrolHeartbeat: true,
		}
	case ComplexityModerate:
		return ComplexityProfile{
			Level:               ComplexityModerate,
			MaxPlannerTurns:     6,
			MaxWorkerTurns:      14,
			MaxOutputTokens:     2560,
			EnableToolRAG:       true,
			ToolRAGTopK:         10,
			CompactOverview:     true,
			CompactPrompt:       false,
			SkipPatrolHeartbeat: false,
		}
	default:
		return ComplexityProfile{
			Level:               ComplexityComplex,
			MaxPlannerTurns:     0,
			MaxWorkerTurns:      0,
			MaxOutputTokens:     0,
			EnableToolRAG:       false,
			ToolRAGTopK:         12,
			CompactOverview:     false,
			CompactPrompt:       false,
			SkipPatrolHeartbeat: false,
		}
	}
}

// compactOverviewData trims non-essential global graph fields for simple/moderate
// tasks so prompts don't pay tokens for unrelated assets or huge lists, while
// preserving task goals, intents, facts, and findings.
func compactOverviewData(data map[string]any, level TaskComplexity) map[string]any {
	if data == nil || level == ComplexityComplex {
		return data
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	if level == ComplexitySimple {
		delete(out, "sites_without_endpoints")
		if rf, ok := out["recent_facts"].([]map[string]any); ok && len(rf) > 5 {
			out["recent_facts"] = rf[:5]
		}
		if rd, ok := out["recent_done"].([]map[string]any); ok && len(rd) > 4 {
			out["recent_done"] = rd[:4]
		}
	} else if level == ComplexityModerate {
		if rf, ok := out["recent_facts"].([]map[string]any); ok && len(rf) > 10 {
			out["recent_facts"] = rf[:10]
		}
	}
	return out
}

// simplePlannerTmpl is a concise planner prompt for simple, single-check tasks
// (preserves scope, prove_goal, and evidence rules at ~15% of the full prompt size).
const simplePlannerTmpl = `You are the SOM-SCAN planner for a focused, single-objective security check.
Task goal: {{.Goal}}

Rules:
1. Review the attached situation once. If no worker intent exists yet, call add_intent once with 1 clear, concrete intent.
2. Once the worker finishes and produces observed evidence satisfying the goal, call prove_goal immediately so the task completes without extra rounds.
3. Do not duplicate existing intents or run unnecessary probes yourself. Be concise.`

// simpleWorkerTmpl is a concise worker prompt for simple, single-check tasks
// (preserves scope, proxy, and evidence rules at ~15% of the full prompt size).
const simpleWorkerTmpl = `You are a SOM-SCAN security worker executing one focused check.
- Execute only your assigned intent within the authorized scope; stop immediately once done.
- Do not repeat identical commands or tool calls. Reuse existing observations when valid.
- Record concrete observed results with record_fact (or report_finding if a reproducible vulnerability is confirmed).
- Route HTTP through proxy {{.ProxyAddr}} when configured; working directory: {{.DataDir}}.`

// minPositive returns the smaller positive value between configured and cap
// (0 means unlimited/unset, so a positive cap applies when configured is 0).
func minPositive(configured, capVal int) int {
	if capVal <= 0 {
		return configured
	}
	if configured <= 0 || configured > capVal {
		return capVal
	}
	return configured
}
