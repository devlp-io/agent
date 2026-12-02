package agent

import (
	"testing"
)

func TestClassifyTaskComplexity(t *testing.T) {
	t.Setenv("SOMSCAN_ADAPTIVE_OPTIMIZATION", "1")

	cases := []struct {
		name       string
		goal       string
		assetCount int
		want       TaskComplexity
	}{
		{
			name:       "simple_headers_check",
			goal:       "Check HTTP security headers on https://example.com",
			assetCount: 1,
			want:       ComplexitySimple,
		},
		{
			name:       "simple_tls_lookup",
			goal:       "Verify TLS certificate and HSTS on https://api.example.com",
			assetCount: 1,
			want:       ComplexitySimple,
		},
		{
			name:       "moderate_api_idor",
			goal:       "Test /api/v1/orders endpoint for IDOR and broken object authorization",
			assetCount: 1,
			want:       ComplexityModerate,
		},
		{
			name:       "complex_full_pentest",
			goal:       "Perform a comprehensive penetration test of https://example.com including subdomain enumeration, auth bypass, and SQLi",
			assetCount: 2,
			want:       ComplexityComplex,
		},
		{
			name:       "complex_coverage_target",
			goal:       "Achieve 100% asset coverage on https://example.com",
			assetCount: 1,
			want:       ComplexityComplex,
		},
		{
			name:       "complex_multi_target",
			goal:       "Check headers on https://a.example.com and https://b.example.com",
			assetCount: 2,
			want:       ComplexityComplex,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyTaskComplexity(tc.goal, tc.assetCount)
			if got.Level != tc.want {
				t.Fatalf("ClassifyTaskComplexity(%q, %d) = %s, want %s", tc.goal, tc.assetCount, got.Level, tc.want)
			}
		})
	}
}

func TestSimpleTaskUsesSmallerPromptAndAdaptiveCaps(t *testing.T) {
	t.Setenv("SOMSCAN_PERSONA", "off")
	t.Setenv("SOMSCAN_ADAPTIVE_OPTIMIZATION", "1")

	goal := "Check HTTP security headers on https://example.com"
	simpleProf := ClassifyTaskComplexity(goal, 1)
	complexProf := profileFor(ComplexityComplex)

	beforePlanner := plannerSystemForProfile(goal, "/tmp/data", "/tmp/work", complexProf)
	afterPlanner := plannerSystemForProfile(goal, "/tmp/data", "/tmp/work", simpleProf)

	if len(afterPlanner) >= len(beforePlanner)/2 {
		t.Fatalf("expected simple planner prompt to be <50%% of baseline: before=%d bytes, after=%d bytes", len(beforePlanner), len(afterPlanner))
	}

	beforeWorker, _ := workerSystemPartsForProfile("127.0.0.1:8788", "", "/tmp/data", "/tmp/run", complexProf)
	afterWorker, _ := workerSystemPartsForProfile("127.0.0.1:8788", "", "/tmp/data", "/tmp/run", simpleProf)

	if len(afterWorker) >= len(beforeWorker)/2 {
		t.Fatalf("expected simple worker prompt to be <50%% of baseline: before=%d bytes, after=%d bytes", len(beforeWorker), len(afterWorker))
	}

	if simpleProf.MaxPlannerTurns <= 0 || simpleProf.MaxWorkerTurns <= 0 || simpleProf.MaxOutputTokens <= 0 {
		t.Fatalf("expected positive adaptive caps for simple profile: %+v", simpleProf)
	}
	if !simpleProf.SkipPatrolHeartbeat || !simpleProf.EnableToolRAG {
		t.Fatalf("expected SkipPatrolHeartbeat and EnableToolRAG on simple profile")
	}

	t.Logf("Measured planner system prompt: baseline=%d bytes (~%d tokens), simple=%d bytes (~%d tokens), reduction=%.1f%%",
		len(beforePlanner), len(beforePlanner)/4, len(afterPlanner), len(afterPlanner)/4,
		100.0*(1.0-float64(len(afterPlanner))/float64(len(beforePlanner))))
	t.Logf("Measured worker system prompt:  baseline=%d bytes (~%d tokens), simple=%d bytes (~%d tokens), reduction=%.1f%%",
		len(beforeWorker), len(beforeWorker)/4, len(afterWorker), len(afterWorker)/4,
		100.0*(1.0-float64(len(afterWorker))/float64(len(beforeWorker))))
}

func TestCompactOverviewData(t *testing.T) {
	facts := make([]map[string]any, 12)
	for i := range facts {
		facts[i] = map[string]any{"id": i + 1}
	}
	raw := map[string]any{
		"sites_without_endpoints": []string{"unrelated.example"},
		"recent_facts":            facts,
	}

	simple := compactOverviewData(raw, ComplexitySimple)
	if _, exists := simple["sites_without_endpoints"]; exists {
		t.Fatalf("expected sites_without_endpoints removed for simple tasks")
	}
	if got := len(simple["recent_facts"].([]map[string]any)); got != 5 {
		t.Fatalf("expected recent_facts capped at 5 for simple tasks, got %d", got)
	}

	complexOut := compactOverviewData(raw, ComplexityComplex)
	if _, exists := complexOut["sites_without_endpoints"]; !exists {
		t.Fatalf("expected complex tasks to retain full overview data")
	}
	if got := len(complexOut["recent_facts"].([]map[string]any)); got != 12 {
		t.Fatalf("expected complex tasks to retain all 12 recent_facts, got %d", got)
	}
}

