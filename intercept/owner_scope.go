package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/db"
)

// Owner scope is the admin-managed allowlist of the user who owns a session. It
// is independent of the target gate: it applies with the gate on or off, and no
// approval or pin lifts it. Like the gate, it reads what a tool call declares; a
// command that builds its target at run time is not detected.

// OwnerScopeFunc returns the message that blocks a call, or "" to let it run.
type OwnerScopeFunc func(ctx context.Context, toolName string, input []byte) string

// SetOwnerScope wires the owner-scope check.
func (i *Interceptor) SetOwnerScope(f OwnerScopeFunc) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.ownerScope = f
}

// CheckOwnerScope returns the message that blocks the call, or "".
func (i *Interceptor) CheckOwnerScope(ctx context.Context, toolName string, input []byte) string {
	i.mu.RLock()
	f := i.ownerScope
	i.mu.RUnlock()
	if f == nil {
		return ""
	}
	return f(ctx, toolName, input)
}

var bareDomainRE = regexp.MustCompile(`(?i)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}`)

// Suffixes that are real TLDs but in a command almost always name a file.
var fileSuffixes = map[string]bool{"sh": true, "py": true, "md": true, "zip": true, "pl": true, "mov": true, "rs": true}

// BareDomains returns the host names written without a scheme in free text.
func BareDomains(text string) []Target {
	var out []Target
	for _, loc := range bareDomainRE.FindAllStringIndex(text, -1) {
		// A name right after a slash is a path segment or the host of a URL,
		// which the URL rules already read.
		if loc[0] > 0 && strings.ContainsRune(`/\.`, rune(text[loc[0]-1])) {
			continue
		}
		name := strings.ToLower(text[loc[0]:loc[1]])
		labels := strings.Split(name, ".")
		last := labels[len(labels)-1]
		if _, icann := publicsuffix.PublicSuffix(name); !icann || fileSuffixes[last] ||
			(last == "so" && strings.HasPrefix(name, "lib")) {
			continue
		}
		if t, ok := NormalizeTarget(name); ok {
			out = append(out, t)
		}
	}
	return out
}

// scopeTargets is every target a call declares, bare host names included.
func scopeTargets(toolName string, input []byte) []Target {
	if toolName == executeExtraTool {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &in) == nil && in.ToolName != "" && in.ToolName != executeExtraTool {
			toolName, input = in.ToolName, in.Params
		}
	}
	if noTargetTools[toolName] {
		return nil
	}
	out := ExtractTargets(toolName, input)
	switch toolName {
	case "Bash", "shell_open", "Monitor":
		out = append(out, BareDomains(declaredFields(input).Command)...)
	case "shell_send":
		out = append(out, BareDomains(declaredFields(input).Text)...)
	}
	return out
}

// InAllowlist reports whether the target is covered. A domain entry covers
// itself and its subdomains; an IP or CIDR entry covers the addresses in it.
func InAllowlist(entries []string, t Target) bool {
	for _, e := range entries {
		a, ok := NormalizeTarget(e)
		if !ok {
			continue
		}
		switch {
		case a.Kind == TargetDomain:
			if t.Kind == TargetDomain && (t.Host == a.Host || strings.HasSuffix(t.Host, "."+a.Host)) {
				return true
			}
		case t.Host == a.Host:
			return true
		case a.Kind == TargetCIDR && t.Kind == TargetIP:
			p, perr := netip.ParsePrefix(a.Host)
			ip, ierr := netip.ParseAddr(t.Host)
			if perr == nil && ierr == nil && p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// OwnerScopeMessage is what the user and the agent read on a refusal.
func OwnerScopeMessage(host string, entries []string) string {
	allowed := strings.Join(entries, ", ")
	if allowed == "" {
		allowed = "none"
	}
	return fmt.Sprintf("SOM-SCAN has restricted you: %s is outside your authorized scope. Allowed: %s. Ask an administrator to open it.", host, allowed)
}

// OutOfScope returns the first target of a call the allowlist does not cover.
// The platform's own services (LLM gateways, proxies) are never refused.
func (i *Interceptor) OutOfScope(entries []string, toolName string, input []byte) (Target, bool) {
	var own map[string]bool
	for _, t := range scopeTargets(toolName, input) {
		if InAllowlist(entries, t) {
			continue
		}
		if own == nil {
			own = map[string]bool{}
			if i.targets != nil {
				for _, e := range i.DerivedExemptions() {
					own[db.TargetKey(e.Host, e.Port)] = true
				}
			}
		}
		if !own[db.TargetKey(t.Host, t.Port)] {
			return t, true
		}
	}
	return Target{}, false
}
