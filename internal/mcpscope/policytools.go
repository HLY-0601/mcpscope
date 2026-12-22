package mcpscope

import (
	"fmt"
	"sort"
	"strings"
)

// PolicyIssue is one lint finding about a policy file.
type PolicyIssue struct {
	Severity string `json:"severity"`       // error | warning
	Rule     int    `json:"rule,omitempty"` // 1-based rule index, 0 = whole file
	Message  string `json:"message"`
}

// ValidatePolicy lints a policy: bad actions, empty patterns, duplicate and
// shadowed (unreachable) rules — first match wins, so a broad early rule can
// silently neuter every later one.
func ValidatePolicy(p Policy) []PolicyIssue {
	var issues []PolicyIssue
	if p.Default != "" && !strings.EqualFold(p.Default, "allow") && !strings.EqualFold(p.Default, "deny") {
		issues = append(issues, PolicyIssue{"error", 0, fmt.Sprintf("default %q is not allow|deny", p.Default)})
	}
	for i, r := range p.Rules {
		if strings.TrimSpace(r.Tool) == "" {
			issues = append(issues, PolicyIssue{"error", i + 1, "empty tool pattern matches everything"})
		}
		if !strings.EqualFold(r.Action, "allow") && !strings.EqualFold(r.Action, "deny") {
			issues = append(issues, PolicyIssue{"error", i + 1, fmt.Sprintf("action %q is not allow|deny (treated as deny)", r.Action)})
		}
		for j := 0; j < i; j++ {
			earlier := p.Rules[j]
			if strings.EqualFold(earlier.Tool, r.Tool) {
				issues = append(issues, PolicyIssue{"warning", i + 1, fmt.Sprintf("duplicate of rule %d — unreachable", j+1)})
				break
			}
			if patternCovers(earlier.Tool, r.Tool) {
				issues = append(issues, PolicyIssue{"warning", i + 1, fmt.Sprintf("shadowed by rule %d (%q) — unreachable", j+1, earlier.Tool)})
				break
			}
		}
	}
	if len(p.Rules) == 0 && !strings.EqualFold(p.Default, "deny") {
		issues = append(issues, PolicyIssue{"warning", 0, "no rules and default allow: this policy blocks nothing"})
	}
	return issues
}

// patternCovers reports whether every tool matched by b is also matched by a.
func patternCovers(a, b string) bool {
	if a == "" || a == "*" {
		return true
	}
	if strings.HasSuffix(a, "*") {
		prefix := strings.TrimSuffix(a, "*")
		return strings.HasPrefix(strings.TrimSuffix(b, "*"), prefix)
	}
	return false
}

// ExplainDecision renders why a tool is allowed or blocked.
func ExplainDecision(p Policy, tool string) string {
	allowed, rule := p.Allows(tool)
	verdict := "ALLOW"
	if !allowed {
		verdict = "DENY"
	}
	if p.DryRun && !allowed {
		verdict = "DENY (dry-run: would be reported, not blocked)"
	}
	if rule == "default" {
		return fmt.Sprintf("%s %s — no rule matched, default is %s", verdict, tool, p.Default)
	}
	return fmt.Sprintf("%s %s — matched rule %q", verdict, tool, rule)
}

// PolicyTemplate is the starter file `policy init` writes.
func PolicyTemplate() string {
	return `{
  "default": "deny",
  "rules": [
    { "tool": "read_*",       "action": "allow" },
    { "tool": "search_*",     "action": "allow" },
    { "tool": "list_*",       "action": "allow" },
    { "tool": "shell_exec",   "action": "deny"  },
    { "tool": "http_*",       "action": "deny"  }
  ]
}
`
}

// SuggestPolicy builds a deny-by-default allowlist from tools that were
// actually used in a capture — the paranoid policy you can adopt today
// because it provably covers yesterday's real traffic.
func SuggestPolicy(events []Event) Policy {
	used := map[string]bool{}
	for _, ev := range events {
		if ev.Tool != "" && ev.Kind == "req" && !ev.Blocked {
			used[ev.Tool] = true
		}
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	p := Policy{Default: "deny"}
	for _, n := range names {
		p.Rules = append(p.Rules, PolicyRule{Tool: n, Action: "allow"})
	}
	return p
}

// SuggestPolicyFromBaseline allowlists exactly the accepted tool surface.
func SuggestPolicyFromBaseline(b Baseline) Policy {
	used := map[string]bool{}
	for _, s := range b.Servers {
		for name := range s.Tools {
			used[name] = true
		}
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	p := Policy{Default: "deny"}
	for _, n := range names {
		p.Rules = append(p.Rules, PolicyRule{Tool: n, Action: "allow"})
	}
	return p
}
