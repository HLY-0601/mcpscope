package mcpscope

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// --- health watch -----------------------------------------------------------

// HealthTransition is one server flipping healthy<->broken between rounds.
type HealthTransition struct {
	At      time.Time `json:"at"`
	Server  string    `json:"server"` // client/name
	From    string    `json:"from"`   // healthy | broken | new
	To      string    `json:"to"`
	Error   string    `json:"error,omitempty"`
	TotalMs int64     `json:"totalMs,omitempty"`
}

// HealthOptions configures RunHealthWatch. Probe is injectable for tests;
// nil means the real Doctor.
type HealthOptions struct {
	Interval time.Duration // 0 = single round
	Doctor   DoctorOptions
	Probe    func(ctx context.Context, servers []Server) []ProbeResult
	// OnTransition fires only when a server changes state (not every round),
	// so a flapping server produces one line per flip, not a flood.
	OnTransition func(HealthTransition)
	OnRound      func(round int, results []ProbeResult)
	MaxRounds    int // 0 = until ctx cancelled (or 1 when Interval==0)
}

// RunHealthWatch probes the fleet on an interval and reports state
// transitions. Unlike guard (full audit+drift rounds for cron), this is the
// lightweight "tell me the moment something breaks or recovers" loop.
// Returns every transition observed.
func RunHealthWatch(ctx context.Context, servers []Server, opt HealthOptions) []HealthTransition {
	probe := opt.Probe
	if probe == nil {
		probe = func(ctx context.Context, s []Server) []ProbeResult {
			return Doctor(ctx, s, opt.Doctor)
		}
	}
	maxRounds := opt.MaxRounds
	if maxRounds <= 0 {
		if opt.Interval <= 0 {
			maxRounds = 1
		} else {
			maxRounds = 1 << 30
		}
	}
	state := map[string]string{}
	var transitions []HealthTransition
	for round := 1; round <= maxRounds; round++ {
		results := probe(ctx, servers)
		if opt.OnRound != nil {
			opt.OnRound(round, results)
		}
		for _, r := range results {
			key := r.Server.Key()
			now := "broken"
			if r.OK {
				now = "healthy"
			} else if r.ErrorKind == ErrDisabled {
				now = "disabled"
			}
			prev, seen := state[key]
			if !seen {
				prev = "new"
			}
			if prev != now && !(prev == "new" && now == "disabled") {
				tr := HealthTransition{
					At: time.Now(), Server: key, From: prev, To: now,
					Error: r.Error, TotalMs: r.TotalMs,
				}
				transitions = append(transitions, tr)
				if opt.OnTransition != nil {
					opt.OnTransition(tr)
				}
			}
			state[key] = now
		}
		if round >= maxRounds {
			break
		}
		select {
		case <-ctx.Done():
			return transitions
		case <-time.After(opt.Interval):
		}
	}
	return transitions
}

// --- config lint ------------------------------------------------------------

// LintIssue is one config problem found without launching anything.
type LintIssue struct {
	Severity string `json:"severity"` // error | warning
	Server   string `json:"server"`   // client/name
	Message  string `json:"message"`
}

// LintServers statically checks scanned configs: duplicates, missing
// command/url, commands that do not exist, dead cwd, unresolved env refs,
// cleartext http to non-local hosts, auth headers over cleartext.
func LintServers(servers []Server) []LintIssue {
	var issues []LintIssue
	seen := map[string]int{}
	add := func(sev string, s Server, format string, args ...any) {
		issues = append(issues, LintIssue{sev, s.Key(), fmt.Sprintf(format, args...)})
	}
	for _, s := range servers {
		seen[s.Key()]++
		if seen[s.Key()] > 1 {
			add("error", s, "duplicate server name in %s — later entry shadows earlier ones", s.ConfigPath)
		}
		if s.Command == "" && s.URL == "" {
			add("error", s, "no command and no url — this entry can never start")
			continue
		}
		if s.Command != "" {
			if strings.Contains(s.Command, "/") {
				if _, err := os.Stat(s.Command); err != nil {
					add("error", s, "command %q does not exist", s.Command)
				}
			} else if _, err := exec.LookPath(s.Command); err != nil {
				add("warning", s, "command %q not found on PATH", s.Command)
			}
		}
		if s.Cwd != "" {
			if st, err := os.Stat(s.Cwd); err != nil || !st.IsDir() {
				add("error", s, "cwd %q is not an existing directory", s.Cwd)
			}
		}
		for _, v := range append([]string{s.Command, s.URL, s.Cwd}, s.Args...) {
			if strings.Contains(v, "${") {
				add("warning", s, "unresolved env reference in %q", v)
			}
		}
		for k, v := range s.Env {
			if strings.Contains(v, "${") {
				add("warning", s, "env %s has unresolved reference %q", k, v)
			}
		}
		if s.URL != "" {
			u, err := url.Parse(s.URL)
			if err != nil || u.Host == "" {
				add("error", s, "url %q does not parse", s.URL)
			} else if u.Scheme == "http" && !isLocalHost(u.Hostname()) {
				add("warning", s, "cleartext http to %s — tool calls and headers travel unencrypted", u.Host)
				for hk := range s.Headers {
					if strings.EqualFold(hk, "authorization") || strings.Contains(strings.ToLower(hk), "api-key") {
						add("error", s, "header %s sent over cleartext http", hk)
					}
				}
			}
		}
		if s.Disabled {
			add("warning", s, "disabled in config (doctor skips it)")
		}
	}
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].Severity != issues[j].Severity {
			return issues[i].Severity == "error"
		}
		if issues[i].Server != issues[j].Server {
			return issues[i].Server < issues[j].Server
		}
		return issues[i].Message < issues[j].Message
	})
	return issues
}

func isLocalHost(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".local")
}

// --- policy simulation ------------------------------------------------------

// SimDecision is one simulated tool call verdict.
type SimDecision struct {
	Tool    string `json:"tool"`
	Allowed bool   `json:"allowed"`
	Rule    string `json:"rule"`
	Count   int    `json:"count"`
}

// SimReport summarises a policy dry-run over a set of tool calls.
type SimReport struct {
	Decisions []SimDecision `json:"decisions"`
	Allowed   int           `json:"allowed"` // total calls allowed
	Blocked   int           `json:"blocked"` // total calls blocked
}

// SimulatePolicy answers "what would this policy have done?" for a list of
// tool names (duplicates counted), without running a proxy.
func SimulatePolicy(p Policy, tools []string) SimReport {
	counts := map[string]int{}
	for _, t := range tools {
		if t != "" {
			counts[t]++
		}
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Strings(names)
	rep := SimReport{}
	for _, n := range names {
		allowed, rule := p.Allows(n)
		rep.Decisions = append(rep.Decisions, SimDecision{n, allowed, rule, counts[n]})
		if allowed {
			rep.Allowed += counts[n]
		} else {
			rep.Blocked += counts[n]
		}
	}
	return rep
}

// SimulatePolicyOnCapture replays a capture's real tool calls through a
// candidate policy — the safe way to test a stricter policy before enforcing
// it: if it would have blocked yesterday's legitimate work, you find out now.
func SimulatePolicyOnCapture(p Policy, events []Event) SimReport {
	var tools []string
	for _, ev := range events {
		if ev.Tool != "" && ev.Kind == "req" {
			tools = append(tools, ev.Tool)
		}
	}
	return SimulatePolicy(p, tools)
}

// --- latency percentiles ----------------------------------------------------

// Percentile returns the p-th percentile (0-100) of durations in ms using
// nearest-rank. Empty input returns 0.
func Percentile(durations []int64, p float64) int64 {
	if len(durations) == 0 {
		return 0
	}
	sorted := append([]int64(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	rank := int(p / 100 * float64(len(sorted)))
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}
