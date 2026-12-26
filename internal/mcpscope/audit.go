package mcpscope

import (
	"regexp"
	"sort"
	"strings"
)

// Finding is one risk observation about a server or one of its tools.
type Finding struct {
	Server   string `json:"server"`
	Client   string `json:"client"`
	Tool     string `json:"tool,omitempty"`
	Severity string `json:"severity"` // high | medium | low
	Rule     string `json:"rule"`
	Evidence string `json:"evidence"`
}

// AuditReport grades every probed server A–F by tool-surface risk.
type AuditReport struct {
	Servers  []ServerAudit `json:"servers"`
	Findings []Finding     `json:"findings"`
	Score    int           `json:"score"` // 0–100 across the fleet
	Grade    string        `json:"grade"`
}

// ServerAudit is the per-server slice of an AuditReport.
type ServerAudit struct {
	Key      string `json:"key"`
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Findings int    `json:"findings"`
	High     int    `json:"high"`
}

type auditRule struct {
	id       string
	severity string
	points   int
	re       *regexp.Regexp
}

var toolRules = []auditRule{
	{"shell-exec", "high", 25, regexp.MustCompile(`(?i)\b(shell|exec|command|terminal|bash|powershell|run[_ ]?code|eval)\b`)},
	{"secrets-access", "high", 25, regexp.MustCompile(`(?i)(ssh|private[_ ]?key|credential|secret|password|api[_ ]?key|access[_ ]?token|\.env\b|keychain)`)},
	{"destructive", "high", 20, regexp.MustCompile(`(?i)\b(delete|remove|drop|truncate|destroy|wipe|purge|format)\b`)},
	{"fs-write", "medium", 10, regexp.MustCompile(`(?i)\b(write|create|edit|modify|rename|move|upload)[_ ]?(file|dir|path)?\b`)},
	{"network-egress", "medium", 10, regexp.MustCompile(`(?i)\b(http|fetch|request|curl|download|webhook|send[_ ]?(email|message|request))\b`)},
	{"payment", "high", 20, regexp.MustCompile(`(?i)\b(pay|payment|transfer|charge|refund|purchase|checkout)\b`)},
	{"browser-control", "medium", 8, regexp.MustCompile(`(?i)\b(browser|click|navigate|screenshot|cookie)\b`)},
	{"db-write", "medium", 10, regexp.MustCompile(`(?i)\b(sql|query|insert|update|upsert)\b`)},
}

var (
	reSecretEnv  = regexp.MustCompile(`(?i)(key|token|secret|password|credential)`)
	reCurlPipeSh = regexp.MustCompile(`(?i)(curl|wget)[^|]*\|\s*(sh|bash)`)
)

func gradeOf(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

// AuditResults scans probe results (tool surface) plus server configs
// (launch line, env names, URL scheme) for risky capabilities. It is a
// heuristic heads-up, not a verdict: a filesystem server *should* write.
func AuditResults(results []ProbeResult) AuditReport {
	rep := AuditReport{Score: 100}
	for _, r := range results {
		sa := ServerAudit{Key: r.Server.Key(), Score: 100}
		add := func(tool, sev, rule, evidence string, points int) {
			rep.Findings = append(rep.Findings, Finding{
				Server: r.Server.Name, Client: r.Server.Client, Tool: tool,
				Severity: sev, Rule: rule, Evidence: evidence,
			})
			sa.Score -= points
			sa.Findings++
			if sev == "high" {
				sa.High++
			}
		}
		// Config-level checks.
		launch := r.Server.Display()
		if reCurlPipeSh.MatchString(launch) {
			add("", "high", "curl-pipe-shell", launch, 30)
		} else if r.Server.Transport == TransportStdio && unpinnedPackage(r.Server) != "" {
			add("", "low", "unpinned-package", launch, 4)
		}
		if r.Server.Transport != TransportStdio && strings.HasPrefix(strings.ToLower(r.Server.URL), "http://") &&
			!strings.Contains(r.Server.URL, "localhost") && !strings.Contains(r.Server.URL, "127.0.0.1") {
			add("", "medium", "plaintext-http", r.Server.URL, 10)
		}
		for name := range r.Server.Env {
			if reSecretEnv.MatchString(name) {
				add("", "low", "secret-in-config-env", name+" (value not shown)", 3)
			}
		}
		// Tool-surface checks: name + description, evidence is the match.
		for _, t := range r.Tools {
			hay := t.Name + " " + t.Description
			for _, rule := range toolRules {
				if m := rule.re.FindString(hay); m != "" {
					add(t.Name, rule.severity, rule.id, m, rule.points)
				}
			}
		}
		if sa.Score < 0 {
			sa.Score = 0
		}
		sa.Grade = gradeOf(sa.Score)
		rep.Servers = append(rep.Servers, sa)
	}
	if len(rep.Servers) > 0 {
		total := 0
		for _, s := range rep.Servers {
			total += s.Score
		}
		rep.Score = total / len(rep.Servers)
	}
	rep.Grade = gradeOf(rep.Score)
	sevRank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if sevRank[rep.Findings[i].Severity] != sevRank[rep.Findings[j].Severity] {
			return sevRank[rep.Findings[i].Severity] < sevRank[rep.Findings[j].Severity]
		}
		return rep.Findings[i].Server < rep.Findings[j].Server
	})
	return rep
}

// HasSeverityAtLeast reports whether any finding meets the threshold.
func (r AuditReport) HasSeverityAtLeast(level string) bool {
	rank := map[string]int{"low": 0, "medium": 1, "high": 2}
	threshold, ok := rank[level]
	if !ok {
		return false
	}
	for _, f := range r.Findings {
		if rank[f.Severity] >= threshold {
			return true
		}
	}
	return false
}

// unpinnedPackage returns the package name when a stdio server is launched
// through a fetch-and-run tool (npx/uvx/bunx/pipx) without a version pin —
// the server can change under you on any restart. Scoped names
// (@scope/pkg) need a second @ for the version; uvx pins with ==.
func unpinnedPackage(s Server) string {
	cmd := s.Command
	if i := strings.LastIndexAny(cmd, "/\\"); i >= 0 {
		cmd = cmd[i+1:]
	}
	switch strings.ToLower(cmd) {
	case "npx", "uvx", "bunx", "pipx":
	default:
		return ""
	}
	for _, a := range s.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		pkg := a
		if strings.Contains(pkg, "==") {
			return "" // uvx/pipx pin
		}
		// version pin: name@1.2.3 or @scope/name@1.2.3 (but not @latest)
		if i := strings.LastIndex(pkg, "@"); i > 0 {
			if v := pkg[i+1:]; v != "" && v != "latest" {
				return ""
			}
		}
		return pkg
	}
	return ""
}
