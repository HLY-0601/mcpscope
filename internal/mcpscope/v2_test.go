package mcpscope

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditFlagsRiskyTools(t *testing.T) {
	results := []ProbeResult{{
		Server: Server{Name: "fs", Client: "cursor", Transport: TransportStdio, Command: "npx", Args: []string{"-y", "server-fs"}},
		OK:     true,
		Tools: []Tool{
			{Name: "read_file", Description: "read a file"},
			{Name: "shell_exec", Description: "run a shell command"},
			{Name: "delete_file", Description: "delete a file"},
		},
	}}
	rep := AuditResults(results)
	if !rep.HasSeverityAtLeast("high") {
		t.Fatalf("expected high findings, got %+v", rep.Findings)
	}
	rules := map[string]bool{}
	for _, f := range rep.Findings {
		rules[f.Rule] = true
		if strings.Contains(f.Evidence, "SECRET") {
			t.Fatal("evidence leaked a secret value")
		}
	}
	for _, want := range []string{"shell-exec", "destructive", "unpinned-package"} {
		if !rules[want] {
			t.Errorf("missing rule %s in %v", want, rules)
		}
	}
	if rep.Servers[0].Grade == "A" {
		t.Error("risky server graded A")
	}
}

func TestValidatePolicyShadowedAndBad(t *testing.T) {
	p := Policy{Default: "maybe", Rules: []PolicyRule{
		{Tool: "http_*", Action: "deny"},
		{Tool: "http_get", Action: "allow"}, // shadowed
		{Tool: "http_*", Action: "deny"},    // duplicate
		{Tool: "x", Action: "explode"},      // bad action
	}}
	issues := ValidatePolicy(p)
	if len(issues) < 4 {
		t.Fatalf("want >=4 issues, got %+v", issues)
	}
	joined := ""
	for _, i := range issues {
		joined += i.Message + "\n"
	}
	for _, want := range []string{"shadowed", "duplicate", "not allow|deny"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if got := ExplainDecision(Policy{Default: "deny", Rules: []PolicyRule{{"read_*", "allow"}}}, "shell_exec"); !strings.HasPrefix(got, "DENY") {
		t.Errorf("explain: %s", got)
	}
}

func TestSuggestPolicyFromCapture(t *testing.T) {
	events := []Event{
		{Kind: "req", Tool: "read_file"},
		{Kind: "req", Tool: "search"},
		{Kind: "req", Tool: "read_file"},
		{Kind: "blocked", Tool: "shell_exec", Blocked: true},
	}
	p := SuggestPolicy(events)
	if p.Default != "deny" || len(p.Rules) != 2 {
		t.Fatalf("suggest: %+v", p)
	}
	if ok, _ := p.Allows("shell_exec"); ok {
		t.Error("blocked tool allowlisted")
	}
}

func TestDiffBaselinesAndHTML(t *testing.T) {
	old := Baseline{Servers: map[string]ServerPrint{
		"cursor/fs":  {Server: "fs", Client: "cursor", Tools: map[string]string{"read": "a", "write": "b", "gone": "c"}},
		"cursor/old": {Server: "old", Client: "cursor", Tools: map[string]string{"x": "1"}},
	}}
	newB := Baseline{Servers: map[string]ServerPrint{
		"cursor/fs":  {Server: "fs", Client: "cursor", Tools: map[string]string{"read": "a", "write": "CHANGED", "shell_exec": "d"}},
		"cursor/new": {Server: "new", Client: "cursor", Tools: map[string]string{"y": "2"}},
	}}
	drifts := DiffBaselines(old, newB)
	if len(drifts) != 3 {
		t.Fatalf("want 3 drifts, got %+v", drifts)
	}
	text := RenderDiffText(drifts, "old.json", "new.json")
	for _, want := range []string{"+ shell_exec", "- gone", "~ write", "new server"} {
		if !strings.Contains(text, want) {
			t.Errorf("diff text missing %q:\n%s", want, text)
		}
	}
	out := filepath.Join(t.TempDir(), "diff.html")
	if _, err := WriteDiffHTML(out, drifts, "old", "new"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "shell_exec") || strings.Contains(string(data), "http://") && strings.Contains(string(data), "src=") {
		t.Error("html diff not self-contained or missing tool")
	}
	if got := DiffBaselines(old, old); len(got) != 0 {
		t.Errorf("identical baselines drifted: %+v", got)
	}
}

func TestGuardRoundHistoryAndReport(t *testing.T) {
	dir := t.TempDir()
	history := filepath.Join(dir, "guard.ndjson")
	report := filepath.Join(dir, "guard.html")
	// No servers: round still records, no alert.
	round, err := RunGuard(context.Background(), nil, GuardOptions{
		HistoryPath: history, ReportPath: report, Doctor: DefaultDoctorOptions(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if round.Alert {
		t.Errorf("empty fleet alerted: %v", round.AlertWhy)
	}
	hist, err := ReadGuardHistory(history, 10)
	if err != nil || len(hist) != 1 {
		t.Fatalf("history: %v %d", err, len(hist))
	}
	data, err := os.ReadFile(report)
	if err != nil || !strings.Contains(string(data), "mcpscope guard") {
		t.Fatalf("report: %v", err)
	}
}

func TestGuardWebhookOnAlert(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	round := GuardRound{At: time.Now(), Alert: true, AlertWhy: []string{"1 server(s) broken"}}
	if err := PostGuardWebhook(context.Background(), srv.URL, round); err != nil {
		t.Fatal(err)
	}
	var decoded GuardRound
	if json.Unmarshal(got, &decoded) != nil || !decoded.Alert {
		t.Fatalf("webhook payload: %s", got)
	}
}

func TestPrometheusMetrics(t *testing.T) {
	out := PrometheusMetrics([]ToolStat{{Tool: "read_file", Calls: 4, Errors: 1, Blocked: 2, TotalMs: 200, MaxMs: 90}})
	for _, want := range []string{
		`mcpscope_tool_calls_total{tool="read_file"} 4`,
		`mcpscope_tool_blocked_total{tool="read_file"} 2`,
		`mcpscope_tool_latency_ms_avg{tool="read_file"} 50`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHTTPProxyBlocksDeniedTool(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	rec, err := NewRecorder(filepath.Join(t.TempDir(), "cap.ndjson"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	handler := HTTPProxyHandler(HTTPProxyOptions{
		Server: Server{Name: "remote", Transport: TransportHTTP, URL: upstream.URL},
		Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_*", Action: "deny"}}},
	}, rec)
	proxy := httptest.NewServer(handler)
	defer proxy.Close()

	// Denied: answered locally, upstream untouched.
	resp, err := http.Post(proxy.URL, "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if upstreamHits != 0 {
		t.Fatal("blocked call reached upstream")
	}
	if !strings.Contains(string(body), "blocked by policy") || !strings.Contains(string(body), `"id":7`) {
		t.Fatalf("blocked reply: %s", body)
	}
	// Allowed: forwarded.
	resp, err = http.Post(proxy.URL, "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if upstreamHits != 1 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("allowed call: hits=%d body=%s", upstreamHits, body)
	}
}
