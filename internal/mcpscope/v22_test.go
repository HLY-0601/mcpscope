package mcpscope

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Mixed batch over HTTP: blocked frame dropped upstream, its error merged
// into the JSON array reply.
func TestHTTPProxyMixedBatchMergesJSON(t *testing.T) {
	var upstreamBody string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"jsonrpc":"2.0","id":1,"result":{"ok":true}}]`))
	}))
	defer up.Close()
	rec, _ := NewRecorder(t.TempDir()+"/cap.ndjson", false)
	defer rec.Close()
	h := HTTPProxyHandler(HTTPProxyOptions{
		Server: Server{Transport: TransportHTTP, URL: up.URL},
		Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_*", Action: "deny"}}},
	}, rec)
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},
	            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec"}}]`
	req := httptest.NewRequest("POST", "/", strings.NewReader(batch))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if strings.Contains(upstreamBody, "shell_exec") {
		t.Fatalf("blocked tool reached upstream: %s", upstreamBody)
	}
	var replies []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &replies); err != nil || len(replies) != 2 {
		t.Fatalf("want 2 merged replies, got %s (%v)", w.Body, err)
	}
	found := false
	for _, r := range replies {
		if r["id"] == float64(2) && r["error"] != nil {
			found = true
		}
	}
	if !found {
		t.Errorf("blocked error for id 2 missing: %s", w.Body)
	}
}

// Mixed batch with SSE upstream: blocked error appended as data: event.
func TestHTTPProxyMixedBatchMergesSSE(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
	}))
	defer up.Close()
	rec, _ := NewRecorder(t.TempDir()+"/cap.ndjson", false)
	defer rec.Close()
	h := HTTPProxyHandler(HTTPProxyOptions{
		Server: Server{Transport: TransportHTTP, URL: up.URL},
		Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_*", Action: "deny"}}},
	}, rec)
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},
	            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec"}}]`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(batch)))
	body := w.Body.String()
	if !strings.Contains(body, `"id":1`) || !strings.Contains(body, `"id":2`) ||
		!strings.Contains(body, "blocked by policy") {
		t.Fatalf("SSE merge wrong: %q", body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Errorf("content-type = %q", ct)
	}
}

// Mixed batch where upstream answers 202 empty: blocked replies still delivered.
func TestHTTPProxyMixedBatch202(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer up.Close()
	rec, _ := NewRecorder(t.TempDir()+"/cap.ndjson", false)
	defer rec.Close()
	h := HTTPProxyHandler(HTTPProxyOptions{
		Server: Server{Transport: TransportHTTP, URL: up.URL},
		Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_*", Action: "deny"}}},
	}, rec)
	batch := `[{"jsonrpc":"2.0","method":"notifications/initialized"},
	            {"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"shell_exec"}}]`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(batch)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "blocked by policy") {
		t.Fatalf("202 merge wrong: %d %s", w.Code, w.Body)
	}
}

// Full TOML: multiline strings, dotted keys, inline tables, quoted names,
// nested arrays, escapes, comments inside arrays.
func TestParseTOMLFull(t *testing.T) {
	cfg := "# comment\n" +
		"model = \"gpt-x\"\n" +
		"[mcp_servers.\"my server\"]\n" +
		"command = '''C:\\tools\\srv.exe'''\n" +
		"args = [\n  \"-y\", # comment in array\n  \"--msg\",\n  \"\"\"line1\nline2\"\"\",\n  100,\n]\n" +
		"env = { TOKEN = \"abc\", NESTED.KEY = \"v\" }\n" +
		"[mcp_servers.plain]\n" +
		"command = \"npx\"\n" +
		"startup_timeout_sec = 1_000\n"
	got, err := parseCodexTOML(configTarget{Client: "codex"}, "/tmp/config.toml", []byte(cfg))
	if err != nil || len(got) != 2 {
		t.Fatalf("toml: %v %+v", err, got)
	}
	byName := map[string]Server{}
	for _, s := range got {
		byName[s.Name] = s
	}
	ms := byName["my server"]
	if ms.Command != `C:\tools\srv.exe` {
		t.Errorf("literal string wrong: %q", ms.Command)
	}
	if len(ms.Args) != 4 || ms.Args[2] != "line1\nline2" || ms.Args[3] != "100" {
		t.Errorf("args wrong: %q", ms.Args)
	}
	if ms.Env["TOKEN"] != "abc" {
		t.Errorf("inline env wrong: %+v", ms.Env)
	}
	if byName["plain"].Command != "npx" {
		t.Errorf("plain wrong: %+v", byName["plain"])
	}
}

func TestParseTOMLErrors(t *testing.T) {
	for _, bad := range []string{
		"[mcp_servers.x\ncommand = \"npx\"\n",
		"command = \"unterminated\n",
		"args = [\"a\"\n",
		"= 3\n",
	} {
		if _, err := parseTOML([]byte(bad)); err == nil {
			t.Errorf("bad toml accepted: %q", bad)
		}
	}
}

// Health watch reports transitions only, including recovery.
func TestHealthWatchTransitions(t *testing.T) {
	rounds := [][]ProbeResult{
		{{Server: Server{Client: "c", Name: "a"}, OK: true}},
		{{Server: Server{Client: "c", Name: "a"}, OK: false, Error: "boom"}},
		{{Server: Server{Client: "c", Name: "a"}, OK: false, Error: "boom"}},
		{{Server: Server{Client: "c", Name: "a"}, OK: true}},
	}
	i := 0
	trs := RunHealthWatch(context.Background(), nil, HealthOptions{
		Interval: time.Millisecond, MaxRounds: 4,
		Probe: func(ctx context.Context, s []Server) []ProbeResult {
			r := rounds[i]
			i++
			return r
		},
	})
	if len(trs) != 3 {
		t.Fatalf("want 3 transitions, got %+v", trs)
	}
	if trs[0].From != "new" || trs[0].To != "healthy" ||
		trs[1].To != "broken" || trs[2].From != "broken" || trs[2].To != "healthy" {
		t.Errorf("transitions wrong: %+v", trs)
	}
}

func TestLintServers(t *testing.T) {
	servers := []Server{
		{Client: "c", Name: "dup", Command: "definitely-not-a-real-binary-xyz"},
		{Client: "c", Name: "dup", Command: "definitely-not-a-real-binary-xyz"},
		{Client: "c", Name: "empty"},
		{Client: "c", Name: "remote", URL: "http://example.com/mcp",
			Headers: map[string]string{"Authorization": "Bearer x"}},
		{Client: "c", Name: "local", URL: "http://127.0.0.1:8080/mcp"},
		{Client: "c", Name: "badcwd", Command: "ls", Cwd: "/nonexistent-dir-xyz"},
	}
	issues := LintServers(servers)
	joined := ""
	for _, is := range issues {
		joined += is.Severity + " " + is.Server + " " + is.Message + "\n"
	}
	for _, want := range []string{"duplicate", "no command and no url", "cleartext http",
		"sent over cleartext", "not an existing directory", "not found on PATH"} {
		if !strings.Contains(joined, want) {
			t.Errorf("lint missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "c/local") {
		t.Errorf("localhost http should not be flagged:\n%s", joined)
	}
}

func TestSimulatePolicy(t *testing.T) {
	p := Policy{Default: "deny", Rules: []PolicyRule{{Tool: "read_*", Action: "allow"}}}
	rep := SimulatePolicy(p, []string{"read_file", "read_file", "shell_exec"})
	if rep.Allowed != 2 || rep.Blocked != 1 || len(rep.Decisions) != 2 {
		t.Fatalf("sim wrong: %+v", rep)
	}
	events := []Event{
		{Kind: "req", Tool: "read_file"},
		{Kind: "req", Tool: "shell_exec"},
		{Kind: "res", Tool: "shell_exec"},
	}
	rep = SimulatePolicyOnCapture(p, events)
	if rep.Allowed != 1 || rep.Blocked != 1 {
		t.Fatalf("capture sim wrong: %+v", rep)
	}
}

func TestPercentilesInStats(t *testing.T) {
	var events []Event
	for i := 1; i <= 100; i++ {
		events = append(events, Event{Kind: "res", Tool: "t", DurationMs: int64(i)})
	}
	stats := TailStats(events)
	if len(stats) != 1 || stats[0].P50Ms != 51 || stats[0].P95Ms != 96 {
		t.Fatalf("percentiles wrong: %+v", stats)
	}
	if Percentile(nil, 50) != 0 || Percentile([]int64{5}, 95) != 5 {
		t.Error("percentile edge cases wrong")
	}
	m := PrometheusMetrics(stats)
	if !strings.Contains(m, "mcpscope_tool_latency_ms_p95") {
		t.Error("p95 metric missing")
	}
}
