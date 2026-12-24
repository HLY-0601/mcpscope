package mcpscope

import (
	"bufio"
	"bytes"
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

// Regression: numeric args like 100 used to become "1".
func TestTrimFloatKeepsZeros(t *testing.T) {
	for in, want := range map[float64]string{100: "100", 1000: "1000", 1.50: "1.5", 0: "0", 42: "42"} {
		if got := trimFloat(in); got != want {
			t.Errorf("trimFloat(%v) = %q, want %q", in, got, want)
		}
	}
}

// scan/doctor --json must not leak env/header secrets.
func TestServerJSONRedactsSecrets(t *testing.T) {
	s := Server{Name: "x", Client: "c", Transport: TransportHTTP, URL: "https://e.com",
		Env:     map[string]string{"API_KEY": "sk-secret-value"},
		Headers: map[string]string{"Authorization": "Bearer secret-token"}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "sk-secret-value") || strings.Contains(string(data), "secret-token") {
		t.Fatalf("secret leaked in JSON: %s", data)
	}
	if !strings.Contains(string(data), "API_KEY") {
		t.Errorf("env key should stay visible: %s", data)
	}
}

// JSONC configs (VS Code / Zed): comments + trailing commas.
func TestParseJSONCConfig(t *testing.T) {
	cfg := `{
  // my servers
  "mcpServers": {
    "fs": {"command": "npx", "args": ["-y", "srv",],},
    /* block */ "remote": {"url": "https://example.com/mcp",},
  },
}`
	target := configTarget{Client: "vscode", Label: "VS Code", Keys: []string{"mcpServers"}}
	got, err := parseConfigFile(target, "/tmp/x.json", []byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 servers, got %d (%+v)", len(got), got)
	}
}

// Env expansion + cwd + array entries + Zed nested command.
func TestNormalizeExpandsEnvAndCwd(t *testing.T) {
	t.Setenv("MCPSCOPE_TEST_TOKEN", "tok123")
	target := configTarget{Client: "cursor", Keys: []string{"mcpServers"}}
	cfg := `{"mcpServers":{"a":{"command":"srv","args":["--key","${env:MCPSCOPE_TEST_TOKEN}"],"cwd":"/tmp/work","env":{"T":"$MCPSCOPE_TEST_TOKEN"}}}}`
	got, err := parseConfigFile(target, "/tmp/x.json", []byte(cfg))
	if err != nil || len(got) != 1 {
		t.Fatalf("parse: %v %+v", err, got)
	}
	if got[0].Args[1] != "tok123" || got[0].Env["T"] != "tok123" || got[0].Cwd != "/tmp/work" {
		t.Errorf("expansion/cwd wrong: %+v", got[0])
	}

	zed := `{"context_servers":{"z":{"source":"custom","command":{"path":"/bin/srv","args":["--x"],"env":{"A":"1"}}}}}`
	got, err = parseConfigFile(configTarget{Client: "zed", Keys: []string{"context_servers"}}, "/tmp/z.json", []byte(zed))
	if err != nil || len(got) != 1 || got[0].Command != "/bin/srv" || got[0].Env["A"] != "1" {
		t.Errorf("zed nested command: %v %+v", err, got)
	}

	arr := `{"mcpServers":[{"name":"one","command":"srv"}]}`
	got, err = parseConfigFile(target, "/tmp/a.json", []byte(arr))
	if err != nil || len(got) != 1 || got[0].Name != "one" {
		t.Errorf("array entries: %v %+v", err, got)
	}
}

// Claude Code per-project servers.
func TestParseClaudeProjects(t *testing.T) {
	cfg := `{"mcpServers":{},"projects":{"/home/u/proj":{"mcpServers":{"p":{"command":"srv"}}}}}`
	got, err := parseConfigFile(configTarget{Client: "claude-code", Keys: []string{"mcpServers"}}, "/tmp/c.json", []byte(cfg))
	if err != nil || len(got) != 1 || got[0].Cwd != "/home/u/proj" {
		t.Errorf("projects: %v %+v", err, got)
	}
}

// Codex TOML config.
func TestParseCodexTOML(t *testing.T) {
	cfg := `
model = "gpt-x"
[mcp_servers.fs]
command = "npx"
args = ["-y", "server-fs", "/tmp"]
[mcp_servers.fs.env]
TOKEN = "abc"
[mcp_servers.remote]
url = "https://example.com/mcp"
enabled = false
[mcp_servers.remote.http_headers]
Authorization = "Bearer x"
`
	got, err := parseCodexTOML(configTarget{Client: "codex"}, "/tmp/config.toml", []byte(cfg))
	if err != nil || len(got) != 2 {
		t.Fatalf("toml: %v %+v", err, got)
	}
	byName := map[string]Server{}
	for _, s := range got {
		byName[s.Name] = s
	}
	if byName["fs"].Command != "npx" || len(byName["fs"].Args) != 3 || byName["fs"].Env["TOKEN"] != "abc" {
		t.Errorf("fs wrong: %+v", byName["fs"])
	}
	if byName["remote"].Transport != TransportHTTP || !byName["remote"].Disabled ||
		byName["remote"].Headers["Authorization"] != "Bearer x" {
		t.Errorf("remote wrong: %+v", byName["remote"])
	}
}

// A denied tool inside a JSON-RPC batch must not reach the server.
func TestProxyBlocksBatchFrame(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")
	scriptPath := filepath.Join(dir, "srv.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\ncat >> "+logPath+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	done := make(chan error, 1)
	go func() {
		done <- RunProxy(context.Background(), ProxyOptions{
			Server:      Server{Name: "srv", Client: "test", Transport: TransportStdio, Command: scriptPath},
			Policy:      Policy{Default: "allow", Rules: []PolicyRule{{Tool: "rm_rf", Action: "deny"}}},
			CapturePath: filepath.Join(dir, "cap.ndjson"),
			Quiet:       true, In: inR, Out: outW, Err: io.Discard,
		})
	}()
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"safe","arguments":{}}}]` + "\n"
	_, _ = inW.Write([]byte(batch))
	time.Sleep(400 * time.Millisecond)
	_ = inW.Close()
	<-done
	data, _ := os.ReadFile(logPath)
	if strings.Contains(string(data), "rm_rf") {
		t.Errorf("batch smuggled denied tool to server: %s", data)
	}
	if !strings.Contains(string(data), "safe") {
		t.Errorf("allowed batch entry not forwarded: %s", data)
	}
}

// Policy: empty pattern matches nothing; wildcard deny is case-insensitive;
// LoadPolicy rejects invalid files instead of silently misbehaving.
func TestPolicyHardening(t *testing.T) {
	if matchTool("", "anything") {
		t.Error("empty pattern matched")
	}
	p := Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_*", Action: "deny"}}}
	if ok, _ := p.Allows("Shell_Exec"); ok {
		t.Error("wildcard deny evaded by case change")
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"default":"maybe","rules":[]}`), 0o644)
	if _, err := LoadPolicy(bad); err == nil {
		t.Error("invalid default accepted")
	}
	_ = os.WriteFile(bad, []byte(`{"default":"allow","rules":[{"tool":"","action":"deny"}]}`), 0o644)
	if _, err := LoadPolicy(bad); err == nil {
		t.Error("empty tool pattern accepted")
	}
}

// Oversized frames are rejected instead of allocating gigabytes.
func TestReadFrameRejectsHugeContentLength(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("Content-Length: 999999999\r\n\r\n{}"))
	if _, _, err := readFrame(r); err == nil {
		t.Fatal("huge content-length accepted")
	}
	r = bufio.NewReader(strings.NewReader(strings.Repeat("x", maxFrameBytes+10) + "\n"))
	if _, _, err := readFrame(r); err == nil {
		t.Fatal("huge line accepted")
	}
}

// HTTP client must match response id, not take the first frame.
func TestHTTPCallMatchesResponseID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"jsonrpc":"2.0","id":99,"result":{"wrong":true}},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":1,"result":{"right":true}}]`))
	}))
	defer srv.Close()
	c, err := StartHTTP(context.Background(), Server{Transport: TransportHTTP, URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.Call(context.Background(), "ping", nil)
	if err != nil || !strings.Contains(string(raw), "right") {
		t.Fatalf("wrong frame: %s %v", raw, err)
	}
}

// tools/list pagination + inputSchema capture (schema drift depends on it).
type pagingCaller struct{ calls int }

func (p *pagingCaller) Call(_ context.Context, method string, params any) (json.RawMessage, error) {
	p.calls++
	m, _ := params.(map[string]any)
	if m["cursor"] == "page2" {
		return json.RawMessage(`{"tools":[{"name":"b","description":"B","inputSchema":{"type":"object"}}]}`), nil
	}
	return json.RawMessage(`{"tools":[{"name":"a","description":"A","inputSchema":{"type":"object","properties":{"x":{"type":"string"}}}}],"nextCursor":"page2"}`), nil
}
func (p *pagingCaller) Notify(context.Context, string, any) error { return nil }
func (p *pagingCaller) Close() error                              { return nil }

func TestListToolsPaginatesAndKeepsSchema(t *testing.T) {
	tools, err := listTools(context.Background(), &pagingCaller{})
	if err != nil || len(tools) != 2 {
		t.Fatalf("tools: %v %+v", err, tools)
	}
	if len(tools[0].InputSchema) == 0 {
		t.Error("inputSchema dropped — schema drift can never fire")
	}
}

// Export filter + CSV/JSON, raw payloads stripped.
func TestExportFilterAndFormats(t *testing.T) {
	now := time.Now()
	events := []Event{
		{TS: now.UnixMilli(), Dir: "c2s", Kind: "req", Method: "tools/call", Tool: "read_file", Raw: json.RawMessage(`{"secret":1}`)},
		{TS: now.UnixMilli(), Dir: "c2s", Kind: "blocked", Method: "tools/call", Tool: "shell_exec", Blocked: true},
		{TS: now.Add(-48 * time.Hour).UnixMilli(), Dir: "s2c", Kind: "res", Tool: "read_file", IsError: true},
	}
	if got := FilterEvents(events, ExportFilter{BlockedOnly: true}); len(got) != 1 || got[0].Tool != "shell_exec" {
		t.Errorf("blocked filter: %+v", got)
	}
	if got := FilterEvents(events, ExportFilter{Since: now.Add(-time.Hour)}); len(got) != 2 {
		t.Errorf("since filter: %d", len(got))
	}
	var buf bytes.Buffer
	if err := ExportCSV(&buf, events); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "shell_exec") || strings.Contains(buf.String(), "secret") {
		t.Errorf("csv wrong: %s", buf.String())
	}
	buf.Reset()
	if err := ExportJSON(&buf, events); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "secret") {
		t.Errorf("json export leaked raw payload: %s", buf.String())
	}
	if _, err := ParseExportTime("2026-12-24"); err != nil {
		t.Error(err)
	}
	if _, err := ParseExportTime("yesterday-ish"); err == nil {
		t.Error("bad time accepted")
	}
}

// Backup/restore round-trip with hash verification and .bak safety copy.
func TestBackupRestoreRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(cfgDir, "mcp.json")
	original := []byte(`{"mcpServers":{"fs":{"command":"npx"}}}`)
	if err := os.WriteFile(cfg, original, 0o644); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(t.TempDir(), "backup")
	man, err := BackupConfigs(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range man.Files {
		if f.Source == cfg {
			found = true
		}
	}
	if !found {
		t.Fatalf("cursor config not backed up: %+v", man.Files)
	}
	// Corrupt the live config, then restore.
	if err := os.WriteFile(cfg, []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreConfigs(backupDir, true)
	if err != nil || len(restored) == 0 {
		t.Fatalf("dry run: %v %v", restored, err)
	}
	if data, _ := os.ReadFile(cfg); strings.Contains(string(data), "npx") {
		t.Error("dry run wrote files")
	}
	if _, err := RestoreConfigs(backupDir, false); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(cfg); string(data) != string(original) {
		t.Errorf("restore mismatch: %s", data)
	}
	if _, err := os.Stat(cfg + ".mcpscope-bak"); err != nil {
		t.Error("safety .bak copy missing")
	}
	// Tampered backup must be refused.
	stored := filepath.Join(backupDir, man.Files[0].Stored)
	_ = os.WriteFile(stored, []byte("tampered"), 0o600)
	if _, err := RestoreConfigs(backupDir, false); err == nil {
		t.Error("tampered backup restored")
	}
}

// Prometheus label escaping.
func TestPrometheusLabelEscaping(t *testing.T) {
	out := PrometheusMetrics([]ToolStat{{Tool: "we\"ird\ntool", Calls: 1}})
	if !strings.Contains(out, `tool="we\"ird\ntool"`) {
		t.Errorf("label not escaped:\n%s", out)
	}
}

// Recorder close is idempotent; record-after-close is a no-op.
func TestRecorderCloseIdempotent(t *testing.T) {
	rec, err := NewRecorder(filepath.Join(t.TempDir(), "cap.ndjson"), false)
	if err != nil {
		t.Fatal(err)
	}
	rec.Record(Event{Kind: "req", Tool: "x"})
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
	rec.Record(Event{Kind: "req", Tool: "y"}) // must not panic
	if rec.Count() != 1 {
		t.Errorf("count = %d, want 1", rec.Count())
	}
}
