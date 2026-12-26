package mcpscope

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Bug: MarshalJSON redacted env/headers but args and URL leaked secrets
// (--api-key=..., ?token=..., userinfo passwords) into scan/doctor --json,
// baselines and audit evidence.
func TestServerJSONRedactsArgsAndURLSecrets(t *testing.T) {
	s := Server{
		Name: "x", Client: "test", Transport: TransportStdio, Command: "srv",
		Args: []string{"--api-key=sk-live-123", "--token", "tok-456", "--port", "8080", "API_SECRET=shh"},
		Env:  map[string]string{"FOO": "bar"},
	}
	data, _ := json.Marshal(s)
	for _, leak := range []string{"sk-live-123", "tok-456", "shh"} {
		if strings.Contains(string(data), leak) {
			t.Errorf("secret %q leaked in JSON: %s", leak, data)
		}
	}
	if !strings.Contains(string(data), "8080") {
		t.Errorf("non-secret arg redacted: %s", data)
	}
	u := Server{Name: "y", Client: "test", Transport: TransportHTTP,
		URL: "https://user:p4ss@example.com/mcp?api_key=abc123&region=eu"}
	data, _ = json.Marshal(u)
	for _, leak := range []string{"p4ss", "abc123"} {
		if strings.Contains(string(data), leak) {
			t.Errorf("url secret %q leaked: %s", leak, data)
		}
	}
	if strings.Contains(s.Display(), "sk-live-123") {
		t.Errorf("Display leaked secret: %s", s.Display())
	}
}

// Bug: a server that is present but broken was reported as "gone" (drift),
// because Diff only marked healthy results as seen.
func TestDiffBrokenServerIsNotGone(t *testing.T) {
	base := Baseline{Servers: map[string]ServerPrint{
		"test/fs": {Server: "fs", Client: "test", Tools: map[string]string{"read_file": "h"}},
	}}
	results := []ProbeResult{{Server: Server{Name: "fs", Client: "test"}, OK: false, ErrorKind: ErrTimeout}}
	for _, d := range Diff(base, results) {
		if d.IsGone {
			t.Fatalf("broken-but-present server reported gone: %+v", d)
		}
	}
}

// Bug: health watch counted disabled servers as broken.
func TestHealthWatchDisabledIsNotBroken(t *testing.T) {
	servers := []Server{{Name: "off", Client: "test", Disabled: true}}
	probe := func(ctx context.Context, s []Server) []ProbeResult {
		return []ProbeResult{{Server: s[0], OK: false, ErrorKind: ErrDisabled}}
	}
	tr := RunHealthWatch(context.Background(), servers, HealthOptions{Probe: probe})
	for _, x := range tr {
		if x.To == "broken" {
			t.Fatalf("disabled server transitioned to broken: %+v", x)
		}
	}
}

// Bug: stdio client dropped JSON-RPC batch responses, hanging the call.
func TestStdioBatchResponseDispatch(t *testing.T) {
	// Fake server flavor is not batch-speaking; exercise readLoop directly
	// via a pipe-backed conn.
	c := &stdioConn{pending: map[string]chan rpcMessage{}, readDone: make(chan struct{}), done: make(chan struct{})}
	ch := make(chan rpcMessage, 1)
	c.pending["7"] = ch
	frame := []byte(`[{"jsonrpc":"2.0","method":"notifications/progress","params":{}},{"jsonrpc":"2.0","id":7,"result":{"ok":true}}]`)
	c.dispatchFrame(frame)
	select {
	case msg := <-ch:
		if string(msg.Result) != `{"ok":true}` {
			t.Fatalf("wrong result %s", msg.Result)
		}
	case <-time.After(time.Second):
		t.Fatal("batch response never dispatched")
	}
}

// Bug: proxy replied to a blocked notification (no id) — JSON-RPC forbids
// responding to notifications.
func TestProxyBlockedNotificationGetsNoReply(t *testing.T) {
	rec, err := NewRecorder(filepath.Join(t.TempDir(), "cap.ndjson"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	var out bytes.Buffer
	p := &Proxy{opts: ProxyOptions{
		Server: Server{Name: "s"}, Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_exec", Action: "deny"}}},
		Out: &out, Err: &bytes.Buffer{}, Quiet: true,
	}, rec: rec, pending: map[string]int64{}, tools: map[string]string{}}
	blocked := p.inspectClientFrame([]byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"shell_exec","arguments":{}}}`))
	if !blocked {
		t.Fatal("notification tools/call should still be blocked")
	}
	if out.Len() != 0 {
		t.Fatalf("replied to a notification: %s", out.String())
	}
}

// Bug: CSV export allowed spreadsheet formula injection via tool/note cells.
func TestExportCSVNeutralizesFormulas(t *testing.T) {
	var buf bytes.Buffer
	ev := []Event{{TS: 1, Dir: "c2s", Kind: "req", Tool: "=cmd|' /C calc'!A0", Note: "@SUM(1+1)"}}
	if err := ExportCSV(&buf, ev); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), ",=cmd") || strings.Contains(buf.String(), ",@SUM") {
		t.Fatalf("formula cell not neutralized:\n%s", buf.String())
	}
}

// Bug: restore trusted manifest Source paths — a crafted backup could
// write anywhere the user can.
func TestRestoreRefusesSourceOutsideHome(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	stored := []byte(`{"mcpServers":{}}`)
	if err := os.WriteFile(filepath.Join(dir, "00-x.json"), stored, 0o600); err != nil {
		t.Fatal(err)
	}
	man := BackupManifest{Files: []BackupEntry{{
		Client: "x", Source: "/etc/mcpscope-evil.json", Stored: "00-x.json",
		SHA256: hex.EncodeToString(func() []byte { h := sha256.Sum256(stored); return h[:] }()), Size: int64(len(stored)),
	}}}
	data, _ := json.Marshal(man)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreConfigs(dir, false); err == nil {
		t.Fatal("restore to /etc should be refused")
	}
	if _, err := os.Stat("/etc/mcpscope-evil.json"); err == nil {
		t.Fatal("file was written outside home")
	}
}

// Bug: audit missed unpinned scoped packages (npx -y @scope/pkg contains
// "@" so the old check skipped it) and flagged pinned uvx pkg==1.0.
func TestAuditUnpinnedScopedPackage(t *testing.T) {
	mk := func(args ...string) ProbeResult {
		return ProbeResult{OK: true, Server: Server{Name: "s", Client: "test", Transport: TransportStdio, Command: "npx", Args: args}}
	}
	rep := AuditResults([]ProbeResult{mk("-y", "@scope/server")})
	found := false
	for _, f := range rep.Findings {
		if f.Rule == "unpinned-package" {
			found = true
		}
	}
	if !found {
		t.Fatal("unpinned scoped package not flagged")
	}
	rep = AuditResults([]ProbeResult{mk("-y", "@scope/server@1.2.3")})
	for _, f := range rep.Findings {
		if f.Rule == "unpinned-package" {
			t.Fatal("pinned scoped package flagged")
		}
	}
	uvx := ProbeResult{OK: true, Server: Server{Name: "s", Client: "test", Transport: TransportStdio, Command: "uvx", Args: []string{"pkg==1.0"}}}
	for _, f := range AuditResults([]ProbeResult{uvx}).Findings {
		if f.Rule == "unpinned-package" {
			t.Fatal("uvx pkg==1.0 is pinned, should not flag")
		}
	}
}

// Bug: http client had a fixed 30s timeout overriding doctor --timeout.
func TestHTTPClientTimeoutFollowsContext(t *testing.T) {
	c, err := StartHTTP(context.Background(), Server{URL: "http://127.0.0.1:1/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if c.client.Timeout != 0 {
		t.Fatalf("fixed client timeout %s overrides caller context", c.client.Timeout)
	}
}

// HTTP proxy: blocked notification in a batch must not produce a reply frame.
func TestHTTPProxyBlockedNotificationNoReply(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer up.Close()
	rec, err := NewRecorder(filepath.Join(t.TempDir(), "cap.ndjson"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	h := HTTPProxyHandler(HTTPProxyOptions{
		Server: Server{Name: "s", URL: up.URL},
		Policy: Policy{Default: "allow", Rules: []PolicyRule{{Tool: "shell_exec", Action: "deny"}}},
	}, rec)
	body := `[{"jsonrpc":"2.0","method":"tools/call","params":{"name":"shell_exec"}},{"jsonrpc":"2.0","id":1,"method":"ping"}]`
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if strings.Contains(rw.Body.String(), "blocked") {
		t.Fatalf("blocked notification produced a reply: %s", rw.Body.String())
	}
}
