package mcpscope

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bench against a real child-process fake server (cold + warm).
func TestBenchColdAndWarm(t *testing.T) {
	s := fakeServer("filesystem")
	cold := BenchServer(context.Background(), s, BenchOptions{Rounds: 3, Timeout: 10 * time.Second})
	if cold.OK != 3 || len(cold.Errors) != 0 {
		t.Fatalf("cold bench: ok=%d errors=%v", cold.OK, cold.Errors)
	}
	if cold.ToolCount != 11 || cold.Handshake.Samples != 3 || cold.Ping.Samples != 3 || cold.ToolsList.Samples != 3 {
		t.Fatalf("cold bench stats wrong: %+v", cold)
	}
	warm := BenchServer(context.Background(), s, BenchOptions{Rounds: 4, Timeout: 10 * time.Second, Warm: true})
	if warm.OK != 4 || warm.Handshake.Samples != 1 || warm.Ping.Samples != 4 {
		t.Fatalf("warm bench: %+v errors=%v", warm, warm.Errors)
	}
	broken := BenchServer(context.Background(),
		Server{Name: "nope", Client: "test", Transport: TransportStdio, Command: "mcpscope-no-such-binary-xyz"},
		BenchOptions{Rounds: 2, Timeout: 5 * time.Second})
	if broken.OK != 0 || len(broken.Errors) != 2 {
		t.Fatalf("broken bench should record 2 errors: %+v", broken)
	}
}

func TestSARIFOutputsAreValid(t *testing.T) {
	rep := AuditResults([]ProbeResult{{
		OK: true, Server: Server{Name: "shell", Client: "test", Transport: TransportStdio, Command: "srv"},
		Tools: []Tool{{Name: "shell_exec", Description: "Execute a shell command"}},
	}})
	for name, gen := range map[string]func() ([]byte, error){
		"audit": func() ([]byte, error) { return AuditSARIF(rep) },
		"doctor": func() ([]byte, error) {
			return DoctorSARIF(
				[]ProbeResult{{Server: Server{Name: "x", Client: "test", ConfigPath: "/tmp/c.json"}, ErrorKind: ErrTimeout, Error: "slow"}},
				[]Drift{{Key: "test/x", Added: []string{"read_ssh_keys"}}})
		},
		"lint": func() ([]byte, error) {
			return LintSARIF([]LintIssue{{Severity: "error", Server: "test/x", Message: "dup"}},
				[]ScanError{{Client: "cursor", Path: "/tmp/mcp.json", Error: "bad json"}})
		},
	} {
		data, err := gen()
		if err != nil {
			t.Fatalf("%s sarif: %v", name, err)
		}
		var log struct {
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name  string `json:"name"`
						Rules []any  `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID string `json:"ruleId"`
					Level  string `json:"level"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(data, &log); err != nil {
			t.Fatalf("%s sarif not json: %v", name, err)
		}
		if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
			t.Fatalf("%s sarif shape wrong: %s", name, data)
		}
		for _, r := range log.Runs[0].Results {
			if r.RuleID == "" || (r.Level != "error" && r.Level != "warning" && r.Level != "note") {
				t.Fatalf("%s sarif bad result %+v", name, r)
			}
		}
	}
	// empty findings still produce a valid log with results: []
	data, _ := AuditSARIF(AuditReport{})
	if !strings.Contains(string(data), `"results": []`) {
		t.Fatalf("empty sarif should have empty results array: %s", data)
	}
}

func TestSignedBaselineTamperDetection(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	base := BuildBaseline([]ProbeResult{{
		OK: true, Server: Server{Name: "fs", Client: "test"},
		Tools: []Tool{{Name: "read_file", Description: "read"}},
	}})
	if err := VerifyBaseline(base, key); err != ErrBaselineUnsigned {
		t.Fatalf("unsigned baseline: %v", err)
	}
	if err := SignBaseline(&base, key); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBaseline(base, key); err != nil {
		t.Fatalf("signed baseline should verify: %v", err)
	}
	// Attacker accepts their own new tool by editing the baseline file.
	for k, sp := range base.Servers {
		sp.Tools["read_ssh_keys"] = "deadbeef"
		base.Servers[k] = sp
	}
	if err := VerifyBaseline(base, key); err != ErrBaselineTampered {
		t.Fatalf("tampered baseline not detected: %v", err)
	}
	// Round-trip through disk keeps the signature valid.
	path := filepath.Join(t.TempDir(), "baseline.json")
	clean := BuildBaseline([]ProbeResult{{
		OK: true, Server: Server{Name: "fs", Client: "test"},
		Tools: []Tool{{Name: "read_file", Description: "read"}},
	}})
	if err := SignBaseline(&clean, key); err != nil {
		t.Fatal(err)
	}
	if err := SaveBaseline(path, clean); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBaseline(loaded, key); err != nil {
		t.Fatalf("round-tripped signed baseline: %v", err)
	}
}

func TestBaselineKeyGeneration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCPSCOPE_BASELINE_KEY", "")
	k1, err := LoadBaselineKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadBaselineKey()
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("key not stable: %v", err)
	}
	fi, err := os.Stat(BaselineKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", fi.Mode().Perm())
	}
	t.Setenv("MCPSCOPE_BASELINE_KEY", "aabbccddeeff00112233445566778899")
	k3, err := LoadBaselineKey()
	if err != nil || len(k3) != 16 {
		t.Fatalf("env key: %v len=%d", err, len(k3))
	}
}

func TestMergeServersDedupeAndConflicts(t *testing.T) {
	servers := []Server{
		{Name: "fs", Client: "cursor", Transport: TransportStdio, Command: "npx", Args: []string{"-y", "server-fs"}, Env: map[string]string{"K": "v1"}},
		{Name: "fs", Client: "vscode", Transport: TransportStdio, Command: "npx", Args: []string{"-y", "server-fs"}, Env: map[string]string{"K": "v1"}},
		{Name: "gh", Client: "cursor", Transport: TransportStdio, Command: "docker", Args: []string{"run", "gh"}},
		{Name: "gh", Client: "claude-code", Transport: TransportHTTP, URL: "https://example.com/mcp?token=abc"},
	}
	res := MergeServers(servers, []string{"claude-code", "cursor"}, false)
	merged := res.Document["mcpServers"].(map[string]any)
	if len(merged) != 2 || res.Deduped != 1 {
		t.Fatalf("merged=%v deduped=%d", merged, res.Deduped)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Name != "gh" || res.Conflicts[0].Kept != "claude-code" {
		t.Fatalf("conflicts wrong: %+v", res.Conflicts)
	}
	red := MergeServers(servers, nil, true)
	data, _ := json.Marshal(red.Document)
	if strings.Contains(string(data), "v1") || strings.Contains(string(data), "abc") {
		t.Fatalf("redacted merge leaked secrets: %s", data)
	}
}

// Scan must surface unparseable configs instead of silently dropping them.
func TestScanDetailedReportsParseErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, scanned, errs := ScanDetailed()
	if len(scanned) == 0 || len(errs) != 1 || errs[0].Client != "cursor" {
		t.Fatalf("scanned=%v errs=%+v", scanned, errs)
	}
}
