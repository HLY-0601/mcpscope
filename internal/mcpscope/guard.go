package mcpscope

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// GuardRound is one supervisor巡检: health + drift + audit in one record.
type GuardRound struct {
	At       time.Time     `json:"at"`
	Summary  Summary       `json:"summary"`
	Drifts   []Drift       `json:"drifts,omitempty"`
	Audit    AuditReport   `json:"audit"`
	Results  []ProbeResult `json:"results,omitempty"`
	Alert    bool          `json:"alert"`
	AlertWhy []string      `json:"alertWhy,omitempty"`
}

// GuardOptions configures the supervisor.
type GuardOptions struct {
	Interval    time.Duration // 0 = single round
	HistoryPath string        // NDJSON history, default ~/.mcpscope/guard.ndjson
	ReportPath  string        // HTML health report rewritten each round ("" = skip)
	WebhookURL  string        // optional; POSTed the round JSON on alert only
	Doctor      DoctorOptions
	OnRound     func(GuardRound) // progress callback (CLI printing)
}

// DefaultGuardHistoryPath lives next to the capture file.
func DefaultGuardHistoryPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "mcpscope-guard.ndjson"
	}
	return filepath.Join(home, ".mcpscope", "guard.ndjson")
}

// GuardOnce runs one巡检 round against the given servers.
func GuardOnce(ctx context.Context, servers []Server, opt GuardOptions) GuardRound {
	results := Doctor(ctx, servers, opt.Doctor)
	round := GuardRound{At: time.Now(), Summary: Summarize(results), Results: results}
	if base, err := LoadBaseline(""); err == nil {
		round.Drifts = Diff(base, results)
	}
	round.Audit = AuditResults(results)
	if round.Summary.Broken > 0 {
		round.Alert = true
		round.AlertWhy = append(round.AlertWhy, fmt.Sprintf("%d server(s) broken", round.Summary.Broken))
	}
	if AnyDrift(round.Drifts) {
		round.Alert = true
		round.AlertWhy = append(round.AlertWhy, fmt.Sprintf("tool surface drift on %d server(s)", len(round.Drifts)))
	}
	return round
}

// AppendGuardHistory records the round (without full probe payloads).
func AppendGuardHistory(path string, round GuardRound) error {
	if path == "" {
		path = DefaultGuardHistoryPath()
	}
	slim := round
	slim.Results = nil
	data, err := json.Marshal(slim)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(data, '\n'))
	return err
}

// ReadGuardHistory loads past rounds for trend display.
func ReadGuardHistory(path string, limit int) ([]GuardRound, error) {
	if path == "" {
		path = DefaultGuardHistoryPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []GuardRound
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r GuardRound
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// WriteGuardReport renders a self-contained HTML health report for a round,
// including a small history trend when past rounds are supplied.
func WriteGuardReport(path string, round GuardRound, history []GuardRound) (string, error) {
	var rows strings.Builder
	for _, r := range round.Results {
		status, cls := "ok", "ok"
		if !r.OK {
			status, cls = HumanError(r), "bad"
		}
		fmt.Fprintf(&rows, `<tr><td>%s</td><td>%s</td><td class="%s">%s</td><td>%d</td><td>%dms</td></tr>`,
			html.EscapeString(r.Server.Client), html.EscapeString(r.Server.Name),
			cls, html.EscapeString(status), r.ToolCount, r.TotalMs)
	}
	var trend strings.Builder
	for _, h := range history {
		fmt.Fprintf(&trend, `<tr><td>%s</td><td>%d/%d healthy</td><td>%d tools</td><td>audit %s (%d)</td><td>%s</td></tr>`,
			h.At.Format("01-02 15:04"), h.Summary.Healthy, h.Summary.Total, h.Summary.Tools,
			h.Audit.Grade, h.Audit.Score, map[bool]string{true: "⚠ " + strings.Join(h.AlertWhy, "; "), false: "—"}[h.Alert])
	}
	alert := `<p class="ok">All healthy, no drift.</p>`
	if round.Alert {
		alert = fmt.Sprintf(`<p class="bad">⚠ %s</p>`, html.EscapeString(strings.Join(round.AlertWhy, "; ")))
	}
	page := fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcpscope guard</title><style>
body{font:15px/1.55 -apple-system,system-ui,sans-serif;background:#0b0e14;color:#d6deeb;margin:0;padding:40px}
h1{font-size:22px}h2{font-size:16px;color:#82aaff;margin-top:32px}
table{border-collapse:collapse;font-size:14px}td,th{padding:5px 14px 5px 0;text-align:left}
.ok{color:#7fdb8a}.bad{color:#ff7a93}.meta{color:#697098}
</style></head><body>
<h1>mcpscope guard · MCP fleet health</h1>
<p class="meta">%s · %d healthy · %d broken · %d tools · p50 %dms · audit %s (%d/100)</p>
%s
<table><tr><th>client</th><th>server</th><th>status</th><th>tools</th><th>latency</th></tr>%s</table>
<h2>history</h2>
<table>%s</table>
</body></html>`, round.At.Format(time.RFC3339), round.Summary.Healthy, round.Summary.Broken,
		round.Summary.Tools, round.Summary.P50Ms, round.Audit.Grade, round.Audit.Score,
		alert, rows.String(), trend.String())
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return path, os.WriteFile(path, []byte(page), 0o644)
}

// PostGuardWebhook sends the round JSON to a user-supplied webhook (opt-in;
// mcpscope itself never phones home).
func PostGuardWebhook(ctx context.Context, url string, round GuardRound) error {
	slim := round
	slim.Results = nil
	data, err := json.Marshal(slim)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}

// RunGuard loops巡检 rounds until ctx is cancelled (Interval 0 = once).
// It returns the last round so the CLI can map it to an exit code.
func RunGuard(ctx context.Context, servers []Server, opt GuardOptions) (GuardRound, error) {
	var last GuardRound
	for {
		round := GuardOnce(ctx, servers, opt)
		last = round
		_ = AppendGuardHistory(opt.HistoryPath, round)
		if opt.ReportPath != "" {
			history, _ := ReadGuardHistory(opt.HistoryPath, 50)
			_, _ = WriteGuardReport(opt.ReportPath, round, history)
		}
		if round.Alert && opt.WebhookURL != "" {
			_ = PostGuardWebhook(ctx, opt.WebhookURL, round)
		}
		if opt.OnRound != nil {
			opt.OnRound(round)
		}
		if opt.Interval <= 0 {
			return last, nil
		}
		select {
		case <-ctx.Done():
			return last, nil
		case <-time.After(opt.Interval):
		}
	}
}
