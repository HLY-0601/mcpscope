package mcpscope

import (
	"fmt"
	"sort"
	"strings"
)

// PrometheusMetrics renders capture statistics in Prometheus text exposition
// format, so a scrape job (or a textfile collector) can graph tool usage
// without mcpscope running a server.
func PrometheusMetrics(stats []ToolStat) string {
	sorted := append([]ToolStat(nil), stats...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Tool < sorted[j].Tool })
	var b strings.Builder
	b.WriteString("# HELP mcpscope_tool_calls_total Tool calls observed in capture.\n")
	b.WriteString("# TYPE mcpscope_tool_calls_total counter\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_calls_total{tool=\"%s\"} %d\n", promLabel(s.Tool), s.Calls)
	}
	b.WriteString("# HELP mcpscope_tool_errors_total Tool calls that returned an error.\n")
	b.WriteString("# TYPE mcpscope_tool_errors_total counter\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_errors_total{tool=\"%s\"} %d\n", promLabel(s.Tool), s.Errors)
	}
	b.WriteString("# HELP mcpscope_tool_blocked_total Tool calls blocked by policy.\n")
	b.WriteString("# TYPE mcpscope_tool_blocked_total counter\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_blocked_total{tool=\"%s\"} %d\n", promLabel(s.Tool), s.Blocked)
	}
	b.WriteString("# HELP mcpscope_tool_latency_ms_max Slowest observed call per tool.\n")
	b.WriteString("# TYPE mcpscope_tool_latency_ms_max gauge\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_latency_ms_max{tool=\"%s\"} %d\n", promLabel(s.Tool), s.MaxMs)
	}
	b.WriteString("# HELP mcpscope_tool_latency_ms_avg Mean observed call latency per tool.\n")
	b.WriteString("# TYPE mcpscope_tool_latency_ms_avg gauge\n")
	for _, s := range sorted {
		avg := int64(0)
		if s.Calls > 0 {
			avg = s.TotalMs / int64(s.Calls)
		}
		fmt.Fprintf(&b, "mcpscope_tool_latency_ms_avg{tool=\"%s\"} %d\n", promLabel(s.Tool), avg)
	}
	b.WriteString("# HELP mcpscope_tool_latency_ms_p50 Median observed call latency per tool.\n")
	b.WriteString("# TYPE mcpscope_tool_latency_ms_p50 gauge\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_latency_ms_p50{tool=\"%s\"} %d\n", promLabel(s.Tool), s.P50Ms)
	}
	b.WriteString("# HELP mcpscope_tool_latency_ms_p95 p95 observed call latency per tool.\n")
	b.WriteString("# TYPE mcpscope_tool_latency_ms_p95 gauge\n")
	for _, s := range sorted {
		fmt.Fprintf(&b, "mcpscope_tool_latency_ms_p95{tool=\"%s\"} %d\n", promLabel(s.Tool), s.P95Ms)
	}
	return b.String()
}

// HealthMetrics renders a doctor summary as Prometheus gauges (for guard
// rounds scraped via node_exporter textfile collector).
func HealthMetrics(sum Summary, audit AuditReport) string {
	return fmt.Sprintf(`# HELP mcpscope_servers_healthy Servers passing handshake.
# TYPE mcpscope_servers_healthy gauge
mcpscope_servers_healthy %d
# HELP mcpscope_servers_broken Servers failing handshake.
# TYPE mcpscope_servers_broken gauge
mcpscope_servers_broken %d
# HELP mcpscope_tools_total Tools advertised by healthy servers.
# TYPE mcpscope_tools_total gauge
mcpscope_tools_total %d
# HELP mcpscope_probe_p50_ms Median probe latency.
# TYPE mcpscope_probe_p50_ms gauge
mcpscope_probe_p50_ms %d
# HELP mcpscope_audit_score Fleet tool-surface risk score, 0-100.
# TYPE mcpscope_audit_score gauge
mcpscope_audit_score %d
`, sum.Healthy, sum.Broken, sum.Tools, sum.P50Ms, audit.Score)
}

// promLabel escapes a label value per Prometheus exposition rules; a tool
// name containing a quote or newline must not corrupt the whole scrape.
func promLabel(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(v)
}
