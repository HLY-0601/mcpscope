package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HLY-0601/mcpscope/internal/mcpscope"
)

const version = mcpscope.Version

func main() {
	if len(os.Args) < 2 {
		printHelp()
		return
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "scan":
		cmdScan(args)
	case "doctor", "check":
		cmdDoctor(args)
	case "proxy":
		cmdProxy(args)
	case "baseline":
		cmdBaseline(args)
	case "stats":
		cmdStats(args)
	case "ui":
		cmdUI(args)
	case "report":
		cmdReport(args)
	case "demo":
		cmdDemo(args)
	case "watch":
		cmdWatch(args)
	case "guard":
		cmdGuard(args)
	case "audit":
		cmdAudit(args)
	case "policy":
		cmdPolicy(args)
	case "diff":
		cmdDiff(args)
	case "metrics":
		cmdMetrics(args)
	case "export":
		cmdExport(args)
	case "backup":
		cmdBackup(args)
	case "restore":
		cmdRestore(args)
	case "health":
		cmdHealth(args)
	case "lint":
		cmdLint(args)
	case "bench":
		cmdBench(args)
	case "merge":
		cmdMerge(args)
	case "completions":
		shell := "bash"
		if len(args) > 0 {
			shell = args[0]
		}
		script, err := mcpscope.CompletionScript(shell)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Print(script)
	case "__fake":
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "internal: missing flavor")
			os.Exit(2)
		}
		os.Exit(mcpscope.RunFakeServer(args[0]))
	case "version", "--version", "-v":
		fmt.Printf("mcpscope %s\n", version)
	case "help", "--help", "-h":
		printHelp()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printHelp()
		os.Exit(2)
	}
}

func printHelp() {
	fmt.Print(`mcpscope ` + version + ` — see every MCP server your AI clients are running

USAGE
  mcpscope <command> [flags]

COMMANDS
  scan        list every MCP server configured on this machine
  doctor      launch each server, handshake, and report what works
  proxy       sit between an agent and a server: record and police calls
  baseline    accept the current tool surface; later runs flag any change
  stats       per-tool usage from a capture file
  ui          live dashboard in your browser
  report      write a self-contained HTML report from a capture
  watch       follow a capture file in the terminal
  guard       supervisor: periodic health + drift + audit rounds, history, HTML report
  audit       grade each server's tool-surface risk (shell/secrets/destructive…)
  policy      check|test|simulate|init|suggest — lint and generate policy files
  diff        diff two baselines (or baseline vs live), terminal + HTML
  metrics     Prometheus text metrics from a capture
  export      export a capture as CSV/JSON audit log (filterable)
  backup      back up every client MCP config (with manifest + hashes)
  restore     restore configs from a backup (verifies hashes first)
  health      probe on an interval, print only state changes (break/recover)
  lint        static config check: duplicates, dead commands, cleartext http…
  bench       latency benchmark: cold-start + handshake/ping/tools-list percentiles
  merge       fold every client's servers into one mcpServers document
  completions print shell completion script (bash|zsh|fish)
  demo        try everything with built-in fake servers (no setup)

EXAMPLES
  mcpscope scan
  mcpscope doctor --verbose
  mcpscope doctor --json > health.json
  mcpscope baseline            # accept today's tools
  mcpscope doctor              # warns when a server starts advertising new tools
  mcpscope proxy --name filesystem --deny shell_exec --deny "http_*"
  mcpscope proxy --policy mcpscope.policy.json
  mcpscope bench --rounds 10
  mcpscope audit --sarif audit.sarif
  mcpscope baseline --sign && mcpscope doctor --verify-baseline
  mcpscope ui
  mcpscope demo

EXIT CODES
  0  everything healthy / the proxied process exited cleanly
  1  at least one server failed to start or handshake
  2  usage error

FLAGS
  doctor:
    --json             machine-readable output
    --timeout 20s      per-server timeout
    --concurrency 6    servers probed at once
    --verbose          print the tools each server exposes
    --client NAME      only servers from one client (cursor, vscode, …)
    --no-drift         skip the comparison against your accepted baseline
    --fail-on-drift    exit 3 when the tool surface changed (use in CI)

  proxy:
    --name NAME        proxy a configured server by name
    -- <cmd> [args…]   proxy an arbitrary command instead
    --policy FILE      JSON policy file
    --deny PATTERN     deny a tool (repeatable, trailing * is a wildcard)
    --allow PATTERN    deny everything except these (repeatable)
    --dry-run          report violations but let them through
    --capture FILE     where to write NDJSON events
    --keep-raw         store full JSON payloads in the capture
    --quiet            no banner, no per-block notices
`)
}

func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	_ = fs.Parse(args)

	servers, scanned, scanErrs := mcpscope.ScanDetailed()
	if *asJSON {
		out := map[string]any{"servers": servers, "configsScanned": scanned, "configErrors": scanErrs}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	fmt.Printf("  scanned %d config file(s)\n\n", len(scanned))
	if len(servers) == 0 {
		fmt.Println("  no MCP servers found.")
		fmt.Println("  looked in Claude Desktop, Claude Code, Cursor, VS Code, Windsurf,")
		fmt.Println("  Cline, Continue, Zed and ./.mcp.json")
		return
	}
	byClient := map[string][]mcpscope.Server{}
	var order []string
	for _, s := range servers {
		if _, ok := byClient[s.Client]; !ok {
			order = append(order, s.Client)
		}
		byClient[s.Client] = append(byClient[s.Client], s)
	}
	for _, c := range order {
		fmt.Printf("  %s\n", c)
		for _, s := range byClient[c] {
			state := ""
			if s.Disabled {
				state = " (disabled)"
			}
			fmt.Printf("    %-24s %-6s %s%s\n", s.Name, s.Transport, s.Display(), state)
		}
		fmt.Println()
	}
	for _, e := range scanErrs {
		fmt.Fprintf(os.Stderr, "  ⚠ %s config does not parse: %s (%s)\n", e.Client, e.Path, e.Error)
	}
	fmt.Printf("  %d server(s). next: mcpscope doctor\n", len(servers))
}

func cmdDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	timeout := fs.Duration("timeout", 20*time.Second, "per-server timeout")
	conc := fs.Int("concurrency", 6, "servers probed at once")
	verbose := fs.Bool("verbose", false, "print tools per server")
	client := fs.String("client", "", "only this client")
	includeDisabled := fs.Bool("include-disabled", false, "probe disabled servers too")
	tools := fs.Bool("tools", true, "list tools")
	noDrift := fs.Bool("no-drift", false, "skip baseline comparison")
	failOnDrift := fs.Bool("fail-on-drift", false, "exit 3 when the tool surface changed")
	sarifOut := fs.String("sarif", "", "also write SARIF (GitHub code scanning) to this file")
	verifyBaseline := fs.Bool("verify-baseline", false, "fail (exit 6) if the baseline signature is missing/invalid")
	_ = fs.Parse(args)

	all, _, _ := mcpscope.Scan()
	var servers []mcpscope.Server
	for _, s := range all {
		if *client != "" && !strings.EqualFold(s.Client, *client) {
			continue
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode([]mcpscope.ProbeResult{})
		} else {
			fmt.Println("  no MCP servers configured on this machine.")
			fmt.Println("  run `mcpscope demo` to see what the report looks like.")
		}
		return
	}

	opt := mcpscope.DefaultDoctorOptions()
	opt.Timeout = *timeout
	opt.Concurrency = *conc
	opt.SkipDisabled = !*includeDisabled
	opt.IncludeTools = *tools

	results := mcpscope.Doctor(context.Background(), servers, opt)

	var drifts []mcpscope.Drift
	if !*noDrift || *verifyBaseline {
		if base, err := mcpscope.LoadBaseline(""); err == nil {
			if *verifyBaseline {
				key, kerr := mcpscope.LoadBaselineKey()
				if kerr != nil {
					fmt.Fprintln(os.Stderr, "mcpscope:", kerr)
					os.Exit(6)
				}
				if verr := mcpscope.VerifyBaseline(base, key); verr != nil {
					fmt.Fprintln(os.Stderr, "mcpscope: baseline verification failed:", verr)
					os.Exit(6)
				}
			}
			if !*noDrift {
				drifts = mcpscope.Diff(base, results)
			}
		} else if *verifyBaseline {
			fmt.Fprintln(os.Stderr, "mcpscope: no baseline to verify — run `mcpscope baseline --sign`")
			os.Exit(6)
		}
	}
	if *sarifOut != "" {
		data, err := mcpscope.DoctorSARIF(results, drifts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*sarifOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "  sarif: %s\n", *sarifOut)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"summary": mcpscope.Summarize(results),
			"results": results,
			"drift":   drifts,
		})
	} else {
		mcpscope.PrintDoctorView(mcpscope.DoctorView{
			Results:  results,
			Verbose:  *verbose,
			Drifts:   drifts,
			ShowExit: true,
		})
	}
	if *failOnDrift && mcpscope.AnyDrift(drifts) {
		os.Exit(3)
	}
	os.Exit(mcpscope.ExitCode(results))
}

func cmdProxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	name := fs.String("name", "", "configured server to proxy")
	policyPath := fs.String("policy", "", "policy JSON file")
	capture := fs.String("capture", "", "capture file")
	keepRaw := fs.Bool("keep-raw", false, "store full payloads")
	quiet := fs.Bool("quiet", false, "no banner")
	httpListen := fs.String("http-listen", "", "serve streamable-HTTP proxy on this address (for http servers)")
	dryRun := fs.Bool("dry-run", false, "record violations without blocking")
	var deny multiFlag
	var allow multiFlag
	fs.Var(&deny, "deny", "deny tool pattern (repeatable)")
	fs.Var(&allow, "allow", "allow tool pattern (repeatable)")

	// Everything after "--" is the wrapped command.
	var rest []string
	for i, a := range args {
		if a == "--" {
			rest = args[i+1:]
			args = args[:i]
			break
		}
	}
	_ = fs.Parse(args)

	policy, err := mcpscope.LoadPolicy(*policyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	if len(allow) > 0 {
		policy.Default = "deny"
		rules := []mcpscope.PolicyRule{}
		for _, a := range allow {
			rules = append(rules, mcpscope.PolicyRule{Tool: a, Action: "allow"})
		}
		policy.Rules = append(rules, policy.Rules...)
	}
	for _, d := range deny {
		policy.Rules = append(policy.Rules, mcpscope.PolicyRule{Tool: d, Action: "deny"})
	}
	policy.DryRun = *dryRun

	var srv mcpscope.Server
	switch {
	case *name != "":
		all, _, _ := mcpscope.Scan()
		found := false
		for _, s := range all {
			if strings.EqualFold(s.Name, *name) {
				srv = s
				found = true
				break
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "mcpscope: no configured server named %q\n", *name)
			os.Exit(2)
		}
	case len(rest) > 0:
		srv = mcpscope.Server{
			Name:      "wrapped",
			Client:    "cli",
			Transport: mcpscope.TransportStdio,
			Command:   rest[0],
			Args:      rest[1:],
		}
	default:
		fmt.Fprintln(os.Stderr, "mcpscope: proxy needs --name <server> or -- <command>")
		os.Exit(2)
	}
	if *httpListen != "" || srv.Transport != mcpscope.TransportStdio {
		if srv.URL == "" {
			fmt.Fprintln(os.Stderr, "mcpscope: http proxy needs a server with a URL (--name an http server)")
			os.Exit(2)
		}
		listen := *httpListen
		if listen == "" {
			listen = "127.0.0.1:7718"
		}
		fmt.Fprintf(os.Stderr, "mcpscope ▸ http proxy %s -> %s (point your client at http://%s)\n", srv.Name, srv.URL, listen)
		if err := mcpscope.RunHTTPProxy(context.Background(), mcpscope.HTTPProxyOptions{
			Server: srv, Policy: policy, CapturePath: *capture, KeepRaw: *keepRaw, Listen: listen,
		}); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(1)
		}
		return
	}

	err = mcpscope.RunProxy(context.Background(), mcpscope.ProxyOptions{
		Server:      srv,
		Policy:      policy,
		CapturePath: *capture,
		KeepRaw:     *keepRaw,
		Quiet:       *quiet,
	})
	if err != nil {
		if ee, ok := err.(interface{ ExitCode() int }); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(0)
	}
}

func cmdBaseline(args []string) {
	fs := flag.NewFlagSet("baseline", flag.ExitOnError)
	path := fs.String("file", "", "baseline file (default ~/.mcpscope/baseline.json)")
	show := fs.Bool("show", false, "print the current baseline and exit")
	sign := fs.Bool("sign", false, "HMAC-sign the baseline (tamper-evident drift detection)")
	verify := fs.Bool("verify", false, "verify the baseline signature and exit")
	_ = fs.Parse(args)

	if *show {
		base, err := mcpscope.LoadBaseline(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope: no baseline yet")
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(base)
		return
	}

	if *verify {
		base, err := mcpscope.LoadBaseline(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope: no baseline yet")
			os.Exit(1)
		}
		key, err := mcpscope.LoadBaselineKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(6)
		}
		if err := mcpscope.VerifyBaseline(base, key); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope: baseline verification failed:", err)
			os.Exit(6)
		}
		fmt.Println("  baseline signature ok")
		return
	}

	servers, _, _ := mcpscope.Scan()
	opt := mcpscope.DefaultDoctorOptions()
	results := mcpscope.Doctor(context.Background(), servers, opt)
	base := mcpscope.BuildBaseline(results)
	if *sign {
		key, err := mcpscope.LoadBaselineKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		if err := mcpscope.SignBaseline(&base, key); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
	}
	if err := mcpscope.SaveBaseline(*path, base); err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	total := 0
	for _, s := range base.Servers {
		total += len(s.Tools)
	}
	fmt.Printf("  baseline saved: %d server(s), %d tool(s)\n", len(base.Servers), total)
	for _, s := range base.Servers {
		fmt.Printf("    %-28s %-19s %d tools\n", s.Client+"/"+s.Server, s.Fingerprint, len(s.Tools))
	}
	fmt.Println("  from now on `mcpscope doctor` flags any server that starts advertising new tools")
}

func cmdStats(args []string) {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	path := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		path = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if path == "" {
		path = mcpscope.DefaultCapturePath()
	}
	events, err := mcpscope.ReadEvents(path, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcpscope: cannot read capture: %v\n", err)
		os.Exit(2)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(mcpscope.TailStats(events))
		return
	}
	mcpscope.PrintStats(mcpscope.TailStats(events), path)
}

func cmdUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	path := fs.String("capture", "", "capture file to follow")
	port := fs.Int("port", 7717, "local port")
	noOpen := fs.Bool("no-open", false, "do not open a browser")
	_ = fs.Parse(args)
	p := *path
	if p == "" {
		p = mcpscope.DefaultCapturePath()
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND, 0o644)
	if err == nil {
		f.Close()
	}
	if err := mcpscope.ServeUI(p, *port, !*noOpen); err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(1)
	}
}

func cmdReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	path := fs.String("capture", "", "capture file")
	out := fs.String("out", "mcpscope-report.html", "output html")
	title := fs.String("title", "MCP session", "report title")
	limit := fs.Int("limit", 2000, "max events")
	_ = fs.Parse(args)
	p := *path
	if p == "" {
		p = mcpscope.DefaultCapturePath()
	}
	written, err := mcpscope.WriteReport(*out, p, *title, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	fmt.Printf("  report written: %s\n", written)
	fmt.Println("  open it in any browser — it is self-contained, no server needed")
}

func cmdWatch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	path := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		path = args[0]
		args = args[1:]
	}
	_ = fs.Parse(args)
	if path == "" {
		path = mcpscope.DefaultCapturePath()
	}
	seen := 0
	fmt.Printf("  watching %s  (ctrl-c to stop)\n\n", path)
	for {
		events, err := mcpscope.ReadEvents(path, 0)
		if err != nil {
			time.Sleep(400 * time.Millisecond)
			continue
		}
		if len(events) > seen {
			for _, ev := range events[seen:] {
				fmt.Println("  " + mcpscope.FmtEventLine(ev))
			}
			seen = len(events)
		}
		time.Sleep(350 * time.Millisecond)
	}
}

func cmdDemo(args []string) {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	noReport := fs.Bool("no-report", false, "skip report generation")
	_ = fs.Parse(args)

	fmt.Println()
	fmt.Println("  mcpscope · demo mode — built-in fake servers, nothing to configure")
	fmt.Println()

	servers := mcpscope.DemoServers()
	opt := mcpscope.DefaultDoctorOptions()
	opt.Timeout = 6 * time.Second
	results := mcpscope.Doctor(context.Background(), servers, opt)
	mcpscope.PrintDoctorView(mcpscope.DoctorView{
		Results:  results,
		Verbose:  true,
		MaxTools: 4,
		ShowExit: false,
	})

	fmt.Println("  " + strings.Repeat("─", 62))
	fmt.Println("  now proxying one server and letting a scripted agent call tools")
	fmt.Println()

	capture := filepath.Join(os.TempDir(), "mcpscope-demo-capture.ndjson")
	path, err := mcpscope.RunDemoTraffic(capture, mcpscope.DemoPolicy())
	if err != nil {
		fmt.Fprintln(os.Stderr, "  demo traffic:", err)
	}
	events, _ := mcpscope.ReadEvents(path, 0)
	for _, ev := range events {
		fmt.Println("  " + mcpscope.FmtEventLine(ev))
	}
	fmt.Println()
	mcpscope.PrintStats(mcpscope.TailStats(events), path)

	if !*noReport {
		out := filepath.Join(os.TempDir(), "mcpscope-demo-report.html")
		if written, err := mcpscope.WriteReport(out, path, "demo session", 500); err == nil {
			fmt.Println()
			fmt.Printf("  report: %s\n", written)
			fmt.Println("  or run `mcpscope ui` for the live dashboard")
		}
	}
	fmt.Println()
	fmt.Println("  that is the whole tool. next: mcpscope scan · mcpscope doctor")
	fmt.Println()
}

// multiFlag collects repeated string flags.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func probeFleet(client string, timeout time.Duration) []mcpscope.ProbeResult {
	all, _, _ := mcpscope.Scan()
	var servers []mcpscope.Server
	for _, s := range all {
		if client != "" && !strings.EqualFold(s.Client, client) {
			continue
		}
		servers = append(servers, s)
	}
	opt := mcpscope.DefaultDoctorOptions()
	opt.Timeout = timeout
	return mcpscope.Doctor(context.Background(), servers, opt)
}

func cmdGuard(args []string) {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	interval := fs.Duration("interval", 0, "巡检 interval (0 = one round, for cron/CI)")
	report := fs.String("report", "", "HTML health report path, rewritten each round")
	history := fs.String("history", "", "history NDJSON (default ~/.mcpscope/guard.ndjson)")
	webhook := fs.String("webhook", "", "POST round JSON here on alert (opt-in)")
	timeout := fs.Duration("timeout", 20*time.Second, "per-server timeout")
	_ = fs.Parse(args)
	servers, _, _ := mcpscope.Scan()
	if len(servers) == 0 {
		fmt.Println("  no MCP servers configured. run `mcpscope demo` first.")
		return
	}
	opt := mcpscope.GuardOptions{
		Interval: *interval, HistoryPath: *history, ReportPath: *report, WebhookURL: *webhook,
		Doctor: mcpscope.DefaultDoctorOptions(),
		OnRound: func(r mcpscope.GuardRound) {
			fmt.Printf("  [%s] %d healthy · %d broken · %d tools · audit %s (%d)",
				r.At.Format("15:04:05"), r.Summary.Healthy, r.Summary.Broken, r.Summary.Tools, r.Audit.Grade, r.Audit.Score)
			if r.Alert {
				fmt.Printf("  ⚠ %s", strings.Join(r.AlertWhy, "; "))
			}
			fmt.Println()
		},
	}
	opt.Doctor.Timeout = *timeout
	last, err := mcpscope.RunGuard(context.Background(), servers, opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(1)
	}
	if *report != "" {
		fmt.Printf("  report: %s\n", *report)
	}
	if mcpscope.AnyDrift(last.Drifts) {
		os.Exit(3)
	}
	os.Exit(mcpscope.ExitCode(last.Results))
}

func cmdAudit(args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	client := fs.String("client", "", "only this client")
	failOn := fs.String("fail-on", "", "exit 4 when a finding at this severity exists (low|medium|high)")
	sarifOut := fs.String("sarif", "", "also write SARIF (GitHub code scanning) to this file")
	timeout := fs.Duration("timeout", 20*time.Second, "per-server timeout")
	_ = fs.Parse(args)
	results := probeFleet(*client, *timeout)
	rep := mcpscope.AuditResults(results)
	if *sarifOut != "" {
		data, err := mcpscope.AuditSARIF(rep)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*sarifOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "  sarif: %s\n", *sarifOut)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("  mcpscope audit · fleet grade %s (%d/100)\n\n", rep.Grade, rep.Score)
		for _, s := range rep.Servers {
			fmt.Printf("  %s  %-28s %d finding(s), %d high\n", s.Grade, s.Key, s.Findings, s.High)
		}
		if len(rep.Findings) > 0 {
			fmt.Println()
			for _, f := range rep.Findings {
				tool := f.Tool
				if tool == "" {
					tool = "(config)"
				}
				fmt.Printf("  %-6s %-28s %-24s %s — %s\n", strings.ToUpper(f.Severity), f.Client+"/"+f.Server, tool, f.Rule, f.Evidence)
			}
		}
		fmt.Println("\n  heuristic heads-up, not a verdict: a filesystem server should write files.")
		fmt.Println("  turn findings into rules: mcpscope policy suggest")
	}
	if *failOn != "" && rep.HasSeverityAtLeast(*failOn) {
		os.Exit(4)
	}
}

func cmdPolicy(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcpscope policy check|test|simulate|init|suggest [flags]")
		os.Exit(2)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "check":
		path := "mcpscope.policy.json"
		if len(rest) > 0 {
			path = rest[0]
		}
		p, err := mcpscope.LoadPolicy(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		issues := mcpscope.ValidatePolicy(p)
		if len(issues) == 0 {
			fmt.Printf("  %s: ok (%d rule(s), default %s)\n", path, len(p.Rules), p.Default)
			return
		}
		errors := 0
		for _, is := range issues {
			where := "file"
			if is.Rule > 0 {
				where = fmt.Sprintf("rule %d", is.Rule)
			}
			fmt.Printf("  %-7s %s: %s\n", is.Severity, where, is.Message)
			if is.Severity == "error" {
				errors++
			}
		}
		if errors > 0 {
			os.Exit(2)
		}
	case "test":
		fs := flag.NewFlagSet("policy test", flag.ExitOnError)
		path := fs.String("policy", "mcpscope.policy.json", "policy file")
		_ = fs.Parse(rest)
		p, err := mcpscope.LoadPolicy(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		if fs.NArg() == 0 {
			fmt.Fprintln(os.Stderr, "usage: mcpscope policy test [--policy FILE] TOOL [TOOL…]")
			os.Exit(2)
		}
		for _, tool := range fs.Args() {
			fmt.Println("  " + mcpscope.ExplainDecision(p, tool))
		}
	case "simulate":
		fs := flag.NewFlagSet("policy simulate", flag.ExitOnError)
		path := fs.String("policy", "mcpscope.policy.json", "policy file")
		capture := fs.String("capture", "", "replay tool calls from this capture")
		asJSON := fs.Bool("json", false, "machine-readable output")
		_ = fs.Parse(rest)
		p, err := mcpscope.LoadPolicy(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		var rep mcpscope.SimReport
		if *capture != "" {
			events, err := mcpscope.ReadEvents(*capture, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, "mcpscope: cannot read capture:", err)
				os.Exit(2)
			}
			rep = mcpscope.SimulatePolicyOnCapture(p, events)
		} else if fs.NArg() > 0 {
			rep = mcpscope.SimulatePolicy(p, fs.Args())
		} else {
			fmt.Fprintln(os.Stderr, "usage: mcpscope policy simulate [--policy FILE] (--capture FILE | TOOL [TOOL…])")
			os.Exit(2)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			for _, d := range rep.Decisions {
				verdict := "ALLOW"
				if !d.Allowed {
					verdict = "DENY "
				}
				fmt.Printf("  %s %-28s x%-5d rule %q\n", verdict, d.Tool, d.Count, d.Rule)
			}
			fmt.Printf("\n  %d call(s) allowed, %d would be blocked\n", rep.Allowed, rep.Blocked)
		}
		if rep.Blocked > 0 {
			os.Exit(5)
		}
	case "init":
		path := "mcpscope.policy.json"
		if len(rest) > 0 {
			path = rest[0]
		}
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(os.Stderr, "mcpscope: %s already exists, not overwriting\n", path)
			os.Exit(2)
		}
		if err := os.WriteFile(path, []byte(mcpscope.PolicyTemplate()), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Printf("  wrote %s (deny-by-default starter)\n", path)
	case "suggest":
		fs := flag.NewFlagSet("policy suggest", flag.ExitOnError)
		capture := fs.String("capture", "", "capture file (default ~/.mcpscope/capture.ndjson)")
		fromBaseline := fs.Bool("from-baseline", false, "allowlist the accepted baseline instead")
		out := fs.String("out", "", "write policy here instead of stdout")
		_ = fs.Parse(rest)
		var p mcpscope.Policy
		if *fromBaseline {
			base, err := mcpscope.LoadBaseline("")
			if err != nil {
				fmt.Fprintln(os.Stderr, "mcpscope: no baseline yet — run `mcpscope baseline`")
				os.Exit(2)
			}
			p = mcpscope.SuggestPolicyFromBaseline(base)
		} else {
			path := *capture
			if path == "" {
				path = mcpscope.DefaultCapturePath()
			}
			events, err := mcpscope.ReadEvents(path, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, "mcpscope: cannot read capture:", err)
				os.Exit(2)
			}
			p = mcpscope.SuggestPolicy(events)
		}
		data, _ := json.MarshalIndent(p, "", "  ")
		if *out != "" {
			if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "mcpscope:", err)
				os.Exit(2)
			}
			fmt.Printf("  wrote %s: deny-by-default, %d tool(s) allowlisted\n", *out, len(p.Rules))
		} else {
			fmt.Println(string(data))
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown policy subcommand %q\n", sub)
		os.Exit(2)
	}
}

func cmdDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	live := fs.Bool("live", false, "diff baseline (first arg or default) against live servers")
	htmlOut := fs.String("html", "", "also write a self-contained HTML diff report")
	asJSON := fs.Bool("json", false, "machine-readable output")
	// Allow flags after positional args (diff old.json new.json --html x).
	var pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--html" && i+1 < len(args) {
			*htmlOut = args[i+1]
			i++
		} else if args[i] == "--json" {
			*asJSON = true
		} else if args[i] == "--live" {
			*live = true
		} else {
			pos = append(pos, args[i])
		}
	}
	_ = fs
	var drifts []mcpscope.Drift
	var oldLabel, newLabel string
	if *live {
		path := ""
		if len(pos) > 0 {
			path = pos[0]
		}
		base, err := mcpscope.LoadBaseline(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope: no baseline — run `mcpscope baseline` first")
			os.Exit(2)
		}
		drifts = mcpscope.Diff(base, probeFleet("", 20*time.Second))
		oldLabel = "baseline " + base.CreatedAt.Format(time.RFC3339)
		newLabel = "live " + time.Now().Format(time.RFC3339)
	} else {
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "usage: mcpscope diff OLD.json NEW.json | mcpscope diff --live [baseline.json]")
			os.Exit(2)
		}
		oldB, err1 := mcpscope.LoadBaseline(pos[0])
		newB, err2 := mcpscope.LoadBaseline(pos[1])
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "mcpscope: cannot load baselines:", err1, err2)
			os.Exit(2)
		}
		drifts = mcpscope.DiffBaselines(oldB, newB)
		oldLabel, newLabel = pos[0], pos[1]
	}
	if *htmlOut != "" {
		if _, err := mcpscope.WriteDiffHTML(*htmlOut, drifts, oldLabel, newLabel); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Printf("  html diff: %s\n", *htmlOut)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(drifts)
	} else {
		fmt.Print(mcpscope.RenderDiffText(drifts, oldLabel, newLabel))
	}
	if mcpscope.AnyDrift(drifts) {
		os.Exit(3)
	}
}

func cmdMetrics(args []string) {
	fs := flag.NewFlagSet("metrics", flag.ExitOnError)
	capture := fs.String("capture", "", "capture file")
	health := fs.Bool("health", false, "also probe the fleet and emit health gauges")
	_ = fs.Parse(args)
	path := *capture
	if path == "" {
		path = mcpscope.DefaultCapturePath()
	}
	events, err := mcpscope.ReadEvents(path, 0)
	if err != nil && !*health {
		fmt.Fprintln(os.Stderr, "mcpscope: cannot read capture:", err)
		os.Exit(2)
	}
	fmt.Print(mcpscope.PrometheusMetrics(mcpscope.TailStats(events)))
	if *health {
		results := probeFleet("", 20*time.Second)
		fmt.Print(mcpscope.HealthMetrics(mcpscope.Summarize(results), mcpscope.AuditResults(results)))
	}
}

func cmdExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	capture := fs.String("capture", "", "capture file")
	format := fs.String("format", "csv", "csv|json")
	tool := fs.String("tool", "", "only this tool")
	blocked := fs.Bool("blocked-only", false, "only policy-blocked calls")
	errorsOnly := fs.Bool("errors-only", false, "only error responses")
	since := fs.String("since", "", "from date (2006-01-02 or RFC3339)")
	until := fs.String("until", "", "to date (2006-01-02 or RFC3339)")
	out := fs.String("out", "", "write here instead of stdout")
	_ = fs.Parse(args)
	path := *capture
	if path == "" {
		path = mcpscope.DefaultCapturePath()
	}
	events, err := mcpscope.ReadEvents(path, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope: cannot read capture:", err)
		os.Exit(2)
	}
	sinceT, err := mcpscope.ParseExportTime(*since)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	untilT, err := mcpscope.ParseExportTime(*until)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	events = mcpscope.FilterEvents(events, mcpscope.ExportFilter{
		Tool: *tool, BlockedOnly: *blocked, ErrorsOnly: *errorsOnly,
		Since: sinceT, Until: untilT,
	})
	w := os.Stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "csv":
		err = mcpscope.ExportCSV(w, events)
	case "json":
		err = mcpscope.ExportJSON(w, events)
	default:
		fmt.Fprintf(os.Stderr, "mcpscope: unknown format %q (want csv|json)\n", *format)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(1)
	}
	if *out != "" {
		fmt.Fprintf(os.Stderr, "  exported %d event(s) to %s\n", len(events), *out)
	}
}

func cmdBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	out := fs.String("out", "", "backup directory (default ~/.mcpscope/backup-<date>)")
	_ = fs.Parse(args)
	dir := *out
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".mcpscope", "backup-"+time.Now().Format("20060102-150405"))
	}
	man, err := mcpscope.BackupConfigs(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(1)
	}
	fmt.Printf("  backed up %d config file(s) to %s\n", len(man.Files), dir)
	for _, f := range man.Files {
		fmt.Printf("    %-16s %s (%d bytes)\n", f.Client, f.Source, f.Size)
	}
	fmt.Println("  restore with: mcpscope restore --from " + dir)
}

func cmdRestore(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	from := fs.String("from", "", "backup directory")
	dryRun := fs.Bool("dry-run", false, "show what would be restored, write nothing")
	force := fs.Bool("force", false, "allow restoring to paths outside home/working directory")
	_ = fs.Parse(args)
	if *from == "" && fs.NArg() > 0 {
		*from = fs.Arg(0)
	}
	if *from == "" {
		fmt.Fprintln(os.Stderr, "usage: mcpscope restore --from DIR [--dry-run]")
		os.Exit(2)
	}
	restoreFn := mcpscope.RestoreConfigs
	if *force {
		restoreFn = mcpscope.RestoreConfigsForce
	}
	restored, err := restoreFn(*from, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(1)
	}
	verb := "restored"
	if *dryRun {
		verb = "would restore"
	}
	fmt.Printf("  %s %d config file(s):\n", verb, len(restored))
	for _, p := range restored {
		fmt.Println("    " + p)
	}
	if !*dryRun {
		fmt.Println("  previous contents kept next to each file as .mcpscope-bak")
	}
}

func cmdHealth(args []string) {
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	interval := fs.Duration("interval", 60*time.Second, "probe interval")
	once := fs.Bool("once", false, "single round and exit")
	rounds := fs.Int("rounds", 0, "stop after N rounds (0 = forever)")
	asJSON := fs.Bool("json", false, "one JSON transition per line")
	client := fs.String("client", "", "only this client")
	timeout := fs.Duration("timeout", 20*time.Second, "per-server timeout")
	_ = fs.Parse(args)
	all, _, _ := mcpscope.Scan()
	var servers []mcpscope.Server
	for _, s := range all {
		if *client == "" || strings.EqualFold(s.Client, *client) {
			servers = append(servers, s)
		}
	}
	if len(servers) == 0 {
		fmt.Println("  no MCP servers configured. run `mcpscope demo` first.")
		return
	}
	iv := *interval
	if *once {
		iv = 0
	}
	if !*asJSON {
		fmt.Printf("  watching %d server(s) every %s — only state changes print (ctrl-c to stop)\n", len(servers), iv)
	}
	opt := mcpscope.HealthOptions{
		Interval: iv, MaxRounds: *rounds, Doctor: mcpscope.DefaultDoctorOptions(),
		OnTransition: func(tr mcpscope.HealthTransition) {
			if *asJSON {
				data, _ := json.Marshal(tr)
				fmt.Println(string(data))
				return
			}
			mark := "✓"
			if tr.To == "broken" {
				mark = "✗"
			}
			line := fmt.Sprintf("  [%s] %s %s: %s → %s", tr.At.Format("15:04:05"), mark, tr.Server, tr.From, tr.To)
			if tr.Error != "" {
				line += " — " + tr.Error
			}
			fmt.Println(line)
		},
	}
	opt.Doctor.Timeout = *timeout
	mcpscope.RunHealthWatch(context.Background(), servers, opt)
}

func cmdLint(args []string) {
	fs := flag.NewFlagSet("lint", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	client := fs.String("client", "", "only this client")
	sarifOut := fs.String("sarif", "", "also write SARIF (GitHub code scanning) to this file")
	_ = fs.Parse(args)
	all, scanned, scanErrs := mcpscope.ScanDetailed()
	var servers []mcpscope.Server
	for _, s := range all {
		if *client == "" || strings.EqualFold(s.Client, *client) {
			servers = append(servers, s)
		}
	}
	issues := mcpscope.LintServers(servers)
	if *sarifOut != "" {
		data, err := mcpscope.LintSARIF(issues, scanErrs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*sarifOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "  sarif: %s\n", *sarifOut)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"configsScanned": scanned, "servers": len(servers), "issues": issues, "configErrors": scanErrs})
	} else {
		fmt.Printf("  linted %d server(s) from %d config file(s)\n\n", len(servers), len(scanned))
		if len(issues) == 0 && len(scanErrs) == 0 {
			fmt.Println("  clean — no config problems found")
		}
		for _, e := range scanErrs {
			fmt.Printf("  %-7s %-28s config does not parse: %s (%s)\n", "ERROR", e.Client, e.Path, e.Error)
		}
		for _, is := range issues {
			fmt.Printf("  %-7s %-28s %s\n", strings.ToUpper(is.Severity), is.Server, is.Message)
		}
	}
	if len(scanErrs) > 0 {
		os.Exit(1)
	}
	for _, is := range issues {
		if is.Severity == "error" {
			os.Exit(1)
		}
	}
}

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	rounds := fs.Int("rounds", 5, "measurement rounds per server")
	warm := fs.Bool("warm", false, "reuse one connection (steady-state ping/tools-list)")
	asJSON := fs.Bool("json", false, "machine-readable output")
	client := fs.String("client", "", "only this client")
	name := fs.String("name", "", "only this server name")
	timeout := fs.Duration("timeout", 20*time.Second, "per-round timeout")
	_ = fs.Parse(args)
	all, _, _ := mcpscope.Scan()
	var servers []mcpscope.Server
	for _, s := range all {
		if *client != "" && !strings.EqualFold(s.Client, *client) {
			continue
		}
		if *name != "" && !strings.EqualFold(s.Name, *name) {
			continue
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		fmt.Println("  no MCP servers configured. run `mcpscope demo` first.")
		return
	}
	mode := "cold (restart every round)"
	if *warm {
		mode = "warm (one connection)"
	}
	if !*asJSON {
		fmt.Printf("  benching %d server(s), %d rounds, %s — initialize/ping/tools-list only, no tools called\n\n",
			len(servers), *rounds, mode)
	}
	results := mcpscope.BenchFleet(context.Background(), servers, mcpscope.BenchOptions{
		Rounds: *rounds, Warm: *warm, Timeout: *timeout,
	})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	} else {
		fmt.Printf("  %-30s %6s %6s %6s %6s %6s %s\n", "SERVER", "START", "SHAKE", "PING", "TOOLS", "TOTAL", "(p50 ms)")
		for _, r := range results {
			fmt.Printf("  %-30s %6d %6d %6d %6d %6d  %d/%d ok, %d tools, total p95 %dms max %dms\n",
				r.Server, r.Start.P50Ms, r.Handshake.P50Ms, r.Ping.P50Ms, r.ToolsList.P50Ms, r.Total.P50Ms,
				r.OK, r.Rounds, r.ToolCount, r.Total.P95Ms, r.Total.MaxMs)
			for _, e := range r.Errors {
				fmt.Printf("    ⚠ %s\n", e)
			}
		}
	}
	for _, r := range results {
		if r.OK < r.Rounds {
			os.Exit(1)
		}
	}
}

func cmdMerge(args []string) {
	fs := flag.NewFlagSet("merge", flag.ExitOnError)
	out := fs.String("out", "", "write merged document here (default stdout)")
	priority := fs.String("priority", "", "comma-separated clients in conflict-winning order")
	redact := fs.Bool("redact", false, "mask env/header/secret-arg values (for sharing)")
	_ = fs.Parse(args)
	servers, _, scanErrs := mcpscope.ScanDetailed()
	for _, e := range scanErrs {
		fmt.Fprintf(os.Stderr, "  ⚠ %s config does not parse, skipped: %s (%s)\n", e.Client, e.Path, e.Error)
	}
	if len(servers) == 0 {
		fmt.Fprintln(os.Stderr, "mcpscope: no MCP servers configured")
		os.Exit(1)
	}
	var prio []string
	if *priority != "" {
		for _, c := range strings.Split(*priority, ",") {
			prio = append(prio, strings.TrimSpace(c))
		}
	}
	res := mcpscope.MergeServers(servers, prio, *redact)
	data, err := json.MarshalIndent(res.Document, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpscope:", err)
		os.Exit(2)
	}
	for _, c := range res.Conflicts {
		fmt.Fprintf(os.Stderr, "  ⚠ conflict %q defined by %s — kept %s (use --priority to choose)\n",
			c.Name, strings.Join(c.Clients, ", "), c.Kept)
	}
	if res.Deduped > 0 {
		fmt.Fprintf(os.Stderr, "  folded %d identical duplicate definition(s)\n", res.Deduped)
	}
	if *out != "" {
		// Runnable merged configs contain API keys: owner-only.
		if err := os.WriteFile(*out, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "mcpscope:", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "  wrote %s (0600 — it contains your env/header values; --redact to share)\n", *out)
		return
	}
	fmt.Println(string(data))
	if !*redact {
		fmt.Fprintln(os.Stderr, "  note: output contains env/header values as configured; --redact to mask")
	}
}
