package mcpscope

import (
	"context"
	"sort"
	"time"
)

// BenchOptions tunes a latency benchmark run.
type BenchOptions struct {
	Rounds  int           // measurement rounds per server (default 5)
	Timeout time.Duration // per-round timeout (default 20s)
	Warm    bool          // reuse one connection; measure ping/tools-list only
}

// LatencyStats summarises a set of millisecond samples.
type LatencyStats struct {
	Samples int     `json:"samples"`
	MinMs   int64   `json:"minMs"`
	P50Ms   int64   `json:"p50Ms"`
	P95Ms   int64   `json:"p95Ms"`
	MaxMs   int64   `json:"maxMs"`
	MeanMs  float64 `json:"meanMs"`
}

func latencyStats(samples []int64) LatencyStats {
	if len(samples) == 0 {
		return LatencyStats{}
	}
	sorted := append([]int64(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var total int64
	for _, v := range sorted {
		total += v
	}
	return LatencyStats{
		Samples: len(sorted),
		MinMs:   sorted[0],
		P50Ms:   Percentile(sorted, 50),
		P95Ms:   Percentile(sorted, 95),
		MaxMs:   sorted[len(sorted)-1],
		MeanMs:  float64(total) / float64(len(sorted)),
	}
}

// BenchResult is one server's benchmark outcome. Cold mode (default)
// restarts the server every round, so Start+Handshake is the real
// session-start cost your agent pays; Warm mode keeps one connection and
// measures steady-state round trips.
type BenchResult struct {
	Server    string       `json:"server"` // client/name
	Transport Transport    `json:"transport"`
	Warm      bool         `json:"warm,omitempty"`
	Rounds    int          `json:"rounds"`
	OK        int          `json:"ok"`
	Errors    []string     `json:"errors,omitempty"`
	ToolCount int          `json:"toolCount"`
	Start     LatencyStats `json:"start"`
	Handshake LatencyStats `json:"handshake"`
	Ping      LatencyStats `json:"ping"`
	ToolsList LatencyStats `json:"toolsList"`
	Total     LatencyStats `json:"total"`
}

// BenchServer benchmarks one server. It never calls tools — only
// initialize, ping and tools/list, so it is safe against production
// servers with destructive tools.
func BenchServer(ctx context.Context, s Server, opt BenchOptions) BenchResult {
	if opt.Rounds <= 0 {
		opt.Rounds = 5
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 20 * time.Second
	}
	res := BenchResult{Server: s.Key(), Transport: s.Transport, Warm: opt.Warm, Rounds: opt.Rounds}
	var start, handshake, ping, toolsList, total []int64

	round := func(caller Caller, roundStart time.Time, startMs int64, doInit bool) {
		rctx, cancel := context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
		initStart := time.Now()
		if doInit {
			if _, err := caller.Call(rctx, "initialize", map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]any{"name": "mcpscope-bench", "version": Version},
			}); err != nil {
				res.Errors = append(res.Errors, "initialize: "+err.Error())
				return
			}
			handshake = append(handshake, time.Since(initStart).Milliseconds())
			_ = caller.Notify(rctx, "notifications/initialized", nil)
		}
		pingStart := time.Now()
		if _, err := caller.Call(rctx, "ping", nil); err == nil {
			ping = append(ping, time.Since(pingStart).Milliseconds())
		}
		toolsStart := time.Now()
		tools, err := listTools(rctx, caller)
		if err != nil {
			res.Errors = append(res.Errors, "tools/list: "+err.Error())
			return
		}
		toolsList = append(toolsList, time.Since(toolsStart).Milliseconds())
		res.ToolCount = len(tools)
		start = append(start, startMs)
		total = append(total, time.Since(roundStart).Milliseconds())
		res.OK++
	}

	if opt.Warm {
		cctx, cancel := context.WithTimeout(ctx, opt.Timeout)
		startT := time.Now()
		caller, err := Connect(cctx, s)
		cancel()
		if err != nil {
			res.Errors = append(res.Errors, "connect: "+err.Error())
		} else {
			defer caller.Close()
			startMs := time.Since(startT).Milliseconds()
			for i := 0; i < opt.Rounds; i++ {
				round(caller, time.Now(), startMs, i == 0)
			}
		}
	} else {
		for i := 0; i < opt.Rounds; i++ {
			roundStart := time.Now()
			cctx, cancel := context.WithTimeout(ctx, opt.Timeout)
			caller, err := Connect(cctx, s)
			cancel()
			if err != nil {
				res.Errors = append(res.Errors, "connect: "+err.Error())
				continue
			}
			round(caller, roundStart, time.Since(roundStart).Milliseconds(), true)
			_ = caller.Close()
		}
	}
	res.Start = latencyStats(start)
	res.Handshake = latencyStats(handshake)
	res.Ping = latencyStats(ping)
	res.ToolsList = latencyStats(toolsList)
	res.Total = latencyStats(total)
	return res
}

// BenchFleet benchmarks servers sequentially — parallel rounds would
// measure CPU contention, not server latency.
func BenchFleet(ctx context.Context, servers []Server, opt BenchOptions) []BenchResult {
	out := make([]BenchResult, 0, len(servers))
	for _, s := range servers {
		if s.Disabled {
			continue
		}
		out = append(out, BenchServer(ctx, s, opt))
	}
	return out
}
