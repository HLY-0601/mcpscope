package mcpscope

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// HTTPProxyOptions configures the streamable-HTTP intercepting proxy — the
// HTTP counterpart of the stdio proxy, with the same policy engine.
type HTTPProxyOptions struct {
	Server      Server // must carry URL (Transport http/sse)
	Policy      Policy
	CapturePath string
	KeepRaw     bool
	Listen      string // e.g. 127.0.0.1:7718
	Client      *http.Client
}

// HTTPProxyHandler returns the handler (separated for tests).
func HTTPProxyHandler(opts HTTPProxyOptions, rec *Recorder) http.Handler {
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Inspect JSON-RPC frames (single or batch) for tools/call.
		frames := parseRPCFrames(body)
		var blocked []rpcMessage
		var blockedTools []string
		for _, fr := range frames {
			if fr.Method != "tools/call" {
				continue
			}
			tool, args := ParseToolCall(fr.Params)
			allowed, rule := opts.Policy.Allows(tool)
			ev := Event{Dir: "c2s", Kind: "req", ID: fr.ID, Method: fr.Method, Tool: tool, Bytes: len(args)}
			if opts.KeepRaw {
				ev.Raw = append(json.RawMessage(nil), body...)
			}
			if !allowed && !opts.Policy.DryRun {
				ev.Kind = "blocked"
				ev.Blocked = true
				ev.Note = "rule " + rule
				blocked = append(blocked, fr)
				blockedTools = append(blockedTools, tool)
			} else if !allowed {
				ev.Note = "dry-run violation, rule " + rule
			}
			rec.Record(ev)
			rec.Observe(ev)
		}
		if len(blocked) > 0 && len(blocked) == len(frames) {
			// Every frame blocked: answer locally, upstream never sees it.
			w.Header().Set("Content-Type", "application/json")
			if len(frames) == 1 {
				_ = json.NewEncoder(w).Encode(blockedReply(blocked[0], blockedTools[0]))
			} else {
				replies := make([]any, len(blocked))
				for i := range blocked {
					replies[i] = blockedReply(blocked[i], blockedTools[i])
				}
				_ = json.NewEncoder(w).Encode(replies)
			}
			return
		}
		if len(blocked) > 0 {
			// Mixed batch: drop blocked frames, forward the rest. The agent
			// still gets errors for blocked ids merged into the reply.
			var keep []json.RawMessage
			blockedIDs := map[string]bool{}
			for _, fr := range blocked {
				blockedIDs[idKey(fr.ID)] = true
			}
			var rawFrames []json.RawMessage
			_ = json.Unmarshal(body, &rawFrames)
			for _, raw := range rawFrames {
				var fr rpcMessage
				if json.Unmarshal(raw, &fr) == nil && blockedIDs[idKey(fr.ID)] && fr.Method == "tools/call" {
					continue
				}
				keep = append(keep, raw)
			}
			body, _ = json.Marshal(keep)
		}

		start := time.Now()
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, opts.Server.URL, bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vs {
				upReq.Header.Add(k, v)
			}
		}
		for k, v := range opts.Server.Headers {
			upReq.Header.Set(k, v)
		}
		resp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		// Stream through (covers SSE responses); count bytes for the record.
		n, _ := io.Copy(w, resp.Body)
		rec.Record(Event{Dir: "s2c", Kind: "res", Bytes: int(n),
			DurationMs: time.Since(start).Milliseconds(),
			IsError:    resp.StatusCode >= 400})
	})
}

func blockedReply(req rpcMessage, tool string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"error": map[string]any{
			"code":    -32001,
			"message": fmt.Sprintf("mcpscope: tool %q blocked by policy", tool),
		},
	}
}

// parseRPCFrames accepts a single JSON-RPC object or a batch array.
func parseRPCFrames(body []byte) []rpcMessage {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var batch []rpcMessage
		if json.Unmarshal(trimmed, &batch) == nil {
			return batch
		}
		return nil
	}
	var single rpcMessage
	if json.Unmarshal(trimmed, &single) == nil && single.Method != "" {
		return []rpcMessage{single}
	}
	return nil
}

// RunHTTPProxy serves until ctx is cancelled.
func RunHTTPProxy(ctx context.Context, opts HTTPProxyOptions) error {
	if opts.Server.URL == "" {
		return fmt.Errorf("http proxy needs a server with a URL")
	}
	if opts.Listen == "" {
		opts.Listen = "127.0.0.1:7718"
	}
	rec, err := NewRecorder(opts.CapturePath, opts.KeepRaw)
	if err != nil {
		return err
	}
	defer rec.Close()
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: HTTPProxyHandler(opts, rec)}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
