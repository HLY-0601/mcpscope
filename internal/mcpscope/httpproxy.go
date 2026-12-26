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
		blockedIdx := map[int]bool{}
		for i, fr := range frames {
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
				blockedIdx[i] = true
				if len(fr.ID) > 0 { // notifications get no reply frame
					blocked = append(blocked, fr)
					blockedTools = append(blockedTools, tool)
				}
			} else if !allowed {
				ev.Note = "dry-run violation, rule " + rule
			}
			rec.Record(ev)
			rec.Observe(ev)
		}
		if len(frames) > 0 && len(blockedIdx) == len(frames) {
			// Every frame blocked: answer locally, upstream never sees it.
			if len(blocked) == 0 { // only notifications: nothing to answer
				w.WriteHeader(http.StatusAccepted)
				return
			}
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
		if len(blockedIdx) > 0 {
			// Mixed batch: drop blocked frames (by position — ids can repeat
			// or be absent on notifications), forward the rest. The agent
			// still gets errors for blocked ids merged into the reply.
			var keep []json.RawMessage
			var rawFrames []json.RawMessage
			_ = json.Unmarshal(body, &rawFrames)
			for i, raw := range rawFrames {
				if blockedIdx[i] {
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
		if len(blocked) > 0 {
			// Mixed batch: the blocked frames never reached upstream, so
			// their error replies must be merged into whatever upstream
			// sends back — JSON object, JSON array, SSE stream, or an
			// empty 202. Buffer (bounded) instead of streaming.
			upBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			merged, contentType := mergeBlockedReplies(upBody, resp.Header.Get("Content-Type"), blocked, blockedTools)
			for k, vs := range resp.Header {
				if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Content-Type") {
					continue
				}
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("Content-Type", contentType)
			status := resp.StatusCode
			if status == http.StatusAccepted && len(upBody) == 0 {
				status = http.StatusOK // now there is a body to read
			}
			w.WriteHeader(status)
			_, _ = w.Write(merged)
			rec.Record(Event{Dir: "s2c", Kind: "res", Bytes: len(merged),
				DurationMs: time.Since(start).Milliseconds(),
				IsError:    resp.StatusCode >= 400})
			return
		}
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
	srv := &http.Server{Handler: HTTPProxyHandler(opts, rec), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// mergeBlockedReplies folds locally-generated blocked-error replies into an
// upstream response body, preserving its shape:
//   - SSE stream: blocked replies appended as data: events
//   - JSON array: blocked replies appended as elements
//   - JSON object / empty body: becomes a JSON array of both
//   - anything else: blocked replies appended as JSON lines are NOT safe, so
//     the upstream body is returned with blocked replies as a JSON array
//     only when it parses; otherwise upstream wins and blocked replies are
//     delivered as SSE events after it.
func mergeBlockedReplies(upBody []byte, contentType string, blocked []rpcMessage, tools []string) ([]byte, string) {
	replies := make([]any, len(blocked))
	for i := range blocked {
		replies[i] = blockedReply(blocked[i], tools[i])
	}
	trimmed := bytes.TrimSpace(upBody)
	if strings.Contains(contentType, "text/event-stream") || bytes.HasPrefix(trimmed, []byte("data:")) || bytes.HasPrefix(trimmed, []byte("event:")) {
		var b bytes.Buffer
		b.Write(upBody)
		if len(upBody) > 0 && !bytes.HasSuffix(upBody, []byte("\n")) {
			b.WriteByte('\n')
		}
		for _, r := range replies {
			data, _ := json.Marshal(r)
			b.WriteString("data: ")
			b.Write(data)
			b.WriteString("\n\n")
		}
		return b.Bytes(), "text/event-stream"
	}
	if len(trimmed) == 0 {
		data, _ := json.Marshal(replies)
		return data, "application/json"
	}
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(trimmed, &arr) == nil {
			for _, r := range replies {
				data, _ := json.Marshal(r)
				arr = append(arr, data)
			}
			data, _ := json.Marshal(arr)
			return data, "application/json"
		}
	}
	if trimmed[0] == '{' && json.Valid(trimmed) {
		arr := []json.RawMessage{append(json.RawMessage(nil), trimmed...)}
		for _, r := range replies {
			data, _ := json.Marshal(r)
			arr = append(arr, data)
		}
		data, _ := json.Marshal(arr)
		return data, "application/json"
	}
	// Unparseable upstream body: keep it verbatim, append blocked as SSE.
	var b bytes.Buffer
	b.Write(upBody)
	if !bytes.HasSuffix(upBody, []byte("\n")) {
		b.WriteByte('\n')
	}
	for _, r := range replies {
		data, _ := json.Marshal(r)
		b.WriteString("data: ")
		b.Write(data)
		b.WriteString("\n\n")
	}
	if contentType == "" {
		contentType = "text/event-stream"
	}
	return b.Bytes(), contentType
}
