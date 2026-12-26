package mcpscope

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProtocolVersion is what we announce in initialize.
const ProtocolVersion = "2025-06-18"

// rpcMessage is a JSON-RPC 2.0 frame, in either direction.
type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("rpc error %d", e.Code)
	}
	return fmt.Sprintf("%s (code %d)", e.Message, e.Code)
}

func (m *rpcMessage) isResponse() bool {
	return m.Method == "" && (m.Result != nil || m.Error != nil)
}

// Caller is the minimal client interface that doctor and proxy need.
type Caller interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(ctx context.Context, method string, params any) error
	Close() error
}

// ---------------------------------------------------------------- stdio

type stdioConn struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader

	writeMu sync.Mutex
	idMu    sync.Mutex
	nextID  int64

	pendingMu sync.Mutex
	pending   map[string]chan rpcMessage

	stderr   *lockedBuffer
	noise    atomic.Int32
	readDone chan struct{}
	done     chan struct{}
	err      atomic.Value // error
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func newLockedBuffer(max int) *lockedBuffer { return &lockedBuffer{max: max} }

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.max - b.buf.Len()
	if room <= 0 {
		return len(p), nil
	}
	if len(p) > room {
		p = p[:room]
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// StartStdio launches a server and performs the MCP handshake.
func StartStdio(ctx context.Context, s Server) (*stdioConn, error) {
	if s.Command == "" {
		return nil, fmt.Errorf("no command configured")
	}
	cmd := exec.Command(s.Command, s.Args...)
	cmd.Env = append(os.Environ(), mapToEnvList(s.Env)...)
	if s.Cwd != "" {
		cmd.Dir = s.Cwd
	}
	cmd.Stderr = nil

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderrBuf := newLockedBuffer(8 << 10)
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	c := &stdioConn{
		cmd:      cmd,
		stdin:    stdin,
		reader:   bufio.NewReaderSize(stdout, 1<<20),
		pending:  map[string]chan rpcMessage{},
		stderr:   stderrBuf,
		readDone: make(chan struct{}),
		done:     make(chan struct{}),
	}
	go c.readLoop()

	// Watch for process death so pending calls fail fast instead of hanging.
	// We drain stdout first: calling Wait with unread data on a StdoutPipe is
	// a documented race, and it would also let us report "server exited" before
	// we have seen the lines it printed.
	go func() {
		<-c.readDone
		err := cmd.Wait()
		if err != nil {
			c.err.Store(err)
		} else {
			c.err.Store(io.EOF)
		}
		close(c.done)
		c.failAllPending()
	}()

	return c, nil
}

func mapToEnvList(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func (c *stdioConn) readLoop() {
	defer close(c.readDone)
	for {
		frame, skipped, err := readFrame(c.reader)
		if skipped > 0 {
			c.noise.Add(int32(skipped))
		}
		if err != nil {
			return
		}
		c.dispatchFrame(frame)
	}
}

// dispatchFrame routes one inbound frame (single message or JSON-RPC batch
// array — older servers batch their replies, and dropping the array would
// hang every call in it until timeout).
func (c *stdioConn) dispatchFrame(frame []byte) {
	frame = bytes.TrimSpace(frame)
	if len(frame) == 0 {
		return
	}
	if frame[0] == '[' {
		var batch []rpcMessage
		if err := json.Unmarshal(frame, &batch); err != nil {
			c.noise.Add(1)
			return
		}
		for _, msg := range batch {
			c.dispatchMessage(msg)
		}
		return
	}
	var msg rpcMessage
	if err := json.Unmarshal(frame, &msg); err != nil {
		c.noise.Add(1) // server wrote human noise on stdout
		return
	}
	c.dispatchMessage(msg)
}

func (c *stdioConn) dispatchMessage(msg rpcMessage) {
	if !msg.isResponse() || len(msg.ID) == 0 {
		return // notification or request from server: not needed here
	}
	key := idKey(msg.ID)
	c.pendingMu.Lock()
	ch, ok := c.pending[key]
	if ok {
		delete(c.pending, key)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- msg
	}
}

// maxFrameBytes caps one JSON-RPC frame (16 MiB is far beyond any real
// tools/list; it exists so a broken server cannot OOM the prober).
const maxFrameBytes = 16 << 20

// readFrame understands both newline-delimited JSON and LSP-style framing.
func readFrame(r *bufio.Reader) ([]byte, int, error) {
	skipped := 0
	for {
		line, err := readLineBounded(r, maxFrameBytes)
		if err != nil {
			if len(line) > 0 && err == io.EOF {
				return []byte(line), skipped, nil
			}
			return nil, skipped, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			n, convErr := strconv.Atoi(strings.TrimSpace(trimmed[len("content-length:"):]))
			if convErr != nil || n <= 0 {
				continue
			}
			if n > maxFrameBytes {
				// A hostile/buggy server must not make us allocate gigabytes.
				return nil, skipped, fmt.Errorf("frame too large: content-length %d > %d", n, maxFrameBytes)
			}
			// drain remaining headers up to the blank line
			for {
				h, err := r.ReadString('\n')
				if err != nil {
					return nil, skipped, err
				}
				if strings.TrimSpace(h) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, skipped, err
			}
			return buf, skipped, nil
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return []byte(trimmed), skipped, nil
		}
		// anything else is server logging, not protocol traffic
		skipped++
	}
}

func idKey(id json.RawMessage) string {
	return string(bytes.TrimSpace(id))
}

func (c *stdioConn) writeFrame(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.stdin.Write(append(data, '\n')); err != nil {
		return err
	}
	return nil
}

func (c *stdioConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.idMu.Lock()
	c.nextID++
	id := c.nextID
	c.idMu.Unlock()

	idRaw := json.RawMessage(strconv.FormatInt(id, 10))
	msg := rpcMessage{JSONRPC: "2.0", ID: idRaw, Method: method}
	if params != nil {
		if raw, ok := params.(json.RawMessage); ok {
			msg.Params = raw
		} else {
			data, err := json.Marshal(params)
			if err != nil {
				return nil, err
			}
			msg.Params = data
		}
	}

	ch := make(chan rpcMessage, 1)
	c.pendingMu.Lock()
	c.pending[idKey(idRaw)] = ch
	c.pendingMu.Unlock()

	if err := c.writeFrame(msg); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, idKey(idRaw))
		c.pendingMu.Unlock()
		return nil, err
	}

	select {
	case resp := <-ch:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, idKey(idRaw))
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	case <-c.done:
		if e, ok := c.err.Load().(error); ok && e != nil && !errors.Is(e, io.EOF) {
			return nil, e
		}
		return nil, fmt.Errorf("server exited%s", suffixStderr(c.stderr.String()))
	}
}

func (c *stdioConn) Notify(ctx context.Context, method string, params any) error {
	msg := rpcMessage{JSONRPC: "2.0", Method: method}
	if params != nil {
		data, err := json.Marshal(params)
		if err != nil {
			return err
		}
		msg.Params = data
	}
	return c.writeFrame(msg)
}

func (c *stdioConn) Close() error {
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.cmd != nil && c.cmd.Process != nil {
		select {
		case <-c.done:
		case <-time.After(300 * time.Millisecond):
			_ = c.cmd.Process.Kill()
			<-c.done // reap it; returning early leaves a zombie
		}
	}
	return nil
}

// WaitDrain gives the reader a moment to finish, so callers can report what the
// server printed instead of guessing from a write error.
func (c *stdioConn) WaitDrain(d time.Duration) int32 {
	select {
	case <-c.readDone:
	case <-time.After(d):
	}
	return c.noise.Load()
}

func (c *stdioConn) failAllPending() {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for k, ch := range c.pending {
		select {
		case ch <- rpcMessage{Error: &rpcError{Code: -32000, Message: "server exited"}}:
		default:
		}
		delete(c.pending, k)
	}
}

func suffixStderr(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return ": " + s
}

// ---------------------------------------------------------------- http

type httpConn struct {
	url       string
	headers   map[string]string
	client    *http.Client
	sessMu    sync.Mutex
	sessionID string
	idMu      sync.Mutex
	nextID    int64
}

// StartHTTP builds a streamable-HTTP MCP client. No connection is opened yet.
func StartHTTP(ctx context.Context, s Server) (*httpConn, error) {
	if s.URL == "" {
		return nil, fmt.Errorf("no url configured")
	}
	return &httpConn{
		url:     s.URL,
		headers: s.Headers,
		client:  &http.Client{}, // no fixed timeout: the caller context governs (doctor --timeout)
	}, nil
}

func (c *httpConn) do(ctx context.Context, payload any) ([]rpcMessage, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	c.sessMu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	c.sessMu.Unlock()
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.sessMu.Lock()
		c.sessionID = sid
		c.sessMu.Unlock()
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)
	}
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		return parseSSE(body), nil
	}
	var one rpcMessage
	if err := json.Unmarshal(body, &one); err == nil {
		return []rpcMessage{one}, nil
	}
	var many []rpcMessage
	if err := json.Unmarshal(body, &many); err == nil {
		return many, nil
	}
	return nil, fmt.Errorf("unparseable response (%d bytes)", len(body))
}

func parseSSE(body []byte) []rpcMessage {
	var out []rpcMessage
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var m rpcMessage
		if err := json.Unmarshal([]byte(payload), &m); err == nil {
			out = append(out, m)
		}
	}
	return out
}

func (c *httpConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.idMu.Lock()
	c.nextID++
	id := c.nextID
	c.idMu.Unlock()
	msg := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	msgs, err := c.do(ctx, msg)
	if err != nil {
		return nil, err
	}
	want := strconv.FormatInt(id, 10)
	for _, m := range msgs {
		if len(m.ID) == 0 || idKey(m.ID) != want {
			continue // notification or a different request's response
		}
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	}
	return nil, fmt.Errorf("no response frame for %s", method)
}

func (c *httpConn) Notify(ctx context.Context, method string, params any) error {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	_, err := c.do(ctx, msg)
	return err
}

func (c *httpConn) Close() error { return nil }

// Connect opens a caller for any transport.
func Connect(ctx context.Context, s Server) (Caller, error) {
	switch s.Transport {
	case TransportStdio:
		return StartStdio(ctx, s)
	case TransportHTTP, TransportSSE:
		return StartHTTP(ctx, s)
	default:
		return nil, fmt.Errorf("unsupported transport %q", s.Transport)
	}
}

// readLineBounded is ReadString('\n') with a hard cap.
func readLineBounded(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > max {
			return "", fmt.Errorf("frame too large: line exceeds %d bytes", max)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}
