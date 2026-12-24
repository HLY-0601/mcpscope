package mcpscope

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// configTarget is one place a client may keep MCP server definitions.
type configTarget struct {
	Client string
	Label  string
	Paths  []string
	// Key lists the JSON keys that may hold the server map, in priority order.
	Keys []string
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

func (t configTarget) candidates() []string {
	home := homeDir()
	appData := os.Getenv("APPDATA")
	var out []string
	for _, p := range t.Paths {
		switch {
		case strings.HasPrefix(p, "~/"):
			if home == "" {
				continue
			}
			out = append(out, filepath.Join(home, p[2:]))
		case strings.HasPrefix(p, "%APPDATA%/"):
			if appData == "" {
				continue
			}
			out = append(out, filepath.Join(appData, p[len("%APPDATA%/"):]))
		default:
			out = append(out, p)
		}
	}
	return out
}

// configTargets is the discovery matrix. Adding a client is one struct literal.
func configTargets() []configTarget {
	stdioKeys := []string{"mcpServers", "servers", "mcp", "context_servers"}
	return []configTarget{
		{
			Client: "claude-desktop",
			Label:  "Claude Desktop",
			Paths: []string{
				"~/Library/Application Support/Claude/claude_desktop_config.json",
				"%APPDATA%/Claude/claude_desktop_config.json",
				"~/.config/Claude/claude_desktop_config.json",
			},
			Keys: stdioKeys,
		},
		{
			Client: "claude-code",
			Label:  "Claude Code",
			Paths:  []string{"~/.claude.json", "~/.claude/settings.json"},
			Keys:   []string{"mcpServers"},
		},
		{
			Client: "cursor",
			Label:  "Cursor",
			Paths:  []string{"~/.cursor/mcp.json"},
			Keys:   stdioKeys,
		},
		{
			Client: "vscode",
			Label:  "VS Code",
			Paths: []string{
				"~/Library/Application Support/Code/User/settings.json",
				"%APPDATA%/Code/User/settings.json",
				"~/.config/Code/User/settings.json",
			},
			Keys: []string{"mcp.servers", "mcpServers"},
		},
		{
			Client: "windsurf",
			Label:  "Windsurf",
			Paths:  []string{"~/.codeium/windsurf/mcp_config.json"},
			Keys:   stdioKeys,
		},
		{
			Client: "cline",
			Label:  "Cline",
			Paths: []string{
				"~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
				"~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
			},
			Keys: []string{"mcpServers"},
		},
		{
			Client: "continue",
			Label:  "Continue",
			Paths:  []string{"~/.continue/config.json"},
			Keys:   []string{"mcpServers", "experimental.modelContextProtocolServers"},
		},
		{
			Client: "zed",
			Label:  "Zed",
			Paths:  []string{"~/.config/zed/settings.json"},
			Keys:   []string{"context_servers"},
		},
		{
			Client: "gemini-cli",
			Label:  "Gemini CLI",
			Paths:  []string{"~/.gemini/settings.json"},
			Keys:   []string{"mcpServers"},
		},
		{
			Client: "qwen-code",
			Label:  "Qwen Code",
			Paths:  []string{"~/.qwen/settings.json"},
			Keys:   []string{"mcpServers"},
		},
		{
			Client: "kiro",
			Label:  "Kiro",
			Paths:  []string{"~/.kiro/settings/mcp.json"},
			Keys:   []string{"mcpServers"},
		},
		{
			Client: "codex",
			Label:  "Codex",
			Paths:  []string{"~/.codex/config.toml"},
			Keys:   []string{"mcp_servers"},
		},
		{
			Client: "dsh",
			Label:  "DeepSeek Harness (dsh)",
			Paths:  []string{"~/.dsh/mcp.json", "~/.dsh/settings.json"},
			Keys:   stdioKeys,
		},
		{
			Client: "project",
			Label:  "Project (.mcp.json)",
			Paths:  []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"},
			Keys:   stdioKeys,
		},
	}
}

// Scan discovers every MCP server configured on this machine.
func Scan() ([]Server, []string, error) {
	var servers []Server
	var scanned []string
	for _, t := range configTargets() {
		for _, path := range t.candidates() {
			abs, err := filepath.Abs(path)
			if err != nil {
				continue
			}
			data, err := os.ReadFile(abs)
			if err != nil {
				continue
			}
			scanned = append(scanned, abs)
			var found []Server
			if strings.HasSuffix(strings.ToLower(abs), ".toml") {
				found, err = parseCodexTOML(t, abs, data)
			} else {
				found, err = parseConfigFile(t, abs, data)
			}
			if err != nil {
				continue
			}
			servers = append(servers, found...)
		}
	}
	// A config may match several keys (mcpServers + servers); keep one copy.
	seen := map[string]bool{}
	deduped := servers[:0]
	for _, s := range servers {
		k := s.Client + "\x00" + s.Name + "\x00" + s.ConfigPath
		if seen[k] {
			continue
		}
		seen[k] = true
		deduped = append(deduped, s)
	}
	servers = deduped
	sort.SliceStable(servers, func(i, j int) bool {
		if servers[i].Client != servers[j].Client {
			return servers[i].Client < servers[j].Client
		}
		return servers[i].Name < servers[j].Name
	})
	return servers, scanned, nil
}

func parseConfigFile(t configTarget, path string, data []byte) ([]Server, error) {
	// Strip a trailing comma / BOM that some editors leave behind.
	data = []byte(strings.TrimPrefix(string(data), "\ufeff"))
	var root map[string]any
	if err := json.Unmarshal(stripJSONC(data), &root); err != nil {
		return nil, err
	}
	var out []Server
	// Claude Code keeps per-project servers under projects.<path>.mcpServers.
	if projects, ok := root["projects"].(map[string]any); ok {
		for projPath, pv := range projects {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if m, ok := pm["mcpServers"].(map[string]any); ok {
				for name, ev := range m {
					if entry, ok := ev.(map[string]any); ok {
						if s, ok := normalizeServer(t, path, name, entry); ok {
							if s.Cwd == "" {
								s.Cwd = projPath
							}
							out = append(out, s)
						}
					}
				}
			}
		}
	}
	for _, key := range t.Keys {
		node := lookup(root, key)
		// Continue-style configs use an array of {name, command, ...}.
		if arr, ok := node.([]any); ok {
			for _, item := range arr {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := entry["name"].(string)
				if name == "" {
					continue
				}
				if s, ok := normalizeServer(t, path, name, entry); ok {
					out = append(out, s)
				}
			}
			continue
		}
		m, ok := node.(map[string]any)
		if !ok {
			continue
		}
		names := make([]string, 0, len(m))
		for name := range m {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			entry, ok := m[name].(map[string]any)
			if !ok {
				continue
			}
			if s, ok := normalizeServer(t, path, name, entry); ok {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// lookup supports dotted keys such as "mcp.servers".
func lookup(root map[string]any, key string) any {
	if v, ok := root[key]; ok {
		return v
	}
	parts := strings.Split(key, ".")
	var cur any = root
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[p]
		if !ok {
			return nil
		}
	}
	return cur
}

func normalizeServer(t configTarget, path, name string, entry map[string]any) (Server, bool) {
	s := Server{
		Name:       name,
		Client:     t.Client,
		ConfigPath: path,
		Env:        map[string]string{},
		Headers:    map[string]string{},
	}
	for _, k := range []string{"command", "cmd", "exec"} {
		if v, ok := entry[k].(string); ok && v != "" {
			s.Command = v
			break
		}
		// Zed wraps it: "command": {"path": "...", "args": [...], "env": {...}}
		if cm, ok := entry[k].(map[string]any); ok {
			if v, ok := cm["path"].(string); ok {
				s.Command = v
			}
			if arr, ok := cm["args"].([]any); ok {
				for _, a := range arr {
					if str, ok := a.(string); ok {
						s.Args = append(s.Args, str)
					}
				}
			}
			if m, ok := cm["env"].(map[string]any); ok {
				for ek, ev := range m {
					s.Env[ek] = toString(ev)
				}
			}
			break
		}
	}
	for _, k := range []string{"cwd", "workingDirectory", "working_directory"} {
		if v, ok := entry[k].(string); ok && v != "" {
			s.Cwd = v
			break
		}
	}
	for _, k := range []string{"args", "arguments"} {
		if arr, ok := entry[k].([]any); ok {
			for _, a := range arr {
				if str, ok := a.(string); ok {
					s.Args = append(s.Args, str)
				} else if num, ok := a.(float64); ok {
					s.Args = append(s.Args, trimFloat(num))
				}
			}
			break
		}
	}
	for _, k := range []string{"env", "environment"} {
		if m, ok := entry[k].(map[string]any); ok {
			for ek, ev := range m {
				s.Env[ek] = toString(ev)
			}
		}
	}
	for _, k := range []string{"url", "serverUrl", "httpUrl", "endpoint"} {
		if v, ok := entry[k].(string); ok && v != "" {
			s.URL = v
			break
		}
	}
	if m, ok := entry["headers"].(map[string]any); ok {
		for hk, hv := range m {
			s.Headers[hk] = toString(hv)
		}
	}
	if v, ok := entry["disabled"].(bool); ok && v {
		s.Disabled = true
	}
	if v, ok := entry["enabled"].(bool); ok && !v {
		s.Disabled = true
	}

	switch {
	case s.Command != "":
		s.Transport = TransportStdio
	case s.URL != "":
		low := strings.ToLower(s.URL)
		if strings.Contains(low, "/sse") {
			s.Transport = TransportSSE
		} else {
			s.Transport = TransportHTTP
		}
	default:
		if m, ok := entry["type"].(string); ok {
			switch Transport(strings.ToLower(m)) {
			case TransportSSE:
				s.Transport = TransportSSE
			case TransportHTTP, "streamable-http":
				s.Transport = TransportHTTP
			case TransportStdio:
				s.Transport = TransportStdio
			}
		}
	}
	expandServerEnv(&s)
	// Some clients wrap the real definition one level deep.
	if s.Command == "" && s.URL == "" {
		if inner, ok := entry["server"].(map[string]any); ok {
			return normalizeServer(t, path, name, inner)
		}
	}
	return s, true
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return trimFloat(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func trimFloat(f float64) string {
	// NB: trimming trailing zeros textually turns 100 into "1".
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// expandServerEnv resolves $VAR / ${VAR} / ${env:VAR} references the way the
// clients themselves do, so doctor launches what the client would launch.
func expandServerEnv(s *Server) {
	expand := func(v string) string {
		v = strings.ReplaceAll(v, "${env:", "${")
		return os.ExpandEnv(v)
	}
	s.Command = expand(s.Command)
	s.URL = expand(s.URL)
	s.Cwd = expand(s.Cwd)
	for i := range s.Args {
		s.Args[i] = expand(s.Args[i])
	}
	for k, v := range s.Env {
		s.Env[k] = expand(v)
	}
	for k, v := range s.Headers {
		s.Headers[k] = expand(v)
	}
}

// stripJSONC removes // and /* */ comments and trailing commas (VS Code and
// Zed settings are JSONC), respecting string literals.
func stripJSONC(data []byte) []byte {
	var out []byte
	inStr, esc := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			i--
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			// Drop the comma if the next non-space token closes a container.
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\r' || data[j] == '\n') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// parseCodexTOML reads Codex's ~/.codex/config.toml [mcp_servers.<name>]
// tables. Deliberately a small subset parser: string keys, string arrays and
// [mcp_servers.<name>.env] / .http_headers sub-tables — all Codex emits.
func parseCodexTOML(t configTarget, path string, data []byte) ([]Server, error) {
	servers := map[string]*Server{}
	var order []string
	get := func(name string) *Server {
		if s, ok := servers[name]; ok {
			return s
		}
		s := &Server{Name: name, Client: t.Client, ConfigPath: path,
			Env: map[string]string{}, Headers: map[string]string{}}
		servers[name] = s
		order = append(order, name)
		return s
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		parts := strings.Split(section, ".")
		if len(parts) < 2 || parts[0] != "mcp_servers" {
			continue
		}
		s := get(strings.Trim(parts[1], "\"'"))
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		unquote := func(v string) string {
			if u, err := strconv.Unquote(v); err == nil {
				return u
			}
			return strings.Trim(v, "\"'")
		}
		if len(parts) >= 3 && (parts[2] == "env" || parts[2] == "http_headers") {
			if parts[2] == "env" {
				s.Env[key] = unquote(val)
			} else {
				s.Headers[key] = unquote(val)
			}
			continue
		}
		switch key {
		case "command":
			s.Command = unquote(val)
		case "url":
			s.URL = unquote(val)
		case "cwd":
			s.Cwd = unquote(val)
		case "enabled":
			if val == "false" {
				s.Disabled = true
			}
		case "args":
			for _, item := range strings.Split(strings.Trim(val, "[]"), ",") {
				item = strings.TrimSpace(item)
				if item != "" {
					s.Args = append(s.Args, unquote(item))
				}
			}
		}
	}
	var out []Server
	for _, name := range order {
		s := servers[name]
		switch {
		case s.Command != "":
			s.Transport = TransportStdio
		case s.URL != "":
			s.Transport = TransportHTTP
		}
		expandServerEnv(s)
		out = append(out, *s)
	}
	return out, nil
}

// Platform returns a short OS/arch tag for reports.
func Platform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}
