package mcpscope

import (
	"net/url"
	"regexp"
	"strings"
)

// Secret redaction for anything that leaves the machine or gets pasted into
// an issue: scan/doctor --json, baselines, audit evidence, terminal output.
// Env/header values were already redacted in MarshalJSON, but launch args
// (--api-key=..., --token ...) and URLs (?api_key=..., userinfo passwords)
// leaked straight through.

var reSecretName = regexp.MustCompile(`(?i)(api[-_]?key|access[-_]?token|auth|bearer|credential|passwd|password|private[-_]?key|secret|token)`)

func isSecretName(name string) bool {
	return reSecretName.MatchString(strings.TrimLeft(name, "-"))
}

// RedactArgs masks secret-looking argument values, keeping the shape of the
// launch line readable: --api-key=***, --token ***, API_SECRET=***.
func RedactArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
	out := make([]string, len(args))
	copy(out, args)
	for i, a := range out {
		if eq := strings.IndexByte(a, '='); eq > 0 && isSecretName(a[:eq]) {
			out[i] = a[:eq+1] + "***"
			continue
		}
		if strings.HasPrefix(a, "-") && isSecretName(a) && i+1 < len(out) && !strings.HasPrefix(out[i+1], "-") {
			out[i+1] = "***"
		}
		if strings.EqualFold(a, "bearer") && i+1 < len(out) {
			out[i+1] = "***"
		}
	}
	return out
}

// RedactURL masks userinfo passwords and secret-looking query parameters.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	q := u.Query()
	changed := false
	for k := range q {
		if isSecretName(k) {
			q.Set(k, "***")
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// RedactedDisplay is Display with secrets masked — the only form that may
// be stored (baseline) or printed.
func (s Server) RedactedDisplay() string {
	if s.Transport == TransportStdio {
		parts := append([]string{s.Command}, RedactArgs(s.Args)...)
		out := strings.Join(parts, " ")
		if out == "" {
			out = "(no command)"
		}
		return out
	}
	if s.URL == "" {
		return "(no url)"
	}
	return RedactURL(s.URL)
}
