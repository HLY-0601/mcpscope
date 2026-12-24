package mcpscope

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// parseTOML is a small but complete-enough TOML parser for config files:
// tables and dotted keys, inline tables, nested/multiline arrays, basic,
// literal and multiline (""" / ”') strings with escapes, integers with
// underscores and 0x/0o/0b prefixes, floats, booleans and datetimes (kept
// as strings). It exists so Codex's config.toml parses the way Codex wrote
// it, not the way a line splitter hopes it did. Zero dependencies, like
// everything else here.
func parseTOML(data []byte) (map[string]any, error) {
	p := &tomlParser{s: string(data)}
	root := map[string]any{}
	current := root
	for {
		p.skipSpaceAndComments(true)
		if p.eof() {
			return root, nil
		}
		if p.peek() == '[' {
			p.pos++
			arrayTable := false
			if p.peek() == '[' {
				arrayTable = true
				p.pos++
			}
			p.skipInlineSpace()
			keys, err := p.parseKeyPath()
			if err != nil {
				return nil, err
			}
			p.skipInlineSpace()
			if arrayTable {
				if !p.consume("]]") {
					return nil, p.errf("expected ]] to close array table")
				}
				parent := tomlEnsureTable(root, keys[:len(keys)-1])
				last := keys[len(keys)-1]
				var arr []any
				if existing, ok := parent[last].([]any); ok {
					arr = existing
				}
				elem := map[string]any{}
				parent[last] = append(arr, elem)
				current = elem
			} else {
				if !p.consume("]") {
					return nil, p.errf("expected ] to close table header")
				}
				current = tomlEnsureTable(root, keys)
			}
			if err := p.endOfLine(); err != nil {
				return nil, err
			}
			continue
		}
		keys, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipInlineSpace()
		if !p.consume("=") {
			return nil, p.errf("expected = after key")
		}
		p.skipInlineSpace()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		target := tomlEnsureTable(current, keys[:len(keys)-1])
		target[keys[len(keys)-1]] = val
		if err := p.endOfLine(); err != nil {
			return nil, err
		}
	}
}

func tomlEnsureTable(root map[string]any, keys []string) map[string]any {
	cur := root
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			// Array-of-tables: descend into the last element.
			if arr, isArr := cur[k].([]any); isArr && len(arr) > 0 {
				if last, isMap := arr[len(arr)-1].(map[string]any); isMap {
					cur = last
					continue
				}
			}
			next = map[string]any{}
			cur[k] = next
		}
		cur = next
	}
	return cur
}

type tomlParser struct {
	s   string
	pos int
}

func (p *tomlParser) eof() bool { return p.pos >= len(p.s) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.pos]
}

func (p *tomlParser) consume(lit string) bool {
	if strings.HasPrefix(p.s[p.pos:], lit) {
		p.pos += len(lit)
		return true
	}
	return false
}

func (p *tomlParser) errf(format string, args ...any) error {
	line := 1 + strings.Count(p.s[:p.pos], "\n")
	return fmt.Errorf("toml line %d: %s", line, fmt.Sprintf(format, args...))
}

func (p *tomlParser) skipInlineSpace() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

// skipSpaceAndComments skips whitespace, newlines (if asked) and comments.
func (p *tomlParser) skipSpaceAndComments(newlines bool) {
	for !p.eof() {
		c := p.s[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '\n' && newlines:
			p.pos++
		case c == '#':
			for !p.eof() && p.s[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *tomlParser) endOfLine() error {
	p.skipInlineSpace()
	if p.eof() {
		return nil
	}
	if p.peek() == '#' {
		p.skipSpaceAndComments(false)
	}
	if p.eof() {
		return nil
	}
	if p.peek() == '\r' {
		p.pos++
	}
	if p.peek() == '\n' {
		p.pos++
		return nil
	}
	return p.errf("unexpected trailing characters")
}

// parseKeyPath parses bare/quoted dotted keys: a.b."c d".'e'
func (p *tomlParser) parseKeyPath() ([]string, error) {
	var keys []string
	for {
		p.skipInlineSpace()
		if p.eof() {
			return nil, p.errf("expected key")
		}
		switch p.peek() {
		case '"', '\'':
			v, err := p.parseString()
			if err != nil {
				return nil, err
			}
			keys = append(keys, v)
		default:
			start := p.pos
			for !p.eof() {
				c := p.s[p.pos]
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
					p.pos++
				} else {
					break
				}
			}
			if p.pos == start {
				return nil, p.errf("expected key")
			}
			keys = append(keys, p.s[start:p.pos])
		}
		p.skipInlineSpace()
		if p.peek() == '.' {
			p.pos++
			continue
		}
		return keys, nil
	}
}

func (p *tomlParser) parseValue() (any, error) {
	if p.eof() {
		return nil, p.errf("expected value")
	}
	switch c := p.peek(); {
	case c == '"' || c == '\'':
		return p.parseString()
	case c == '[':
		return p.parseArray()
	case c == '{':
		return p.parseInlineTable()
	default:
		return p.parseScalar()
	}
}

func (p *tomlParser) parseArray() (any, error) {
	p.pos++ // [
	var out []any
	for {
		p.skipSpaceAndComments(true)
		if p.eof() {
			return nil, p.errf("unterminated array")
		}
		if p.peek() == ']' {
			p.pos++
			if out == nil {
				out = []any{}
			}
			return out, nil
		}
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipSpaceAndComments(true)
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == ']' {
			continue
		}
		return nil, p.errf("expected , or ] in array")
	}
}

func (p *tomlParser) parseInlineTable() (any, error) {
	p.pos++ // {
	out := map[string]any{}
	for {
		p.skipInlineSpace()
		if p.eof() {
			return nil, p.errf("unterminated inline table")
		}
		if p.peek() == '}' {
			p.pos++
			return out, nil
		}
		keys, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipInlineSpace()
		if !p.consume("=") {
			return nil, p.errf("expected = in inline table")
		}
		p.skipInlineSpace()
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		target := tomlEnsureTable(out, keys[:len(keys)-1])
		target[keys[len(keys)-1]] = v
		p.skipInlineSpace()
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == '}' {
			continue
		}
		return nil, p.errf("expected , or } in inline table")
	}
}

// parseString handles basic, literal and both multiline forms.
func (p *tomlParser) parseString() (string, error) {
	quote := p.peek()
	// Multiline?
	if strings.HasPrefix(p.s[p.pos:], strings.Repeat(string(quote), 3)) {
		p.pos += 3
		// A newline right after the opening delimiter is trimmed.
		if p.peek() == '\r' {
			p.pos++
		}
		if p.peek() == '\n' {
			p.pos++
		}
		var b strings.Builder
		for {
			if p.eof() {
				return "", p.errf("unterminated multiline string")
			}
			if strings.HasPrefix(p.s[p.pos:], strings.Repeat(string(quote), 3)) {
				p.pos += 3
				// Up to two extra quotes belong to the string content.
				for i := 0; i < 2 && p.peek() == quote; i++ {
					b.WriteByte(quote)
					p.pos++
				}
				return b.String(), nil
			}
			c := p.s[p.pos]
			if quote == '"' && c == '\\' {
				// Line-ending backslash: skip it and all following whitespace.
				rest := p.s[p.pos+1:]
				trimmed := strings.TrimLeft(rest, " \t")
				if strings.HasPrefix(trimmed, "\r\n") || strings.HasPrefix(trimmed, "\n") {
					p.pos = len(p.s) - len(strings.TrimLeft(trimmed, " \t\r\n"))
					continue
				}
				r, err := p.parseEscape()
				if err != nil {
					return "", err
				}
				b.WriteString(r)
				continue
			}
			b.WriteByte(c)
			p.pos++
		}
	}
	p.pos++ // opening quote
	var b strings.Builder
	for {
		if p.eof() || p.peek() == '\n' {
			return "", p.errf("unterminated string")
		}
		c := p.s[p.pos]
		if c == quote {
			p.pos++
			return b.String(), nil
		}
		if quote == '"' && c == '\\' {
			r, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			b.WriteString(r)
			continue
		}
		b.WriteByte(c)
		p.pos++
	}
}

func (p *tomlParser) parseEscape() (string, error) {
	p.pos++ // backslash
	if p.eof() {
		return "", p.errf("unterminated escape")
	}
	c := p.s[p.pos]
	p.pos++
	switch c {
	case 'b':
		return "\b", nil
	case 't':
		return "\t", nil
	case 'n':
		return "\n", nil
	case 'f':
		return "\f", nil
	case 'r':
		return "\r", nil
	case 'e':
		return "\x1b", nil
	case '"':
		return "\"", nil
	case '\\':
		return "\\", nil
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.pos+n > len(p.s) {
			return "", p.errf("short unicode escape")
		}
		code, err := strconv.ParseInt(p.s[p.pos:p.pos+n], 16, 32)
		if err != nil || !utf8.ValidRune(rune(code)) {
			return "", p.errf("bad unicode escape")
		}
		p.pos += n
		return string(rune(code)), nil
	}
	return "", p.errf("unknown escape \\%c", c)
}

// parseScalar reads booleans, numbers and datetimes (kept as strings).
func (p *tomlParser) parseScalar() (any, error) {
	start := p.pos
	for !p.eof() {
		c := p.s[p.pos]
		if c == '\n' || c == '#' || c == ',' || c == ']' || c == '}' {
			break
		}
		p.pos++
	}
	raw := strings.TrimSpace(p.s[start:p.pos])
	if raw == "" {
		return nil, p.errf("expected value")
	}
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	clean := strings.ReplaceAll(raw, "_", "")
	// Integers: decimal, hex, octal, binary.
	for _, prefix := range []struct {
		p    string
		base int
	}{{"0x", 16}, {"0o", 8}, {"0b", 2}} {
		if strings.HasPrefix(clean, prefix.p) {
			if n, err := strconv.ParseInt(clean[2:], prefix.base, 64); err == nil {
				return n, nil
			}
		}
	}
	if n, err := strconv.ParseInt(clean, 10, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(clean, 64); err == nil &&
		!strings.ContainsAny(raw, "TtZz:") { // not a datetime fragment
		return f, nil
	}
	// Datetime or bare token: keep verbatim.
	return raw, nil
}
