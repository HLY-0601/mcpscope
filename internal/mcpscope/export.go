package mcpscope

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ExportFilter narrows a capture export.
type ExportFilter struct {
	Tool        string // exact tool name, "" = all
	BlockedOnly bool
	ErrorsOnly  bool
	Since       time.Time // zero = no lower bound
	Until       time.Time // zero = no upper bound
}

func (f ExportFilter) match(ev Event) bool {
	if f.Tool != "" && ev.Tool != f.Tool {
		return false
	}
	if f.BlockedOnly && !ev.Blocked {
		return false
	}
	if f.ErrorsOnly && !ev.IsError {
		return false
	}
	if !f.Since.IsZero() && ev.TS < f.Since.UnixMilli() {
		return false
	}
	if !f.Until.IsZero() && ev.TS > f.Until.UnixMilli() {
		return false
	}
	return true
}

// FilterEvents applies an export filter.
func FilterEvents(events []Event, f ExportFilter) []Event {
	out := make([]Event, 0, len(events))
	for _, ev := range events {
		if f.match(ev) {
			out = append(out, ev)
		}
	}
	return out
}

// ExportCSV writes events as CSV for spreadsheets / audit review. Raw
// payloads are never exported: arguments may contain secrets.
func ExportCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"time", "dir", "kind", "method", "tool", "bytes", "duration_ms", "error", "blocked", "note"}); err != nil {
		return err
	}
	for _, ev := range events {
		ts := ""
		if ev.TS > 0 {
			ts = time.UnixMilli(ev.TS).Format(time.RFC3339)
		}
		row := []string{ts, ev.Dir, ev.Kind, csvSafe(ev.Method), csvSafe(ev.Tool),
			strconv.Itoa(ev.Bytes), strconv.FormatInt(ev.DurationMs, 10),
			strconv.FormatBool(ev.IsError), strconv.FormatBool(ev.Blocked), csvSafe(ev.Note)}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// ExportJSON writes events as a JSON array (raw payloads stripped).
func ExportJSON(w io.Writer, events []Event) error {
	slim := make([]Event, len(events))
	for i, ev := range events {
		ev.Raw = nil
		slim[i] = ev
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(slim)
}

// ParseExportTime accepts RFC3339 or a plain date (2006-01-02, local time).
func ParseExportTime(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", v, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("bad time %q (want 2006-01-02 or RFC3339)", v)
}

// csvSafe neutralizes spreadsheet formula injection: a tool name or note
// starting with = + - @ (or tab/CR) would execute as a formula when the
// audit log is opened in Excel/Sheets.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}
