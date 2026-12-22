package mcpscope

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DiffBaselines compares two accepted-surface snapshots. Unlike Diff (live
// results vs baseline) this works offline: commit a baseline per release and
// diff them in review.
func DiffBaselines(old, new Baseline) []Drift {
	var out []Drift
	for key, cur := range new.Servers {
		prev, ok := old.Servers[key]
		if !ok {
			out = append(out, Drift{Key: key, Server: cur.Server, Client: cur.Client,
				IsNew: true, Added: sortedKeys(cur.Tools)})
			continue
		}
		d := Drift{Key: key, Server: cur.Server, Client: cur.Client}
		for name, hash := range cur.Tools {
			if oldHash, had := prev.Tools[name]; !had {
				d.Added = append(d.Added, name)
			} else if oldHash != hash {
				d.Changed = append(d.Changed, name)
			}
		}
		for name := range prev.Tools {
			if _, still := cur.Tools[name]; !still {
				d.Removed = append(d.Removed, name)
			}
		}
		sort.Strings(d.Added)
		sort.Strings(d.Removed)
		sort.Strings(d.Changed)
		if d.HasChanges() {
			out = append(out, d)
		}
	}
	for key, prev := range old.Servers {
		if _, ok := new.Servers[key]; !ok {
			out = append(out, Drift{Key: key, Server: prev.Server, Client: prev.Client,
				IsGone: true, Removed: sortedKeys(prev.Tools)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// RenderDiffText is the terminal diff view: + added, - removed, ~ changed.
func RenderDiffText(drifts []Drift, oldLabel, newLabel string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  tool-surface diff\n  - %s\n  + %s\n\n", oldLabel, newLabel)
	if len(drifts) == 0 {
		b.WriteString("  no changes — tool surface identical\n")
		return b.String()
	}
	added, removed, changed := 0, 0, 0
	for _, d := range drifts {
		tag := ""
		if d.IsNew {
			tag = " (new server)"
		} else if d.IsGone {
			tag = " (gone)"
		}
		fmt.Fprintf(&b, "  %s%s\n", d.Key, tag)
		for _, t := range d.Added {
			fmt.Fprintf(&b, "    + %s\n", t)
			added++
		}
		for _, t := range d.Removed {
			fmt.Fprintf(&b, "    - %s\n", t)
			removed++
		}
		for _, t := range d.Changed {
			fmt.Fprintf(&b, "    ~ %s (description or schema changed)\n", t)
			changed++
		}
	}
	fmt.Fprintf(&b, "\n  %d server(s) changed · +%d added · -%d removed · ~%d changed\n",
		len(drifts), added, removed, changed)
	return b.String()
}

// WriteDiffHTML writes a self-contained diff report (no external assets).
func WriteDiffHTML(path string, drifts []Drift, oldLabel, newLabel string) (string, error) {
	var rows strings.Builder
	if len(drifts) == 0 {
		rows.WriteString(`<p class="ok">No changes — tool surface identical.</p>`)
	}
	for _, d := range drifts {
		tag := ""
		if d.IsNew {
			tag = ` <span class="tag new">new server</span>`
		} else if d.IsGone {
			tag = ` <span class="tag gone">gone</span>`
		}
		fmt.Fprintf(&rows, "<section><h2>%s%s</h2><ul>", html.EscapeString(d.Key), tag)
		for _, t := range d.Added {
			fmt.Fprintf(&rows, `<li class="add">+ %s</li>`, html.EscapeString(t))
		}
		for _, t := range d.Removed {
			fmt.Fprintf(&rows, `<li class="del">− %s</li>`, html.EscapeString(t))
		}
		for _, t := range d.Changed {
			fmt.Fprintf(&rows, `<li class="chg">~ %s <small>description or schema changed</small></li>`, html.EscapeString(t))
		}
		rows.WriteString("</ul></section>")
	}
	page := fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>mcpscope diff</title><style>
body{font:15px/1.55 -apple-system,system-ui,sans-serif;background:#0b0e14;color:#d6deeb;margin:0;padding:40px}
h1{font-size:22px}h2{font-size:16px;margin:28px 0 8px;color:#82aaff}
ul{list-style:none;padding:0;font-family:ui-monospace,monospace;font-size:14px}
.add{color:#7fdb8a}.del{color:#ff7a93}.chg{color:#ffcb6b}.ok{color:#7fdb8a}
.tag{font-size:11px;border:1px solid currentColor;border-radius:8px;padding:1px 7px}
.meta{color:#697098}small{color:#697098}
</style></head><body>
<h1>mcpscope · tool-surface diff</h1>
<p class="meta">− %s<br>+ %s<br>generated %s</p>
%s
</body></html>`, html.EscapeString(oldLabel), html.EscapeString(newLabel),
		time.Now().Format(time.RFC3339), rows.String())
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return path, os.WriteFile(path, []byte(page), 0o644)
}
