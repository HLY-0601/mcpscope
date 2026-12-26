package mcpscope

import (
	"encoding/json"
	"sort"
)

// Config merge: the same server is usually copy-pasted into five client
// configs and drifts in each. `mcpscope merge` folds every discovered
// server into one mcpServers document (the .mcp.json shape most clients
// accept), deduping identical definitions and reporting name conflicts
// instead of silently picking one.

// MergeConflict is a server name defined differently by two clients.
type MergeConflict struct {
	Name    string   `json:"name"`
	Clients []string `json:"clients"`
	Kept    string   `json:"kept"` // client whose definition won
}

// MergeResult is the merged document plus what had to be decided.
type MergeResult struct {
	Document  map[string]any  `json:"document"` // {"mcpServers": {...}}
	Conflicts []MergeConflict `json:"conflicts,omitempty"`
	Deduped   int             `json:"deduped"` // identical copies folded away
}

// serverEntry reconstructs a client-config entry from a scanned Server.
// redact masks env/header values and secret-looking args (for sharing the
// merged file); without it the document is runnable as-is — and contains
// your API keys, so the CLI writes it 0600 and says so.
func serverEntry(s Server, redact bool) map[string]any {
	entry := map[string]any{}
	if s.Transport == TransportStdio || s.Command != "" {
		entry["command"] = s.Command
		if len(s.Args) > 0 {
			args := s.Args
			if redact {
				args = RedactArgs(args)
			}
			entry["args"] = args
		}
		if s.Cwd != "" {
			entry["cwd"] = s.Cwd
		}
	} else {
		u := s.URL
		if redact {
			u = RedactURL(u)
		}
		entry["url"] = u
	}
	if len(s.Env) > 0 {
		env := map[string]string{}
		for k, v := range s.Env {
			if redact {
				v = "***"
			}
			env[k] = v
		}
		entry["env"] = env
	}
	if len(s.Headers) > 0 {
		headers := map[string]string{}
		for k, v := range s.Headers {
			if redact {
				v = "***"
			}
			headers[k] = v
		}
		entry["headers"] = headers
	}
	if s.Disabled {
		entry["disabled"] = true
	}
	return entry
}

func entryFingerprint(entry map[string]any) string {
	data, _ := json.Marshal(entry)
	return string(data)
}

// MergeServers folds servers into one mcpServers document. priority lists
// clients in winning order for conflicts (earlier wins); unlisted clients
// rank after listed ones, alphabetically. Identical definitions under the
// same name dedupe regardless of which client declared them.
func MergeServers(servers []Server, priority []string, redact bool) MergeResult {
	rank := func(client string) int {
		for i, c := range priority {
			if c == client {
				return i
			}
		}
		return len(priority) + 1000
	}
	sorted := append([]Server(nil), servers...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := rank(sorted[i].Client), rank(sorted[j].Client)
		if ri != rj {
			return ri < rj
		}
		if sorted[i].Client != sorted[j].Client {
			return sorted[i].Client < sorted[j].Client
		}
		return sorted[i].Name < sorted[j].Name
	})

	merged := map[string]any{}
	keptBy := map[string]string{}    // name -> client that won
	keptPrint := map[string]string{} // name -> fingerprint kept
	conflictClients := map[string]map[string]bool{}
	res := MergeResult{}
	for _, s := range sorted {
		entry := serverEntry(s, redact)
		print := entryFingerprint(entry)
		if prev, ok := keptPrint[s.Name]; ok {
			if prev == print {
				res.Deduped++
				continue
			}
			if conflictClients[s.Name] == nil {
				conflictClients[s.Name] = map[string]bool{keptBy[s.Name]: true}
			}
			conflictClients[s.Name][s.Client] = true
			continue
		}
		merged[s.Name] = entry
		keptBy[s.Name] = s.Client
		keptPrint[s.Name] = print
	}
	names := make([]string, 0, len(conflictClients))
	for n := range conflictClients {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		clients := make([]string, 0, len(conflictClients[n]))
		for c := range conflictClients[n] {
			clients = append(clients, c)
		}
		sort.Strings(clients)
		res.Conflicts = append(res.Conflicts, MergeConflict{Name: n, Clients: clients, Kept: keptBy[n]})
	}
	res.Document = map[string]any{"mcpServers": merged}
	return res
}
