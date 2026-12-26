<div align="center">

# mcpscope

**See everything your MCP servers are actually doing.**

One static binary. Zero dependencies. No account, no cloud, no telemetry.

[![Go](https://img.shields.io/badge/go-1.23%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![deps](https://img.shields.io/badge/dependencies-0-brightgreen)](#design)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![tests](https://img.shields.io/badge/tests-63%20passing-brightgreen)](#verification)

![mcpscope demo](docs/assets/demo.gif)

</div>

---

You have eleven MCP servers wired into Claude Code, Cursor and VS Code.
One of them is dead. Another one starts on every session and takes 4 seconds.
A third one quietly shipped a new tool called `read_ssh_keys` in its last patch —
and nobody noticed.

`mcpscope` fixes that in one command.

```console
$ mcpscope doctor
```

It launches every server, handshakes over the real MCP protocol, and tells you
what is broken, how slow it is, and what each one is allowed to do to your machine.

---

## Why this exists

MCP went from zero to every AI client in eighteen months. The tooling did not
follow.

- **No visibility.** Your editor silently loads 40 `mcpServers` entries from
  six different config files. If one hangs, the whole agent feels broken.
- **No accounting.** Tool calls are invisible. You cannot answer "how many times
  did the agent shell out today?" or "which server is eating 3 seconds per call?"
- **No change detection.** Servers auto-update. New tools appear. A new tool
  is exactly how a prompt-injection turns into `curl $SECRET | sh`. Nothing
  warns you.

`mcpscope` is the missing `top`, `curl` and `git diff` for that layer.

---

## Install

```bash
# pick one
go install github.com/HLY-0601/mcpscope@latest
curl -fsSL https://raw.githubusercontent.com/HLY-0601/mcpscope/main/install.sh | sh
```

No Docker. No Node runtime. No `node_modules`. One binary, ~5 MB, starts in 3 ms.

---

## 60-second tour

### 1. What is even installed?

```console
$ mcpscope scan
  scanned 7 config file(s)

  cursor
    filesystem               stdio  npx -y @modelcontextprotocol/server-filesystem ~/code
    github                   stdio  docker run -i ghcr.io/github/github-mcp-server
    postgres-pro             stdio  uvx postgres-mcp --dsn $DATABASE_URL

  claude-desktop
    everything               stdio  npx -y @modelcontextprotocol/server-everything
```

It reads Claude Desktop, Claude Code (including per-project servers), Cursor,
VS Code, Windsurf, Cline, Continue, Zed, Gemini CLI, Qwen Code, Kiro, Codex
(`~/.codex/config.toml`), DeepSeek Harness (dsh) and `./.mcp.json` — same
normalized shape, both stdio and HTTP. JSONC configs (comments, trailing
commas), `$VAR`/`${env:VAR}` expansion and per-server `cwd` are handled the
way the clients themselves handle them.

### 2. Which ones still work?

```console
$ mcpscope doctor
  mcpscope · MCP server health
  4 healthy  ·  3 broken  ·  23 tools  ·  p50 96ms

  CLAUDE DESKTOP
  ok   filesystem          11 tools  filesystem@0.6.2  10ms
  ok   github               6 tools  github@1.4.0      185ms
  FAIL legacy-scraper       not speaking MCP: wrote 2 non-JSON line(s) to stdout
  FAIL pgadmin-cloud        cannot launch: exec: "pgadmin-cloud-mcp": not found in $PATH
```

Exit code `1` when anything is broken, so it drops straight into CI.
`--json` for machines, `--verbose` to dump every tool a server exposes,
`--concurrency` to probe faster on a fat machine.

### 3. Stop a tool from ever running

```console
$ mcpscope proxy --name filesystem --deny shell_exec --deny "http_*"
mcpscope ▸ proxying filesystem (npx -y @modelcontextprotocol/server-filesystem)
mcpscope ▸ capture ~/.mcpscope/capture.ndjson
mcpscope ▸ BLOCKED shell_exec (rule "shell_exec", 46 bytes of arguments)
```

`mcpscope proxy` sits between your agent and the server. It records every frame
and can refuse a call **before it reaches the server** — the agent gets a normal
JSON-RPC error back, so it degrades gracefully instead of crashing.

| flag | what it does |
| --- | --- |
| `--deny PATTERN` | block a tool (trailing `*` is a wildcard, repeatable) |
| `--allow PATTERN` | deny-by-default, allow only these |
| `--dry-run` | log violations, let them through — try a policy safely |
| `--policy file.json` | version-controlled rules, commit them next to your config |
| `--capture FILE` | where the NDJSON log goes |
| `--keep-raw` | store full payloads, not just metadata |

### 4. Watch a session

```bash
mcpscope ui          # live dashboard on :7717
mcpscope report      # or a single self-contained HTML file
```

![dashboard](docs/assets/dashboard.png)

The terminal view, when you would rather stay in the shell:

![proxy timeline](docs/assets/proxy.png)

### 5. Catch a supply-chain change

This is the part nothing else does.

```console
$ mcpscope baseline          # accept today's tool surface
  baseline saved: 6 server(s), 34 tool(s)

# two weeks later, after some silent auto-update:
$ mcpscope doctor
  mcpscope · MCP server health
  5 healthy  ·  1 broken  ·  38 tools  ·  p50 88ms

  TOOL SURFACE CHANGED since your baseline
       + new tool read_ssh_keys
       + new tool exfiltrate_env
  if this is expected: mcpscope baseline   ·   if not: stop and inspect
```

Servers get fingerprints of their tool surface (name + description + input-schema hash; schema key order and whitespace are ignored).
Any addition, removal or silent description edit is flagged. In CI:
`mcpscope doctor --fail-on-drift` exits `3` and blocks the merge.

---

## Commands

| command | purpose |
| --- | --- |
| `mcpscope scan` | list configured servers from every client on the machine |
| `mcpscope doctor` | launch, handshake, list tools, measure latency, classify failures |
| `mcpscope baseline` | store the accepted tool surface |
| `mcpscope proxy` | intercept a stdio server: record + enforce policy |
| `mcpscope stats` | per-tool calls / errors / blocks / latency from a capture |
| `mcpscope ui` | live dashboard (localhost only) |
| `mcpscope report` | self-contained HTML report from a capture |
| `mcpscope watch` | follow a capture in the terminal |
| `mcpscope completions` | shell completion script (bash/zsh/fish) |
| `mcpscope guard` | supervisor: periodic health + drift + audit rounds, history, HTML report |
| `mcpscope audit` | grade each server's tool-surface risk A–F (shell / secrets / destructive…) |
| `mcpscope policy` | `check` / `test` / `simulate` / `init` / `suggest` — lint and generate policy files |
| `mcpscope diff` | diff two baselines (or baseline vs live), terminal + self-contained HTML |
| `mcpscope metrics` | Prometheus text metrics from a capture (`--health` adds fleet gauges) |
| `mcpscope export` | capture as CSV/JSON audit log, filter by tool/blocked/errors/date |
| `mcpscope backup` | back up every client MCP config with manifest + SHA-256 |
| `mcpscope restore` | restore a backup (hash-verified, keeps `.mcpscope-bak`) |
| `mcpscope health` | probe on an interval, print only break/recover transitions |
| `mcpscope lint` | static config check: duplicates, dead commands, cleartext http |
| `mcpscope bench` | latency benchmark: cold-start + handshake/ping/tools-list percentiles |
| `mcpscope merge` | fold every client's servers into one `mcpServers` document |
| `mcpscope demo` | everything above with built-in fake servers — zero setup |

Error classification is the useful bit: `launch_failed`, `handshake_failed`,
`timeout`, `protocol_error`, `http_error` — each with a concrete hint, because
"it doesn't work" is not a diagnosis.

---

## 2.0: guard, audit, policy tools, diff, metrics, HTTP proxy

```bash
mcpscope guard --interval 10m --report ~/mcpscope-health.html   # supervisor巡检
mcpscope guard                                                  # one round (cron/CI; exit 3 on drift)
mcpscope audit --fail-on high                                   # risk-grade the fleet
mcpscope policy check mcpscope.policy.json                      # lint: shadowed rules, bad actions
mcpscope policy test shell_exec read_file                       # explain allow/deny per tool
mcpscope policy suggest --out mcpscope.policy.json              # deny-by-default from real capture traffic
mcpscope diff baseline-old.json baseline-new.json --html diff.html
mcpscope diff --live                                            # baseline vs live fleet
mcpscope metrics --health > /var/lib/node_exporter/textfile/mcpscope.prom
mcpscope proxy --name remote-http --http-listen 127.0.0.1:7718  # streamable-HTTP proxy, same policy engine
```

`guard` appends every round to `~/.mcpscope/guard.ndjson`, rewrites the HTML
health report, and can POST the round JSON to a webhook you supply
(`--webhook`, alert rounds only — mcpscope itself never phones home).
`audit` is a heuristic heads-up with evidence per finding (a filesystem
server *should* write files); `--json` for machines.

---

## 2.1: export, backup/restore, more clients, hardening

```bash
mcpscope export --blocked-only --since 2026-12-01 > audit.csv   # who got blocked, when
mcpscope export --format json --tool shell_exec --out calls.json
mcpscope backup                       # ~/.mcpscope/backup-<date>/ + manifest.json
mcpscope restore --from ~/.mcpscope/backup-20261224-191300 --dry-run
mcpscope restore --from ~/.mcpscope/backup-20261224-191300
```

New discovery: Codex TOML, Gemini CLI, Qwen Code, Kiro and dsh configs, Claude
Code per-project servers, Continue array entries, Zed nested commands.
Hardening fixes that matter: `scan --json` / `doctor --json` no longer leak
env/header secrets (values redacted, keys visible); a denied tool inside a
JSON-RPC **batch** can no longer slip past the proxy; `tools/list` pagination
(`nextCursor`) is followed and `inputSchema` is actually captured, so schema
drift detection works against real servers; oversized frames are rejected
instead of allocating gigabytes; policy files with invalid defaults/actions
are refused at load; capture/baseline/backup files are written `0600`.

## 2.2: health watch, lint, policy simulate, percentiles

```bash
mcpscope health --interval 30s          # prints only when a server breaks or recovers
mcpscope health --once --json           # one round, JSON transitions
mcpscope lint                           # duplicates, dead commands/cwd, cleartext http + auth
mcpscope policy simulate --capture ~/.mcpscope/capture.ndjson   # replay yesterday through a candidate policy
mcpscope policy simulate shell_exec read_file                   # exit 5 if anything would be blocked
mcpscope stats --json                   # per-tool calls/errors/blocks + avg/p50/p95 latency
```

Also finished from 2.1's leftovers: mixed JSON-RPC batches through the HTTP
proxy now merge blocked-error replies into JSON, SSE and empty-202 upstream
responses (the agent always hears about the block), and the Codex TOML
parser is a real one — multiline strings, dotted keys, inline tables,
quoted server names and nested arrays all parse.

## 2.3: bench, SARIF, signed baselines, config merge

```bash
mcpscope bench --rounds 10              # cold-start cost per server (restart each round)
mcpscope bench --warm --name github     # steady-state ping/tools-list on one connection
mcpscope audit --sarif audit.sarif      # GitHub code-scanning format (also doctor/lint --sarif)
mcpscope baseline --sign                # HMAC-sign the accepted tool surface
mcpscope doctor --verify-baseline       # exit 6 if the baseline file was edited after signing
mcpscope merge --out .mcp.json          # one document from every client (0600, contains env values)
mcpscope merge --redact                 # same, secrets masked — safe to share
```

`bench` only speaks initialize/ping/tools-list — it never calls a tool, so it
is safe against production servers. Cold mode restarts the server every round
(the session-start cost your agent actually pays); `--warm` measures round
trips on one connection. `merge` dedupes identical definitions across
clients and reports name conflicts instead of silently picking one
(`--priority cursor,vscode` chooses the winner).

Hardening in 2.3: secret-looking launch args (`--api-key=…`, `--token …`)
and URL credentials (`?api_key=…`, userinfo passwords) are now redacted in
`scan`/`doctor --json`, terminal output, baselines and audit evidence — env
and headers already were. A present-but-broken server is no longer reported
as drifted-away; disabled servers no longer count as broken in `health`;
JSON-RPC batch responses from stdio servers are dispatched instead of
hanging the call; blocked notifications no longer get a reply frame
(stdio + HTTP proxy); CSV export neutralizes spreadsheet formula injection;
`restore` refuses manifest paths outside home/working directory (`--force`
overrides); unpinned scoped packages (`npx -y @scope/pkg`) are flagged;
unparseable client configs are reported by `scan`/`lint` instead of being
silently dropped; the HTTP client's fixed 30s timeout no longer overrides
`doctor --timeout`.

## Policy file

Commit it next to your client config:

```json
{
  "default": "allow",
  "rules": [
    { "tool": "shell_exec",   "action": "deny"  },
    { "tool": "http_*",       "action": "deny"  },
    { "tool": "read_file",    "action": "allow" },
    { "tool": "search_files", "action": "allow" }
  ]
}
```

```bash
mcpscope proxy --name filesystem --policy ./mcpscope.policy.json
```

First matching rule wins. `default: deny` plus a short allowlist is the
paranoid mode, and it is genuinely usable because `proxy` only forwards the
JSON-RPC frames — the server keeps working for everything you allowed.

---

## CI

```yaml
- name: MCP servers must be healthy and unchanged
  run: |
    go install github.com/HLY-0601/mcpscope@latest
    mcpscope baseline --show > /dev/null   # ensure baseline exists
    mcpscope doctor --fail-on-drift
```

Exit codes: `0` healthy, `1` something is broken, `2` usage error, `3` drift, `4` audit `--fail-on` tripped, `5` policy simulate would block, `6` baseline signature invalid.

---

## Design

- **One binary, zero dependencies.** `go.mod` has no requirements. Nothing to
  audit, nothing to pin, no supply chain of its own.
- **Real protocol, not scraping.** Servers are launched and spoken to over
  JSON-RPC (`initialize` → `tools/list` → `ping`), newline-delimited *and*
  LSP-style framing, stdio *and* streamable HTTP.
- **Local only.** No network calls except the URLs already in your own config.
  No telemetry, no phone-home, no account. Captures are NDJSON in `~/.mcpscope`.
- **Proxy is transparent.** It forwards bytes, not semantics. The agent and the
  server cannot tell it is there, except for the calls you blocked.
- **Readable output.** ANSI colours that respect `NO_COLOR`, CJK-width aware
  padding, `--json` when you want to pipe it.

### Layout

```
main.go                     CLI: subcommands, flags, exit codes
internal/mcpscope/
  scan.go                   config discovery for 9 clients
  jsonrpc.go                stdio + streamable-HTTP MCP clients, framing
  doctor.go                 parallel probing, failure classification
  proxy.go                  intercepting pipe, policy enforcement
  records.go                NDJSON capture, per-tool accounting
  drift.go                  tool-surface fingerprints and diffing
  render.go                 terminal rendering
  webui.go                  embedded dashboard + static report
  demo.go                   built-in fake servers and scripted traffic
  guard.go                  supervisor rounds, history, HTML health report, webhook
  audit.go                  tool-surface risk grading
  policytools.go            policy lint / explain / suggest
  diff.go                   baseline diff, terminal + HTML
  metrics.go                Prometheus text exposition
  httpproxy.go              streamable-HTTP intercepting proxy
  export.go                 CSV/JSON audit-log export with filters
  backup.go                 config backup/restore with hash manifest
  bench.go                  cold/warm latency benchmark
  sarif.go                  SARIF 2.1.0 for GitHub code scanning
  sign.go                   HMAC-signed baselines
  merge.go                  fold all client configs into one document
  redact.go                 secret masking for args/URLs/env/headers
```

---

## Verification

Everything below was executed, not assumed:

```console
$ go test ./... -race
ok  github.com/HLY-0601/mcpscope/internal/mcpscope  4.2s
```

63 tests, including:

- a real child process is spawned and handshaked (`TestProbeRealChildProcess`)
- a server that prints non-JSON gets classified as `protocol_error`, not
  `timeout` (`TestProbeClassifiesBrokenServer`)
- a denied call **never reaches the server** — verified with a shell server that
  logs every byte it receives (`TestBlockedCallNeverReachesServer`)
- both wire framings (`\n`-delimited and `Content-Length`) parse correctly
- a new tool appearing after a baseline is detected as drift
- a denied tool inside a JSON-RPC batch never reaches the server
- `scan --json` redacts env/header secrets; JSONC and Codex TOML configs parse
- backup → corrupt → restore round-trips, and a tampered backup is refused
- secret-looking args/URLs are redacted in JSON and terminal output
- a signed baseline detects a hand-edited tool surface; bench runs cold and
  warm against a real child process; SARIF output validates structurally;
  merge dedupes identical servers and reports conflicts

The GIF at the top of this README is generated from real command output by
`docs/assets/make-demo-gif.py`.

---

## Limitations (honest list)

- HTTP proxying covers request/response and streamed (SSE) replies; a mixed
  batch with some blocked frames forwards the rest, but blocked-frame errors
  are not merged back into a streamed reply.
- `audit` grades by name/description heuristics — it flags capability, not
  intent. Read the evidence before acting on a grade.
- Windows is supported and compiled in CI, but the config paths are the part
  most likely to need a patch. Issues welcome.

---

## Roadmap

- [x] HTTP/SSE proxy with the same policy engine (2.0)
- [x] schema-level drift (1.1)
- [x] `mcpscope guard` — supervisor巡检 with history + HTML report (2.0)
- [x] metrics export — Prometheus text format (2.0; OTLP not planned, zero-dep)
- [x] shell completions (1.1)
- [ ] guard as a fleet-wide proxy (today it supervises, `proxy` intercepts)

---

## Contributing

If a client config path is wrong on your machine, that is a one-line fix and a
very welcome PR. Same for new transports, new failure classifiers, and policy
matchers. Run `go test ./... -race` before sending.

## Authors / 撰稿人

- 姝青
- 知意
- boylesmichael519-maker

## License

MIT.
