# wiretrim

Zero-dependency local HTTP proxy that cuts coding agent token burn without breaking prompt caching, redacts leaked secrets before they leave your machine, and gives you a live DevTools dashboard at `/_ui/`.

Works with Claude Code, Cursor, Codex, and Anthropic/OpenAI SDKs.

![wiretrim demo](docs/demo.gif)

## Install

### One-line shell install (Linux / macOS, uses GitHub Releases)

```sh
curl -fsSL https://raw.githubusercontent.com/Dasmat13/wiretrim/main/install.sh | sh
```

### Go install

```sh
go install github.com/Dasmat13/wiretrim/cmd/wiretrim@latest
```

### Build from source (Go 1.24+, stdlib only)

```sh
git clone https://github.com/Dasmat13/wiretrim.git
cd wiretrim
go build -o wiretrim ./cmd/wiretrim
```

## Quickstart

Wrap any agent in one command (starts an isolated proxy on localhost, sets `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL`, and prints session savings on exit):

```sh
wiretrim run -- claude
# or with a hard USD session cap
wiretrim run --budget 5.00 -- codex
```

Or run the proxy standalone in a separate terminal:

```sh
wiretrim
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

Open `http://127.0.0.1:8787/_ui/` for the live waterfall, context breakdown (`System` vs `Tools/MCP` vs `Tool Logs` vs `Chat`), before/after diffs, and live mode toggles (`Safe`, `Aggressive`, `Observe` dry-run, `Off`).

## Benchmarks on real agent sessions

Measured locally with `./wiretrim bench --sessions --limit 30` across 30 recent real Codex `.jsonl` coding sessions (`2,178,171` total context tokens, `1,562,895` tool output tokens):

```text
wiretrim session bench (aggressive mode, 30 real sessions)
--------------------------------------------------------------
Total context tokens:  2178171 -> 1736455
Total tokens saved:    441716 (20.3%)
Tool output tokens:    1562895 -> 1126532 (-27.9%)
Est. final-turn USD:   $0.5857 saved

Reducers:
  aggressive_cap   -416020 tok  (153x)
  ansi_strip       - 13835 tok  (10x)
  dup_dedup        -  3798 tok  (29x)
  lockfile_trim    -  2593 tok  (5x)
  license_trim     -  1838 tok  (14x)
  json_minify      -  1471 tok  (130x)
  log_compact      -   929 tok  (2x)
  base64_blob      -   670 tok  (1x)
  whitespace_trim  -   460 tok  (48x)
  repeat_collapse  -   114 tok  (1x)

Secrets detected across logs: 6
  ENV_SECRET       x6
```

- In `safe` mode (never truncates source reads), `wiretrim` still trimmed `20,266` pure-boilerplate tokens across those 30 sessions and flagged the same `6` leaked `ENV_SECRET` hits.
- On noisy multi-turn test/kubectl/lockfile workloads (`./wiretrim bench`), `safe` mode cut `3124 -> 1286` tokens (`58.8%`).

You can benchmark your own local Claude Code / Codex logs right away without uploading anything:

```sh
wiretrim bench --sessions
wiretrim bench --sessions --mode aggressive
```

## Try it without an API key

Replay realistic multi-turn Anthropic + OpenAI traffic against a built-in mock upstream and inspect `/_ui/`:

```sh
wiretrim demo
```

## How it works

Naive proxies break Anthropic/OpenAI prefix prompt caching when they rewrite old turns differently on turn N+1. `wiretrim` applies deterministic passes in strict `0..N` message order, so earlier turns produce the exact same bytes on every request.

- **Pre-flight secret firewall (`--redact`, on by default):** Masks PEM private keys, Anthropic/OpenAI/GitHub/AWS/Slack/Stripe/Google keys, JWTs, DB DSN passwords, and `.env` secrets with deterministic `[REDACTED:KIND#hash]` placeholders before requests leave localhost.
- **`log_compact`:** Collapses passing `go test`, `pytest`, `jest`, `cargo`, and install progress runs while keeping errors, panics, stack traces, and surrounding context verbatim.
- **`json_minify`:** Minifies pretty JSON, shrinks inner MCP `content[].text` blobs, and folds uniform object arrays (`>= 8` rows, `>= 4` keys) into valid compact `_wiretrim_table` JSON.
- **`dup_dedup`:** Replaces repeated unchanged context blocks (`>= 600` chars) with a compact back-reference to the earlier turn.
- **`lockfile_trim` & `license_trim`:** Trims `go.sum` / `package-lock.json` / `Cargo.lock` dumps, lockfile `git diff` hunks (leaving code hunks untouched), and repeated Apache/MIT/BSD file headers.
- **`ansi_strip` / `repeat_collapse` / `base64_blob`:** Strips ANSI escape sequences, `\r` spinner overwrites, consecutive duplicate lines, and base64 blobs.
- **Spend cap (`--budget`):** Optional USD session circuit breaker returning HTTP 429 when reached. `/v1/messages/count_tokens` is trimmed for accurate sizing without billing against your budget.

## CLI reference

```text
wiretrim [serve] [flags]      Start local proxy + DevTools UI
wiretrim run [flags] -- cmd   Run agent command with proxy auto-wired
wiretrim demo [--loop]        Start proxy with mock upstream and replay live turns
wiretrim bench [file.json]    Benchmark built-in sample or a captured JSON request
wiretrim bench --sessions     Measure savings across local Claude Code / Codex logs
wiretrim env                  Print ANTHROPIC_BASE_URL / OPENAI_BASE_URL exports
```

Common flags (`serve` / `run`):

```text
  --listen               Listen host:port (serve default 127.0.0.1:8787, run default 127.0.0.1:0)
  --mode                 safe | aggressive | observe | off (default safe)
  --redact               Redact credentials before leaving localhost (default true)
  --budget               Optional USD session spend cap (0 disables)
  --anthropic-upstream   Default https://api.anthropic.com
  --openai-upstream      Default https://api.openai.com
  --no-ui                Disable /_ui/ dashboard
```
