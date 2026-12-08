// Command wiretrim runs a local prefix-cache-safe LLM compression proxy,
// pre-flight secret firewall, and context bloat DevTools UI.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Dasmat13/wiretrim/internal/proxy"
	"github.com/Dasmat13/wiretrim/internal/schema"
	"github.com/Dasmat13/wiretrim/internal/store"
	"github.com/Dasmat13/wiretrim/internal/ui"
)

var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		return runServe(nil)
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "run":
		return runWrap(args[1:])
	case "demo":
		return runDemo(args[1:])
	case "bench":
		return runBench(args[1:])
	case "env":
		return runEnv(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("wiretrim %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		// Treat leading flags (`wiretrim --listen :9000`) as `serve`.
		if strings.HasPrefix(args[0], "-") {
			return runServe(args)
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", envOr("WIRETRIM_LISTEN", "127.0.0.1:8787"), "listen address")
	anthUp := fs.String("anthropic-upstream", envOr("WIRETRIM_ANTHROPIC_UPSTREAM", "https://api.anthropic.com"), "Anthropic upstream URL")
	oaiUp := fs.String("openai-upstream", envOr("WIRETRIM_OPENAI_UPSTREAM", "https://api.openai.com"), "OpenAI upstream URL")
	modeStr := fs.String("mode", envOr("WIRETRIM_MODE", "safe"), "compression mode: safe, aggressive, observe, off")
	redact := fs.Bool("redact", true, "redact leaked secrets before forwarding")
	budget := fs.Float64("budget", 0, "optional USD session spend limit (0 disables)")
	noUI := fs.Bool("no-ui", false, "disable embedded web dashboard at /_ui/")
	quiet := fs.Bool("quiet", false, "suppress per-turn terminal logs")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode := store.Mode(strings.ToLower(strings.TrimSpace(*modeStr)))
	if !store.ValidMode(mode) {
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected safe, aggressive, observe, off)\n", *modeStr)
		return 2
	}

	st := store.New(store.Config{
		Mode:          mode,
		RedactSecrets: *redact,
		BudgetUSD:     *budget,
	}, 200)

	var uiHandler http.Handler
	if !*noUI {
		uiHandler = ui.Handler()
	}

	onTurn := func(ev store.TurnEvent) {
		if *quiet {
			return
		}
		printTurnLine(ev, st.Snapshot().Stats)
	}

	h, err := proxy.New(proxy.Options{
		AnthropicUpstream: *anthUp,
		OpenAIUpstream:    *oaiUp,
		Store:             st,
		UIHandler:         uiHandler,
		OnTurn:            onTurn,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim: %v\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim: listen %s: %v\n", *listen, err)
		return 1
	}

	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
	}

	baseURL := "http://" + ln.Addr().String()
	fmt.Printf("wiretrim %s listening on %s  [mode=%s  redact=%v]\n", version, baseURL, mode, *redact)
	if !*noUI {
		fmt.Printf("  DevTools UI:  %s/_ui/\n", baseURL)
	}
	fmt.Printf("  Claude Code:  export ANTHROPIC_BASE_URL=%s\n", baseURL)
	fmt.Printf("  OpenAI/Codex: export OPENAI_BASE_URL=%s/v1\n\n", baseURL)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
		fmt.Println("\nshutting down...")
		_ = srv.Close()
		snap := st.Snapshot().Stats
		fmt.Printf("session summary: %d requests | saved %d tokens ($%.4f) | secrets blocked: %d\n",
			snap.Requests, snap.SavedTokens, snap.SavedUSD, snap.SecretsBlocked)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "wiretrim server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func runEnv(args []string) int {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	addr := fs.String("addr", envOr("WIRETRIM_ADDR", "http://127.0.0.1:8787"), "wiretrim proxy base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base := strings.TrimRight(*addr, "/")
	fmt.Printf("export ANTHROPIC_BASE_URL=%s\n", base)
	fmt.Printf("export OPENAI_BASE_URL=%s/v1\n", base)
	return 0
}

func runBench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	modeStr := fs.String("mode", "safe", "compression mode: safe or aggressive")
	sessions := fs.Bool("sessions", false, "benchmark local Claude Code / Codex .jsonl session logs")
	sessionsDir := fs.String("sessions-dir", "", "optional custom directory containing .jsonl session logs")
	limit := fs.Int("limit", 25, "max recent session files to scan with --sessions")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	mode := store.Mode(strings.ToLower(strings.TrimSpace(*modeStr)))
	if mode != store.ModeSafe && mode != store.ModeAggressive {
		mode = store.ModeSafe
	}
	if *sessions || *sessionsDir != "" {
		return runSessionsBench(*sessionsDir, *limit, mode)
	}

	var raw []byte
	provider := schema.ProviderAnthropic
	path := "/v1/messages"

	if fs.NArg() > 0 {
		b, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", fs.Arg(0), err)
			return 1
		}
		raw = b
		provider = schema.ProviderUnknown
		path = ""
	} else {
		raw = sampleAgentPayload()
	}

	res := schema.ProcessRequest(provider, path, raw, store.Config{
		Mode:          mode,
		RedactSecrets: true,
	})

	fmt.Printf("wiretrim bench (%s mode, provider=%s, model=%s)\n", mode, res.Provider, res.Model)
	fmt.Println(strings.Repeat("-", 62))
	fmt.Printf("Original tokens:   %d\n", res.OrigTokens)
	fmt.Printf("Trimmed tokens:    %d\n", res.SentTokens)
	fmt.Printf("Tokens saved:      %d (%.1f%%)\n", res.SavedTokens, res.SavedPct)
	fmt.Printf("Est. input saved:  $%.5f per turn\n", res.SavedUSD)
	fmt.Printf("Cache prefix safe: %v\n", res.CacheSafe)

	b := res.BreakdownBefore
	fmt.Printf("\nContext breakdown (before -> after):\n")
	fmt.Printf("  System:      %5d -> %5d\n", b.SystemTokens, res.BreakdownAfter.SystemTokens)
	fmt.Printf("  Tools/MCP:   %5d -> %5d\n", b.ToolsTokens, res.BreakdownAfter.ToolsTokens)
	fmt.Printf("  Tool Logs:   %5d -> %5d\n", b.ToolOutputTokens, res.BreakdownAfter.ToolOutputTokens)
	fmt.Printf("  Chat:        %5d -> %5d\n", b.ChatTokens, res.BreakdownAfter.ChatTokens)

	if len(res.Reducers) > 0 {
		fmt.Println("\nReducers:")
		for _, r := range res.Reducers {
			fmt.Printf("  %-16s -%5d tok  (%dx)\n", r.Name, r.SavedTokens, r.Hits)
		}
	}
	if len(res.Secrets) > 0 {
		fmt.Println("\nSecrets blocked:")
		for _, s := range res.Secrets {
			fmt.Printf("  %-16s x%d  -> %s\n", s.Kind, s.Count, s.Masked)
		}
	}
	return 0
}

func sampleAgentPayload() []byte {
	var testLog strings.Builder
	testLog.WriteString("\x1b[32mRunning suite...\x1b[0m\n")
	for i := 1; i <= 60; i++ {
		fmt.Fprintf(&testLog, "=== RUN   TestWorkerShard_%02d\n--- PASS: TestWorkerShard_%02d (0.00s)\n", i, i)
	}
	testLog.WriteString("=== RUN   TestQueueBackpressure\n")
	testLog.WriteString("    queue_test.go:118: expected admitted=4, got 2\n")
	testLog.WriteString("--- FAIL: TestQueueBackpressure (0.04s)\n")
	testLog.WriteString("FAIL\twiretrim/pkg/queue\t0.81s\n")

	var rows []string
	for i := 0; i < 20; i++ {
		rows = append(rows, fmt.Sprintf(`  {
    "namespace": "ml-training",
    "pod": "trainer-worker-%02d",
    "phase": "Pending",
    "reason": "QuotaExceeded",
    "cpu_req": "16",
    "gpu_req": "4"
  }`, i))
	}
	k8sJSON := "[\n" + strings.Join(rows, ",\n") + "\n]"
	fileRead := strings.Repeat("func enqueueWorkload(ctx context.Context, w *Workload) error {\n\treturn scheduler.Admit(ctx, w)\n}\n", 25)
	envDump := "GITHUB_TOKEN=ghp_demoLeakToken1234567890abcdef\nDB_URL=postgres://admin:prodPassword99@db.internal:5432/app\n"

	payload := map[string]any{
		"model":  "claude-sonnet-4-20250514",
		"stream": true,
		"system": []any{
			map[string]any{
				"type":          "text",
				"text":          "You are a coding assistant helping debug Kubernetes workloads.",
				"cache_control": map[string]any{"type": "ephemeral"},
			},
		},
		"tools": []any{
			map[string]any{"name": "bash", "description": "Execute shell commands", "input_schema": map[string]any{"type": "object"}},
			map[string]any{"name": "read_file", "description": "Read a workspace file", "input_schema": map[string]any{"type": "object"}},
		},
		"messages": []any{
			map[string]any{"role": "user", "content": "Inspect queue.go, run tests, check pods, and print config"},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": fileRead},
				map[string]any{"type": "tool_result", "tool_use_id": "t2", "content": testLog.String()},
			}},
			map[string]any{"role": "assistant", "content": "Checking pod states and reading queue.go again to verify."},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "t3", "content": k8sJSON},
				map[string]any{"type": "tool_result", "tool_use_id": "t4", "content": fileRead},
				map[string]any{"type": "tool_result", "tool_use_id": "t5", "content": envDump},
			}},
		},
	}
	b, _ := json.Marshal(payload)
	return b
}

func printTurnLine(ev store.TurnEvent, stats store.AggregateStats) {
	ts := ev.Timestamp.Format("15:04:05")
	cutTok := ev.SavedTokens
	suffix := ""
	if ev.Mode == store.ModeObserve {
		cutTok = ev.PotentialTokens
		suffix = " (dry)"
	}
	pct := 0.0
	if ev.OrigTokens > 0 {
		pct = float64(cutTok) * 100 / float64(ev.OrigTokens)
	}

	var names []string
	for _, r := range ev.Reducers {
		names = append(names, r.Name)
	}
	redTag := ""
	if len(names) > 0 {
		redTag = " [" + strings.Join(names, ",") + "]"
	}
	secTag := ""
	if len(ev.Secrets) > 0 {
		var kinds []string
		for _, s := range ev.Secrets {
			kinds = append(kinds, s.Kind)
		}
		secTag = " [REDACTED:" + strings.Join(kinds, ",") + "]"
	}
	fmt.Printf("%s  %-9s  %-22s  %6d -> %6d tok (-%4.1f%%%s)  session saved: $%.4f%s%s\n",
		ts, ev.Provider, truncateModel(ev.Model), ev.OrigTokens, ev.SentTokens, pct, suffix, stats.SavedUSD, redTag, secTag)
}

func truncateModel(m string) string {
	if m == "" {
		return "-"
	}
	if len(m) <= 22 {
		return m
	}
	return m[:19] + "..."
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func printUsage() {
	fmt.Print(`wiretrim - prefix-cache-safe token diet proxy & secret firewall

Usage:
  wiretrim [serve] [flags]      Start local proxy + DevTools UI
  wiretrim run [flags] -- cmd   Run agent command with proxy auto-wired
  wiretrim demo [--loop]        Start proxy with mock upstream and replay live turns
  wiretrim bench [file.json]    Benchmark compression & secret detection locally
  wiretrim bench --sessions     Measure savings across your real Codex/Claude logs
  wiretrim env                  Print ANTHROPIC_BASE_URL / OPENAI_BASE_URL exports
  wiretrim version              Print version

Flags (serve):
  --listen               Listen host:port (default 127.0.0.1:8787)
  --mode                 safe | aggressive | observe | off (default safe)
  --redact               Redact credentials before leaving localhost (default true)
  --budget               Optional USD session spend cap (0 disables)
  --anthropic-upstream   Default https://api.anthropic.com
  --openai-upstream      Default https://api.openai.com
  --no-ui                Disable /_ui/ dashboard
  --quiet                Disable per-turn stdout ticker
`)
}
