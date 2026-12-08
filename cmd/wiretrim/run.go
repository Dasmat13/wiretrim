package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Dasmat13/wiretrim/internal/proxy"
	"github.com/Dasmat13/wiretrim/internal/store"
	"github.com/Dasmat13/wiretrim/internal/ui"
)

func runWrap(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:0", "proxy listen address (default random free localhost port)")
	anthUp := fs.String("anthropic-upstream", envOr("WIRETRIM_ANTHROPIC_UPSTREAM", "https://api.anthropic.com"), "Anthropic upstream URL")
	oaiUp := fs.String("openai-upstream", envOr("WIRETRIM_OPENAI_UPSTREAM", "https://api.openai.com"), "OpenAI upstream URL")
	modeStr := fs.String("mode", envOr("WIRETRIM_MODE", "safe"), "compression mode: safe, aggressive, observe, off")
	redact := fs.Bool("redact", true, "redact leaked secrets before forwarding")
	budget := fs.Float64("budget", 0, "optional USD session spend cap (0 disables)")
	noUI := fs.Bool("no-ui", false, "disable embedded web dashboard at /_ui/")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: wiretrim run [flags] -- <command> [args...]")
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

	h, err := proxy.New(proxy.Options{
		AnthropicUpstream: *anthUp,
		OpenAIUpstream:    *oaiUp,
		Store:             st,
		UIHandler:         uiHandler,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim run: %v\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim run: listen %s: %v\n", *listen, err)
		return 1
	}

	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	baseURL := "http://" + ln.Addr().String()
	if *noUI {
		fmt.Fprintf(os.Stderr, "wiretrim: proxy=%s mode=%s redact=%v\n", baseURL, mode, *redact)
	} else {
		fmt.Fprintf(os.Stderr, "wiretrim: proxy=%s  ui=%s/_ui/  mode=%s\n", baseURL, baseURL, mode)
	}

	code := execWrappedCommand(cmdArgs, baseURL)

	stats := st.Snapshot().Stats
	if stats.Requests > 0 || stats.SecretsBlocked > 0 {
		fmt.Fprintf(os.Stderr, "\nwiretrim session: %d turns | saved %d tokens ($%.4f) | secrets blocked: %d\n",
			stats.Requests, stats.SavedTokens, stats.SavedUSD, stats.SecretsBlocked)
	}
	return code
}

func execWrappedCommand(cmdArgs []string, baseURL string) int {
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = mergeProxyEnv(os.Environ(), baseURL)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim run: start %s: %v\n", cmdArgs[0], err)
		return 127
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	for {
		select {
		case sig := <-sigCh:
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		case err := <-done:
			if err == nil {
				return 0
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return exitErr.ExitCode()
			}
			return 1
		}
	}
}

func mergeProxyEnv(base []string, baseURL string) []string {
	filtered := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "ANTHROPIC_BASE_URL=") || strings.HasPrefix(kv, "OPENAI_BASE_URL=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	filtered = append(filtered,
		"ANTHROPIC_BASE_URL="+baseURL,
		"OPENAI_BASE_URL="+baseURL+"/v1",
	)
	return filtered
}
