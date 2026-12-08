package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Dasmat13/wiretrim/internal/proxy"
	"github.com/Dasmat13/wiretrim/internal/store"
	"github.com/Dasmat13/wiretrim/internal/ui"
)

func runDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8787", "listen address (falls back to :8788 or random free port if busy)")
	loop := fs.Bool("loop", false, "keep replaying sample turns every 4s while open")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mockUpstream := startMockLLMUpstream()
	defer mockUpstream.Close()

	st := store.New(store.Config{
		Mode:          store.ModeSafe,
		RedactSecrets: true,
	}, 200)

	h, err := proxy.New(proxy.Options{
		AnthropicUpstream: mockUpstream.URL,
		OpenAIUpstream:    mockUpstream.URL,
		Store:             st,
		UIHandler:         ui.Handler(),
		OnTurn: func(ev store.TurnEvent) {
			printTurnLine(ev, st.Snapshot().Stats)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim demo: %v\n", err)
		return 1
	}

	ln, actualListen, err := listenWithFallback(*listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretrim demo: %v\n", err)
		return 1
	}

	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
	}

	baseURL := "http://" + actualListen
	if actualListen != *listen {
		fmt.Printf("note: %s is already in use, demo bound to %s instead\n", *listen, actualListen)
	}
	fmt.Printf("wiretrim demo running -> open %s/_ui/\n", baseURL)
	fmt.Println("replaying realistic multi-turn agent traffic through the live proxy...")

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	// Replay initial burst right away so the dashboard is populated immediately.
	go func() {
		time.Sleep(150 * time.Millisecond)
		replayDemoTurns(baseURL)
		fmt.Printf("\ndemo ready! inspect diffs & toggle modes at %s/_ui/ (Ctrl+C to stop)\n", baseURL)
		if !*loop {
			return
		}
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		turns := demoRequests()
		i := 0
		for range ticker.C {
			sendDemoRequest(baseURL, turns[i%len(turns)])
			i++
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
		fmt.Println("\nshutting down demo...")
		_ = srv.Close()
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "wiretrim demo error: %v\n", err)
			return 1
		}
		return 0
	}
}

func listenWithFallback(preferred string) (net.Listener, string, error) {
	if ln, err := net.Listen("tcp", preferred); err == nil {
		return ln, ln.Addr().String(), nil
	}
	if preferred == "127.0.0.1:8787" {
		if ln, err := net.Listen("tcp", "127.0.0.1:8788"); err == nil {
			return ln, ln.Addr().String(), nil
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, ln.Addr().String(), nil
}

func startMockLLMUpstream() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/messages"):
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "event: message_start\n")
			fmt.Fprint(w, `data: {"type":"message_start","message":{"usage":{"input_tokens":640,"cache_read_input_tokens":1200,"output_tokens":4}}}`+"\n\n")
			fmt.Fprint(w, "event: content_block_delta\n")
			fmt.Fprint(w, `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Found the failing test and quota bottleneck."}}`+"\n\n")
			fmt.Fprint(w, "event: message_delta\n")
			fmt.Fprint(w, `data: {"type":"message_delta","usage":{"output_tokens":96}}`+"\n\n")
		case strings.HasPrefix(r.URL.Path, "/v1/responses"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"resp_demo","usage":{"input_tokens":510,"output_tokens":84,"input_tokens_details":{"cached_tokens":200}}}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl_demo","usage":{"prompt_tokens":780,"completion_tokens":110,"prompt_tokens_details":{"cached_tokens":320}}}`))
		}
	}))
}

type demoReq struct {
	path    string
	headers map[string]string
	body    []byte
}

func replayDemoTurns(baseURL string) {
	for _, req := range demoRequests() {
		sendDemoRequest(baseURL, req)
		time.Sleep(180 * time.Millisecond)
	}
}

func sendDemoRequest(baseURL string, d demoReq) {
	req, err := http.NewRequest(http.MethodPost, baseURL+d.path, bytes.NewReader(d.body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range d.headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func demoRequests() []demoReq {
	fileRead := strings.Repeat("func enqueueWorkload(ctx context.Context, w *Workload) error {\n\treturn scheduler.Admit(ctx, w)\n}\n", 24)

	var goTest strings.Builder
	goTest.WriteString("\x1b[32m=== Testing queue package ===\x1b[0m\n")
	for i := 1; i <= 55; i++ {
		fmt.Fprintf(&goTest, "=== RUN   TestShard_%02d\n--- PASS: TestShard_%02d (0.00s)\n", i, i)
	}
	goTest.WriteString("=== RUN   TestQueueBackpressure\n    queue_test.go:118: expected admitted=4, got 2\n--- FAIL: TestQueueBackpressure (0.04s)\nFAIL\twiretrim/pkg/queue\t0.81s\n")

	var rows []string
	for i := 0; i < 18; i++ {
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

	var goSum strings.Builder
	for i := 0; i < 95; i++ {
		fmt.Fprintf(&goSum, "github.com/example/mod%02d v1.%d.0 h1:abc123def456ghi789=\n", i, i%9)
	}

	npmSpin := "Downloading packages 10%\rDownloading packages 55%\rDownloading packages 100%\n" +
		"GITHUB_TOKEN=ghp_demoLeakToken1234567890abcdef\n" +
		"DATABASE_URL=postgres://admin:prodPassword99@db.internal:5432/app\n" +
		strings.Repeat("added 1 package\n", 12)

	var pyTest strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&pyTest, "tests/test_router.py::test_case_%02d PASSED\n", i)
	}
	pyTest.WriteString("Traceback (most recent call last):\n  File \"router.py\", line 88, in dispatch\nAssertionError: expected status 200\n")

	anthHdr := map[string]string{"x-api-key": "demo", "anthropic-version": "2023-06-01"}
	oaiHdr := map[string]string{"Authorization": "Bearer demo"}

	mustJSON := func(v any) []byte {
		b, _ := json.Marshal(v)
		return b
	}

	return []demoReq{
		{
			path:    "/v1/messages",
			headers: anthHdr,
			body: mustJSON(map[string]any{
				"model":  "claude-sonnet-4-20250514",
				"stream": true,
				"system": []any{map[string]any{"type": "text", "text": "You are a coding assistant.", "cache_control": map[string]any{"type": "ephemeral"}}},
				"tools":  []any{map[string]any{"name": "bash", "input_schema": map[string]any{"type": "object"}}},
				"messages": []any{
					map[string]any{"role": "user", "content": "Read queue.go and run tests"},
					map[string]any{"role": "user", "content": []any{
						map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": fileRead},
						map[string]any{"type": "tool_result", "tool_use_id": "t2", "content": goTest.String()},
					}},
				},
			}),
		},
		{
			path:    "/v1/messages",
			headers: anthHdr,
			body: mustJSON(map[string]any{
				"model":  "claude-sonnet-4-20250514",
				"stream": true,
				"system": []any{map[string]any{"type": "text", "text": "You are a coding assistant.", "cache_control": map[string]any{"type": "ephemeral"}}},
				"tools":  []any{map[string]any{"name": "kubectl", "input_schema": map[string]any{"type": "object"}}},
				"messages": []any{
					map[string]any{"role": "user", "content": "Read queue.go and inspect pods"},
					map[string]any{"role": "user", "content": []any{
						map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": fileRead},
					}},
					map[string]any{"role": "assistant", "content": "Checking pods now."},
					map[string]any{"role": "user", "content": []any{
						map[string]any{"type": "tool_result", "tool_use_id": "t3", "content": fileRead},
						map[string]any{"type": "tool_result", "tool_use_id": "t4", "content": k8sJSON},
					}},
				},
			}),
		},
		{
			path:    "/v1/chat/completions",
			headers: oaiHdr,
			body: mustJSON(map[string]any{
				"model": "gpt-4o",
				"messages": []any{
					map[string]any{"role": "system", "content": "Debug deployment env"},
					map[string]any{"role": "user", "content": "Install deps and inspect env"},
					map[string]any{"role": "tool", "content": npmSpin},
				},
			}),
		},
		{
			path:    "/v1/messages",
			headers: anthHdr,
			body: mustJSON(map[string]any{
				"model":  "claude-haiku-4-5-20251001",
				"stream": true,
				"messages": []any{
					map[string]any{"role": "user", "content": "Check go.sum"},
					map[string]any{"role": "user", "content": []any{
						map[string]any{"type": "tool_result", "tool_use_id": "t5", "content": goSum.String()},
					}},
				},
			}),
		},
		{
			path:    "/v1/responses",
			headers: oaiHdr,
			body: mustJSON(map[string]any{
				"model":        "o3",
				"instructions": "Fix failing python tests",
				"input": []any{
					map[string]any{"type": "function_call_output", "output": pyTest.String()},
				},
			}),
		},
	}
}
