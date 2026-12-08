package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dasmat13/wiretrim/internal/store"
)

func TestProxyAnthropicSSEAndBudgetCap(t *testing.T) {
	var receivedBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "event: message_start\n")
		fmt.Fprint(w, `data: {"type":"message_start","message":{"usage":{"input_tokens":420,"cache_read_input_tokens":300,"output_tokens":2}}}`+"\n\n")
		fmt.Fprint(w, "event: message_delta\n")
		fmt.Fprint(w, `data: {"type":"message_delta","usage":{"output_tokens":40}}`+"\n\n")
	}))
	defer upstream.Close()

	st := store.New(store.Config{
		Mode:          store.ModeSafe,
		RedactSecrets: true,
		BudgetUSD:     0.001,
	}, 50)

	h, err := New(Options{
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		Store:             st,
	})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	var log strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&log, "=== RUN   TestPass%d\n--- PASS: TestPass%d (0.00s)\n", i, i)
	}
	log.WriteString("API_SECRET=super_secret_token_99999\n")

	reqBody, _ := json.Marshal(map[string]any{
		"model":  "claude-sonnet-4-20250514",
		"stream": true,
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": log.String()},
				},
			},
		},
	})

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "test-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(respBytes))
	}
	if !strings.Contains(string(respBytes), "message_delta") {
		t.Fatalf("SSE stream missing delta event: %s", string(respBytes))
	}
	if strings.Contains(receivedBody, "super_secret_token_99999") {
		t.Fatalf("secret reached upstream: %s", receivedBody)
	}
	if !strings.Contains(receivedBody, "omitted") {
		t.Fatalf("expected compacted log upstream, got: %s", receivedBody)
	}

	snap := st.Snapshot()
	if snap.Stats.Requests != 1 || snap.Stats.SavedTokens <= 0 || snap.Stats.SecretsBlocked != 1 {
		t.Fatalf("unexpected stats: %+v", snap.Stats)
	}
	if snap.Stats.CacheReadTokens != 300 {
		t.Fatalf("expected 300 cache read tokens recorded, got %d", snap.Stats.CacheReadTokens)
	}

	// Next request should hit budget cap (spent > 0.001 with output=40 + input=420 -> ~0.00195 USD).
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages", bytes.NewReader(reqBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("x-api-key", "test-key")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 budget cap on second request, got %d", resp2.StatusCode)
	}
}

func TestProxyOpenAIAndControlEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "bad path "+r.URL.Path, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":200,"completion_tokens":30,"prompt_tokens_details":{"cached_tokens":100}}}`))
	}))
	defer upstream.Close()

	st := store.New(store.Config{Mode: store.ModeSafe, RedactSecrets: true}, 20)
	h, err := New(Options{
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		Store:             st,
		UIHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>ui</html>"))
		}),
	})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// UI serves at /_ui/
	uiResp, err := http.Get(srv.URL + "/_ui/")
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /_ui/ 200 OK, err=%v", err)
	}
	uiResp.Body.Close()

	// Live config update via /_api/config
	cfgResp, err := http.Post(srv.URL+"/_api/config", "application/json", strings.NewReader(`{"mode":"observe"}`))
	if err != nil || cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("config patch failed: err=%v", err)
	}
	cfgResp.Body.Close()
	if st.Config().Mode != store.ModeObserve {
		t.Fatalf("expected mode updated to observe, got %s", st.Config().Mode)
	}

	// OpenAI chat completion call
	oaiBody, _ := json.Marshal(map[string]any{
		"model": "gpt-4o",
		"messages": []any{
			map[string]any{"role": "user", "content": "hi"},
		},
	})
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", bytes.NewReader(oaiBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("openai call failed: err=%v", err)
	}
	resp.Body.Close()

	snap := st.Snapshot()
	if snap.Stats.Requests != 1 || snap.Stats.CacheReadTokens != 100 {
		t.Fatalf("unexpected openai stats: %+v", snap.Stats)
	}

	// Event detail endpoint returns recorded event
	evResp, err := http.Get(srv.URL + "/_api/events/" + snap.Events[0].ID)
	if err != nil || evResp.StatusCode != http.StatusOK {
		t.Fatalf("event detail lookup failed: err=%v", err)
	}
	evResp.Body.Close()
}

func TestProxyCountTokensCompressedWithoutRecordingSpend(t *testing.T) {
	var seenCountBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenCountBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"input_tokens":42}`))
	}))
	defer upstream.Close()

	st := store.New(store.Config{Mode: store.ModeSafe, RedactSecrets: true, BudgetUSD: 0.0001}, 20)
	h, err := New(Options{
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		Store:             st,
	})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	var log strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&log, "=== RUN   TestCount%d\n--- PASS: TestCount%d (0.00s)\n", i, i)
	}
	body, _ := json.Marshal(map[string]any{
		"model": "claude-sonnet-4-20250514",
		"messages": []any{
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": log.String()},
			}},
		},
	})

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages/count_tokens", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", "test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("count_tokens failed: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	if !strings.Contains(seenCountBody, "omitted") {
		t.Fatalf("count_tokens should still compress outgoing body, got: %s", seenCountBody)
	}
	snap := st.Snapshot()
	if snap.Stats.Requests != 0 || snap.Stats.SpentUSD != 0 {
		t.Fatalf("count_tokens must not record billable request or spend: %+v", snap.Stats)
	}
}
