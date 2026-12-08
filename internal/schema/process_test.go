package schema

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Dasmat13/wiretrim/internal/store"
)

func TestProcessAnthropicPreservesCacheControlAndRedacts(t *testing.T) {
	var testsLog strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&testsLog, "=== RUN   TestOk%d\n--- PASS: TestOk%d (0.00s)\n", i, i)
	}
	testsLog.WriteString("GITHUB_TOKEN=ghp_supersecret1234567890abcdef\n")
	testsLog.WriteString("--- FAIL: TestImportant (0.01s)\n    expected 10, got 5\n")

	payload := map[string]any{
		"model":  "claude-sonnet-4-20250514",
		"stream": true,
		"system": []any{
			map[string]any{
				"type":          "text",
				"text":          "You are a coding assistant.",
				"cache_control": map[string]any{"type": "ephemeral"},
			},
		},
		"tools": []any{
			map[string]any{
				"name":         "bash",
				"input_schema": map[string]any{"type": "object"},
			},
		},
		"messages": []any{
			map[string]any{
				"role":    "user",
				"content": "run tests",
			},
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type":        "tool_result",
						"tool_use_id": "toolu_1",
						"content":     testsLog.String(),
					},
				},
			},
		},
	}

	raw, _ := json.Marshal(payload)
	res := ProcessRequest(ProviderAnthropic, "/v1/messages", raw, store.Config{
		Mode:          store.ModeSafe,
		RedactSecrets: true,
	})

	if !res.Modified {
		t.Fatalf("expected request body to be modified")
	}
	if res.SavedTokens <= 0 {
		t.Fatalf("expected positive token savings, got %d", res.SavedTokens)
	}
	if len(res.Secrets) == 0 {
		t.Fatalf("expected github token to be flagged")
	}
	bodyStr := string(res.Body)
	if strings.Contains(bodyStr, "ghp_supersecret") {
		t.Fatalf("secret leaked in processed payload")
	}
	if !strings.Contains(bodyStr, `"cache_control":{"type":"ephemeral"}`) {
		t.Fatalf("expected cache_control preserved in payload: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "--- FAIL: TestImportant") {
		t.Fatalf("expected test failure preserved")
	}
	if res.BreakdownBefore.ToolsTokens <= 0 || res.BreakdownBefore.ToolOutputTokens <= 0 {
		t.Fatalf("expected tools and tool outputs attributed, got %+v", res.BreakdownBefore)
	}
}

func TestObserveModeDoesNotMutateTextCompression(t *testing.T) {
	var log strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&log, "=== RUN   TestOk%d\n--- PASS: TestOk%d (0.00s)\n", i, i)
	}
	payload := map[string]any{
		"model": "gpt-4o",
		"messages": []any{
			map[string]any{"role": "tool", "content": log.String()},
		},
	}
	raw, _ := json.Marshal(payload)
	res := ProcessRequest(ProviderOpenAI, "/v1/chat/completions", raw, store.Config{
		Mode:          store.ModeObserve,
		RedactSecrets: true,
	})
	if res.Modified {
		t.Fatalf("observe mode should not mutate clean request")
	}
	if res.PotentialTokens <= 0 {
		t.Fatalf("observe mode should still compute potential savings, got %d", res.PotentialTokens)
	}
	if res.SavedTokens != 0 {
		t.Fatalf("observe mode should report 0 committed saved tokens, got %d", res.SavedTokens)
	}
}

func TestParseUsageSSE(t *testing.T) {
	sse := strings.Join([]string{
		"event: message_start",
		`data: {"type":"message_start","message":{"usage":{"input_tokens":1200,"cache_read_input_tokens":900,"output_tokens":4}}}`,
		"",
		"event: message_delta",
		`data: {"type":"message_delta","usage":{"output_tokens":145}}`,
		"",
	}, "\n")

	u := ParseUsageSSE(ProviderAnthropic, strings.NewReader(sse))
	if u.InputTokens != 1200 || u.CacheReadTokens != 900 || u.OutputTokens != 145 {
		t.Fatalf("unexpected parsed SSE usage: %+v", u)
	}
}

func TestProcessResponsesCustomToolOutputArray(t *testing.T) {
	var log strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&log, "=== RUN   TestResp%d\n--- PASS: TestResp%d (0.00s)\n", i, i)
	}
	payload := map[string]any{
		"model":        "gpt-5",
		"instructions": "Verify suite",
		"input": []any{
			map[string]any{
				"type": "custom_tool_call_output",
				"output": []any{
					map[string]any{"type": "input_text", "text": log.String()},
				},
			},
		},
	}
	raw, _ := json.Marshal(payload)
	res := ProcessRequest(ProviderOpenAI, "/v1/responses", raw, store.Config{
		Mode:          store.ModeSafe,
		RedactSecrets: true,
	})
	if !res.Modified || res.SavedTokens <= 0 {
		t.Fatalf("expected responses custom_tool_call_output array to compress, got modified=%v saved=%d", res.Modified, res.SavedTokens)
	}
	if !strings.Contains(string(res.Body), "omitted") {
		t.Fatalf("expected omitted marker in responses body")
	}
}
