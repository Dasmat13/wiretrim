package schema

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
)

// Usage captures upstream token counters reported by Anthropic or OpenAI.
type Usage struct {
	InputTokens         int
	OutputTokens        int
	CacheReadTokens     int
	CacheCreationTokens int
}

// ParseUsageJSON extracts upstream usage from a non-streaming JSON response body.
func ParseUsageJSON(provider string, body []byte) Usage {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return Usage{}
	}
	var u Usage
	mergeUsageMap(&u, root["usage"])
	return u
}

// ParseUsageSSE reads SSE data lines from r and extracts usage counters.
func ParseUsageSSE(provider string, r io.Reader) Usage {
	var u Usage
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
			if payload != "" && payload != "[DONE]" {
				var evt map[string]any
				if jsonErr := json.Unmarshal([]byte(payload), &evt); jsonErr == nil {
					if rawUsage, ok := evt["usage"]; ok {
						mergeUsageMap(&u, rawUsage)
					}
					if msg, ok := evt["message"].(map[string]any); ok {
						mergeUsageMap(&u, msg["usage"])
					}
					if resp, ok := evt["response"].(map[string]any); ok {
						mergeUsageMap(&u, resp["usage"])
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return u
}

func mergeUsageMap(u *Usage, raw any) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return
	}
	if v := intField(m, "input_tokens"); v > 0 {
		u.InputTokens = v
	}
	if v := intField(m, "prompt_tokens"); v > 0 {
		u.InputTokens = v
	}
	if v := intField(m, "output_tokens"); v > 0 {
		u.OutputTokens = v
	}
	if v := intField(m, "completion_tokens"); v > 0 {
		u.OutputTokens = v
	}
	if v := intField(m, "cache_read_input_tokens"); v > 0 {
		u.CacheReadTokens = v
	}
	if v := intField(m, "cache_creation_input_tokens"); v > 0 {
		u.CacheCreationTokens = v
	}
	// OpenAI prompt_tokens_details.cached_tokens
	if details, ok := m["prompt_tokens_details"].(map[string]any); ok {
		if v := intField(details, "cached_tokens"); v > 0 {
			u.CacheReadTokens = v
		}
	}
	// OpenAI Responses input_tokens_details.cached_tokens
	if details, ok := m["input_tokens_details"].(map[string]any); ok {
		if v := intField(details, "cached_tokens"); v > 0 {
			u.CacheReadTokens = v
		}
	}
}

func intField(m map[string]any, key string) int {
	val, ok := m[key]
	if !ok || val == nil {
		return 0
	}
	switch n := val.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		v, _ := n.Int64()
		return int(v)
	default:
		return 0
	}
}
