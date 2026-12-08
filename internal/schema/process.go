// Package schema parses Anthropic and OpenAI request/response payloads,
// attributes context tokens by section, and runs deterministic wiretrim passes.
package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Dasmat13/wiretrim/internal/compress"
	"github.com/Dasmat13/wiretrim/internal/redact"
	"github.com/Dasmat13/wiretrim/internal/store"
)

// Provider names.
const (
	ProviderAnthropic = "anthropic"
	ProviderOpenAI    = "openai"
	ProviderUnknown   = "unknown"
)

// ProcessResult holds the rewritten outgoing body (if modified) and turn telemetry.
type ProcessResult struct {
	Body            []byte
	Modified        bool
	Provider        string
	Model           string
	Stream          bool
	OrigTokens      int
	SentTokens      int
	SavedTokens     int
	PotentialTokens int
	SavedPct        float64
	SavedUSD        float64
	CacheSafe       bool
	BreakdownBefore store.ContextBreakdown
	BreakdownAfter  store.ContextBreakdown
	Reducers        []store.ReducerStat
	Secrets         []store.SecretFinding
	Diffs           []store.BlockDiff
}

type processor struct {
	mode          store.Mode
	redactSecrets bool
	tracker       *compress.PrefixTracker
	reducerTotals map[string]store.ReducerStat
	secretTotals  map[string]store.SecretFinding
	diffs         []store.BlockDiff
	before        store.ContextBreakdown
	after         store.ContextBreakdown
	bodyChanged   bool
}

// DetectProvider identifies the upstream API format from path and headers.
func DetectProvider(path string, hasAnthropicHeader bool) string {
	switch {
	case strings.HasPrefix(path, "/v1/messages") || hasAnthropicHeader:
		return ProviderAnthropic
	case strings.HasPrefix(path, "/v1/chat/completions") ||
		strings.HasPrefix(path, "/v1/responses") ||
		strings.HasPrefix(path, "/v1/completions"):
		return ProviderOpenAI
	default:
		return ProviderUnknown
	}
}

// ProcessRequest analyzes an outgoing LLM JSON request, attributes tokens,
// applies secret redaction and/or deterministic compression, and returns metrics.
func ProcessRequest(provider, path string, raw []byte, cfg store.Config) ProcessResult {
	res := ProcessResult{
		Body:      raw,
		Provider:  provider,
		CacheSafe: true,
	}

	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return res
	}

	if m, ok := root["model"].(string); ok {
		res.Model = m
	}
	if st, ok := root["stream"].(bool); ok {
		res.Stream = st
	}

	p := &processor{
		mode:          cfg.Mode,
		redactSecrets: cfg.RedactSecrets,
		tracker:       compress.NewPrefixTracker(),
		reducerTotals: make(map[string]store.ReducerStat),
		secretTotals:  make(map[string]store.SecretFinding),
	}

	res.Provider = dispatchWalk(p, provider, path, root)
	if res.Provider == "" {
		return res
	}

	res.BreakdownBefore = p.before
	res.BreakdownAfter = p.after
	res.OrigTokens = p.before.Total()
	potentialAfter := p.after.Total()
	potentialSaved := max(0, res.OrigTokens-potentialAfter)
	res.PotentialTokens = potentialSaved

	if cfg.Mode == store.ModeObserve || cfg.Mode == store.ModeOff {
		// In observe mode, keep compression metrics for display, but only commit secret redactions if enabled.
		res.BreakdownAfter = p.before
		res.SentTokens = res.OrigTokens
		if cfg.RedactSecrets && len(p.secretTotals) > 0 && p.bodyChanged {
			// Re-run only secret redaction on a fresh map so compressed text isn't committed in observe mode.
			redactedBody, ok := redactOnlyJSON(res.Provider, path, raw)
			if ok {
				res.Body = redactedBody
				res.Modified = true
			}
		}
	} else {
		res.SentTokens = potentialAfter
		res.SavedTokens = potentialSaved
		if res.OrigTokens > 0 {
			res.SavedPct = float64(res.SavedTokens) * 100 / float64(res.OrigTokens)
		}
		res.SavedUSD = EstimateSavingsUSD(res.Model, res.SavedTokens)
		if p.bodyChanged {
			if encoded, err := marshalNoEscape(root); err == nil {
				res.Body = encoded
				res.Modified = true
			}
		}
	}

	res.Reducers = p.sortedReducers()
	res.Secrets = p.sortedSecrets()
	res.Diffs = p.diffs
	return res
}

func dispatchWalk(p *processor, provider, path string, root map[string]any) string {
	switch {
	case provider == ProviderAnthropic || strings.HasPrefix(path, "/v1/messages"):
		p.walkAnthropic(root)
		return ProviderAnthropic
	case strings.HasPrefix(path, "/v1/responses"):
		p.walkOpenAIResponses(root)
		return ProviderOpenAI
	default:
		if _, hasMsgs := root["messages"]; hasMsgs {
			p.walkOpenAIChat(root)
			if provider == ProviderUnknown {
				return ProviderOpenAI
			}
			return provider
		}
		if _, hasInput := root["input"]; hasInput {
			p.walkOpenAIResponses(root)
			if provider == ProviderUnknown {
				return ProviderOpenAI
			}
			return provider
		}
		return ""
	}
}

func redactOnlyJSON(provider, path string, raw []byte) ([]byte, bool) {
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	p := &processor{
		mode:          store.ModeOff,
		redactSecrets: true,
		reducerTotals: make(map[string]store.ReducerStat),
		secretTotals:  make(map[string]store.SecretFinding),
	}
	if dispatchWalk(p, provider, path, root) == "" {
		return nil, false
	}
	if !p.bodyChanged {
		return nil, false
	}
	out, err := marshalNoEscape(root)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (p *processor) walkAnthropic(root map[string]any) {
	if sys, ok := root["system"]; ok {
		root["system"] = p.processSystemOrBlocks(sys, "system", false)
	}
	if tools, ok := root["tools"]; ok {
		p.countTools(tools)
	}
	msgs, ok := root["messages"].([]any)
	if !ok {
		return
	}
	for idx, m := range msgs {
		msgMap, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msgMap["role"].(string)
		switch c := msgMap["content"].(type) {
		case string:
			label := fmt.Sprintf("msg[%d] (%s)", idx, role)
			allowReduce := p.shouldReduceRole(role, len(c))
			msgMap["content"] = p.processText(c, label, role, allowReduce, role == "user")
		case []any:
			for bIdx, rawBlk := range c {
				blk, ok := rawBlk.(map[string]any)
				if !ok {
					continue
				}
				blkType, _ := blk["type"].(string)
				switch blkType {
				case "text":
					if txt, ok := blk["text"].(string); ok {
						label := fmt.Sprintf("msg[%d].%d (%s)", idx, bIdx, role)
						allowReduce := p.shouldReduceRole(role, len(txt))
						blk["text"] = p.processText(txt, label, role, allowReduce, role == "user")
					}
				case "tool_result":
					label := fmt.Sprintf("msg[%d].%d (tool_result)", idx, bIdx)
					switch tc := blk["content"].(type) {
					case string:
						blk["content"] = p.processText(tc, label, "tool_result", true, true)
					case []any:
						for tIdx, sub := range tc {
							subMap, ok := sub.(map[string]any)
							if !ok {
								continue
							}
							if txt, ok := subMap["text"].(string); ok {
								subLabel := fmt.Sprintf("%s.%d", label, tIdx)
								subMap["text"] = p.processText(txt, subLabel, "tool_result", true, true)
							}
						}
					}
				case "tool_use":
					if encoded, err := marshalNoEscape(blk["input"]); err == nil {
						tok := compress.EstimateTokens(string(encoded))
						p.before.ChatTokens += tok
						p.after.ChatTokens += tok
					}
				case "thinking":
					if txt, ok := blk["thinking"].(string); ok {
						tok := compress.EstimateTokens(txt)
						p.before.ChatTokens += tok
						p.after.ChatTokens += tok
					}
				}
			}
		}
	}
}

func (p *processor) walkOpenAIChat(root map[string]any) {
	if tools, ok := root["tools"]; ok {
		p.countTools(tools)
	}
	msgs, ok := root["messages"].([]any)
	if !ok {
		return
	}
	for idx, m := range msgs {
		msgMap, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msgMap["role"].(string)
		label := fmt.Sprintf("msg[%d] (%s)", idx, role)
		isTool := role == "tool" || role == "function"

		switch c := msgMap["content"].(type) {
		case string:
			allowReduce := isTool || p.shouldReduceRole(role, len(c))
			targetRole := role
			if isTool {
				targetRole = "tool_result"
			}
			msgMap["content"] = p.processText(c, label, targetRole, allowReduce, isTool || role == "user")
		case []any:
			for bIdx, rawBlk := range c {
				blk, ok := rawBlk.(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := blk["text"].(string); ok {
					subLabel := fmt.Sprintf("%s.%d", label, bIdx)
					allowReduce := isTool || p.shouldReduceRole(role, len(txt))
					targetRole := role
					if isTool {
						targetRole = "tool_result"
					}
					blk["text"] = p.processText(txt, subLabel, targetRole, allowReduce, isTool || role == "user")
				}
			}
		}

		if tcalls, ok := msgMap["tool_calls"]; ok {
			if encoded, err := marshalNoEscape(tcalls); err == nil {
				tok := compress.EstimateTokens(string(encoded))
				p.before.ChatTokens += tok
				p.after.ChatTokens += tok
			}
		}
	}
}

func (p *processor) walkOpenAIResponses(root map[string]any) {
	if inst, ok := root["instructions"].(string); ok {
		root["instructions"] = p.processText(inst, "instructions", "system", false, false)
	}
	if tools, ok := root["tools"]; ok {
		p.countTools(tools)
	}
	switch inp := root["input"].(type) {
	case string:
		root["input"] = p.processText(inp, "input", "user", p.shouldReduceRole("user", len(inp)), false)
	case []any:
		for idx, item := range inp {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			itemType, _ := m["type"].(string)
			role, _ := m["role"].(string)
			switch itemType {
			case "function_call_output", "custom_tool_call_output":
				label := fmt.Sprintf("input[%d] (%s)", idx, itemType)
				switch outVal := m["output"].(type) {
				case string:
					m["output"] = p.processText(outVal, label, "tool_result", true, true)
				case []any:
					for oIdx, rawBlk := range outVal {
						blk, ok := rawBlk.(map[string]any)
						if !ok {
							continue
						}
						if txt, ok := blk["text"].(string); ok {
							blk["text"] = p.processText(txt, fmt.Sprintf("%s.%d", label, oIdx), "tool_result", true, true)
						}
					}
				}
				continue
			case "function_call":
				if args, ok := m["arguments"].(string); ok {
					tok := compress.EstimateTokens(args)
					p.before.ChatTokens += tok
					p.after.ChatTokens += tok
				}
				continue
			case "custom_tool_call":
				if inpStr, ok := m["input"].(string); ok {
					tok := compress.EstimateTokens(inpStr)
					p.before.ChatTokens += tok
					p.after.ChatTokens += tok
				}
				continue
			}
			switch c := m["content"].(type) {
			case string:
				label := fmt.Sprintf("input[%d] (%s)", idx, role)
				m["content"] = p.processText(c, label, role, p.shouldReduceRole(role, len(c)), role == "user")
			case []any:
				for bIdx, rawBlk := range c {
					blk, ok := rawBlk.(map[string]any)
					if !ok {
						continue
					}
					if txt, ok := blk["text"].(string); ok {
						label := fmt.Sprintf("input[%d].%d (%s)", idx, bIdx, role)
						blk["text"] = p.processText(txt, label, role, p.shouldReduceRole(role, len(txt)), role == "user")
					}
				}
			}
		}
	}
}

func (p *processor) processSystemOrBlocks(val any, label string, allowReduce bool) any {
	switch v := val.(type) {
	case string:
		return p.processText(v, label, "system", allowReduce, false)
	case []any:
		for i, rawBlk := range v {
			blk, ok := rawBlk.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := blk["text"].(string); ok {
				blk["text"] = p.processText(txt, fmt.Sprintf("%s[%d]", label, i), "system", allowReduce, false)
			}
		}
		return v
	default:
		return val
	}
}

func (p *processor) countTools(tools any) {
	encoded, err := marshalNoEscape(tools)
	if err != nil {
		return
	}
	tok := compress.EstimateTokens(string(encoded))
	p.before.ToolsTokens += tok
	p.after.ToolsTokens += tok
}

func (p *processor) shouldReduceRole(role string, length int) bool {
	switch role {
	case "system", "developer":
		return false
	case "tool", "tool_result", "function":
		return true
	case "user":
		if p.mode == store.ModeAggressive {
			return length >= 250
		}
		return length >= 800
	case "assistant":
		return p.mode == store.ModeAggressive && length >= 1200
	default:
		return false
	}
}

func (p *processor) processText(raw, label, role string, allowReduce, allowDedup bool) string {
	origTok := compress.EstimateTokens(raw)
	p.addTokens(&p.before, role, origTok)

	cur := raw
	if p.redactSecrets {
		redacted, findings := redact.ScanAndRedact(cur)
		if len(findings) > 0 {
			cur = redacted
			p.bodyChanged = true
			for _, f := range findings {
				prev := p.secretTotals[f.Kind]
				prev.Kind = f.Kind
				if prev.Masked == "" {
					prev.Masked = f.Masked
				}
				prev.Count += f.Count
				p.secretTotals[f.Kind] = prev
			}
		}
	}

	// Measure compression against post-redaction text when mode is not off.
	// In observe mode, CompressBlock still uses ModeSafe mechanics to measure potential savings.
	evalMode := p.mode
	if evalMode == store.ModeObserve {
		evalMode = store.ModeSafe
	}

	res := p.tracker.CompressBlock(cur, compress.BlockOptions{
		Label:       label,
		Role:        role,
		Mode:        evalMode,
		AllowDedup:  allowDedup,
		AllowReduce: allowReduce,
	})

	if res.Changed {
		cur = res.Text
		if p.mode != store.ModeObserve && p.mode != store.ModeOff {
			p.bodyChanged = true
		}
		for _, r := range res.Reducers {
			prev := p.reducerTotals[r.Name]
			prev.Name = r.Name
			prev.SavedChars += r.SavedChars
			prev.SavedTokens += r.SavedTokens
			prev.Hits += r.Hits
			p.reducerTotals[r.Name] = prev
		}
		if res.Diff != nil && len(p.diffs) < 25 {
			p.diffs = append(p.diffs, *res.Diff)
		}
	}

	afterTok := compress.EstimateTokens(cur)
	p.addTokens(&p.after, role, afterTok)
	return cur
}

func (p *processor) addTokens(b *store.ContextBreakdown, role string, tok int) {
	switch role {
	case "system", "developer":
		b.SystemTokens += tok
	case "tool_result", "tool", "function":
		b.ToolOutputTokens += tok
	default:
		b.ChatTokens += tok
	}
}

func (p *processor) sortedReducers() []store.ReducerStat {
	out := make([]store.ReducerStat, 0, len(p.reducerTotals))
	for _, r := range p.reducerTotals {
		out = append(out, r)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].SavedTokens > out[j-1].SavedTokens; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (p *processor) sortedSecrets() []store.SecretFinding {
	out := make([]store.SecretFinding, 0, len(p.secretTotals))
	for _, s := range p.secretTotals {
		out = append(out, s)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Count > out[j-1].Count; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}
