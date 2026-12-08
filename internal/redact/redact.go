// Package redact detects and deterministically masks credentials in outgoing LLM payloads.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/Dasmat13/wiretrim/internal/store"
)

type rule struct {
	kind       string
	re         *regexp.Regexp
	valueGroup int // 0 replaces entire match; >0 replaces only that capture group.
}

var rules = []rule{
	{
		kind: "PRIVATE_KEY",
		re:   regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		kind: "ANTHROPIC_KEY",
		re:   regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`),
	},
	{
		kind: "OPENAI_KEY",
		re:   regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`),
	},
	{
		kind: "GITHUB_TOKEN",
		re:   regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}`),
	},
	{
		kind: "AWS_ACCESS_KEY",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b`),
	},
	{
		kind: "STRIPE_KEY",
		re:   regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}`),
	},
	{
		kind: "SLACK_TOKEN",
		re:   regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{15,}`),
	},
	{
		kind: "GOOGLE_API_KEY",
		re:   regexp.MustCompile(`AIza[0-9A-Za-z_-]{30,}`),
	},
	{
		kind:       "DB_PASSWORD",
		re:         regexp.MustCompile(`(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:([^/\s@]{4,})@`),
		valueGroup: 1,
	},
	{
		kind: "JWT",
		re:   regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	},
	{
		kind:       "ENV_SECRET",
		re:         regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CLIENT_SECRET|ACCESS_KEY)[A-Z0-9_]*[ \t]*=[ \t]*['"]?([^\s'"#\r\n]{8,})['"]?`),
		valueGroup: 1,
	},
}

// ScanAndRedact scans text and replaces matched secrets with deterministic placeholders
// so identical earlier turns produce identical bytes and keep prompt caching intact.
func ScanAndRedact(text string) (string, []store.SecretFinding) {
	if text == "" {
		return text, nil
	}

	counts := make(map[string]int)
	sample := make(map[string]string)
	out := text

	for _, r := range rules {
		out = applyRule(out, r, counts, sample)
	}

	if len(counts) == 0 {
		return text, nil
	}

	findings := make([]store.SecretFinding, 0, len(counts))
	for _, r := range rules {
		if c := counts[r.kind]; c > 0 {
			findings = append(findings, store.SecretFinding{
				Kind:   r.kind,
				Masked: sample[r.kind],
				Count:  c,
			})
		}
	}
	return out, findings
}

func applyRule(input string, r rule, counts map[string]int, sample map[string]string) string {
	locMatches := r.re.FindAllStringSubmatchIndex(input, -1)
	if len(locMatches) == 0 {
		return input
	}

	var b strings.Builder
	b.Grow(len(input))
	cursor := 0
	changed := false

	for _, idx := range locMatches {
		start, end := idx[0], idx[1]
		if r.valueGroup > 0 {
			gIdx := r.valueGroup * 2
			if gIdx+1 >= len(idx) || idx[gIdx] < 0 {
				continue
			}
			start, end = idx[gIdx], idx[gIdx+1]
		}
		if start < cursor {
			continue
		}
		secret := input[start:end]
		if isPlaceholder(secret) {
			continue
		}

		placeholder := makePlaceholder(r.kind, secret)
		b.WriteString(input[cursor:start])
		b.WriteString(placeholder)
		cursor = end
		changed = true
		counts[r.kind]++
		if _, ok := sample[r.kind]; !ok {
			sample[r.kind] = placeholder
		}
	}

	if !changed {
		return input
	}
	b.WriteString(input[cursor:])
	return b.String()
}

func makePlaceholder(kind, secret string) string {
	sum := sha256.Sum256([]byte(kind + ":" + secret))
	return fmt.Sprintf("[REDACTED:%s#%s]", kind, hex.EncodeToString(sum[:3]))
}

func isPlaceholder(val string) bool {
	if strings.HasPrefix(val, "[REDACTED:") || strings.HasPrefix(val, "${") || strings.HasPrefix(val, "$") {
		return true
	}
	low := strings.ToLower(val)
	for _, marker := range []string{"changeme", "example", "your_", "dummy", "placeholder", "redacted", "<your"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	if strings.Trim(val, "xX*") == "" {
		return true
	}
	return false
}
