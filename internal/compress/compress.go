// Package compress implements deterministic, prefix-cache-safe context compression
// for LLM tool outputs and repeated message blocks.
package compress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Dasmat13/wiretrim/internal/store"
)

const (
	minCompressLen      = 180
	minDedupLen         = 600
	minSavingsPctToKeep = 3
	maxSampleChars      = 600
)

var (
	ansiCSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	base64Re  = regexp.MustCompile(`data:[a-zA-Z0-9/+.-]+;base64,[A-Za-z0-9+/=]{256,}|[A-Za-z0-9+/]{512,}={0,2}`)
	multiNLRe = regexp.MustCompile(`\n{3,}`)
)

// PrefixTracker enforces prefix-deterministic deduplication across messages 0..N
// inside a single request so earlier turns always map to identical bytes on turn N+1.
type PrefixTracker struct {
	seen map[string]seenEntry
}

type seenEntry struct {
	index int
	lines int
	toks  int
}

// NewPrefixTracker allocates a fresh tracker for one request traversal.
func NewPrefixTracker() *PrefixTracker {
	return &PrefixTracker{seen: make(map[string]seenEntry)}
}

// BlockOptions controls whether a specific text block may be compressed.
type BlockOptions struct {
	Label       string
	Role        string // system, tools, tool_result, user, assistant
	Mode        store.Mode
	AllowDedup  bool
	AllowReduce bool
}

// BlockResult returns the processed text along with exact per-reducer metrics.
type BlockResult struct {
	Text         string
	Changed      bool
	BeforeTokens int
	AfterTokens  int
	Reducers     []store.ReducerStat
	Diff         *store.BlockDiff
}

// CompressBlock applies deterministic reducers according to mode and returns metrics.
// In ModeObserve, it computes savings and diffs without replacing the caller's outgoing text
// if the caller inspects Mode directly; here Text always holds the compressed candidate when
// Changed is true, allowing callers (and bench) to inspect exact output.
func (pt *PrefixTracker) CompressBlock(raw string, opts BlockOptions) BlockResult {
	beforeTok := EstimateTokens(raw)
	res := BlockResult{
		Text:         raw,
		BeforeTokens: beforeTok,
		AfterTokens:  beforeTok,
	}

	if opts.Mode == store.ModeOff || !opts.AllowReduce || len(raw) < minCompressLen {
		return res
	}

	// Exact duplicate check across earlier messages in the same prefix.
	// Hash raw content before mutating so identical repeated reads always hit.
	if pt != nil && opts.AllowDedup && len(raw) >= minDedupLen {
		sum := sha256.Sum256([]byte(raw))
		key := hex.EncodeToString(sum[:])
		if prev, ok := pt.seen[key]; ok {
			short := key[:10]
			replacement := fmt.Sprintf(
				"[wiretrim: identical to earlier context block #%d (%d lines, ~%d tokens omitted, sha256:%s)]",
				prev.index, prev.lines, prev.toks, short,
			)
			afterTok := EstimateTokens(replacement)
			if afterTok < beforeTok {
				savedChars := len(raw) - len(replacement)
				savedToks := beforeTok - afterTok
				stat := store.ReducerStat{
					Name:        "dup_dedup",
					SavedChars:  savedChars,
					SavedTokens: savedToks,
					Hits:        1,
				}
				return BlockResult{
					Text:         replacement,
					Changed:      true,
					BeforeTokens: beforeTok,
					AfterTokens:  afterTok,
					Reducers:     []store.ReducerStat{stat},
					Diff: &store.BlockDiff{
						Label:        opts.Label,
						BeforeTokens: beforeTok,
						AfterTokens:  afterTok,
						Reducers:     []string{"dup_dedup"},
						BeforeSample: truncateSample(raw),
						AfterSample:  truncateSample(replacement),
					},
				}
			}
		} else {
			pt.seen[key] = seenEntry{
				index: len(pt.seen) + 1,
				lines: strings.Count(raw, "\n") + 1,
				toks:  beforeTok,
			}
		}
	}

	cur := raw
	var stats []store.ReducerStat
	var appliedNames []string

	apply := func(name string, fn func(string) string) {
		next := fn(cur)
		if len(next) >= len(cur) {
			return
		}
		tokCur := EstimateTokens(cur)
		tokNext := EstimateTokens(next)
		if tokNext >= tokCur {
			return
		}
		stats = append(stats, store.ReducerStat{
			Name:        name,
			SavedChars:  len(cur) - len(next),
			SavedTokens: tokCur - tokNext,
			Hits:        1,
		})
		appliedNames = append(appliedNames, name)
		cur = next
	}

	apply("ansi_strip", stripANSIAndSpinners)
	apply("base64_blob", stripBase64Blobs)
	apply("lockfile_trim", trimLockfilesAndBundles)
	apply("license_trim", trimLicenseBoilerplate)
	apply("json_minify", compactJSON)
	apply("log_compact", compactTestAndBuildLogs)
	apply("repeat_collapse", collapseRepeatedLines)
	apply("whitespace_trim", trimExcessWhitespace)
	if opts.Mode == store.ModeAggressive {
		apply("aggressive_cap", capHugeLines)
	}

	if len(stats) == 0 {
		return res
	}

	afterTok := EstimateTokens(cur)
	if beforeTok > 0 && (beforeTok-afterTok)*100/beforeTok < minSavingsPctToKeep {
		return res
	}

	return BlockResult{
		Text:         cur,
		Changed:      true,
		BeforeTokens: beforeTok,
		AfterTokens:  afterTok,
		Reducers:     stats,
		Diff: &store.BlockDiff{
			Label:        opts.Label,
			BeforeTokens: beforeTok,
			AfterTokens:  afterTok,
			Reducers:     appliedNames,
			BeforeSample: truncateSample(raw),
			AfterSample:  truncateSample(cur),
		},
	}
}

func stripANSIAndSpinners(s string) string {
	if !strings.ContainsRune(s, '\x1b') && !strings.ContainsRune(s, '\r') {
		return s
	}
	cleaned := ansiOSCRe.ReplaceAllString(s, "")
	cleaned = ansiCSIRe.ReplaceAllString(cleaned, "")

	if !strings.ContainsRune(cleaned, '\r') {
		return cleaned
	}
	// Resolve carriage-return progress updates line by line: keep only text after final \r.
	lines := strings.Split(cleaned, "\n")
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
			lines[i] = line[idx+1:]
		} else {
			lines[i] = line
		}
	}
	return strings.Join(lines, "\n")
}

func stripBase64Blobs(s string) string {
	if !strings.Contains(s, "base64,") && len(s) < 600 {
		return s
	}
	return base64Re.ReplaceAllStringFunc(s, func(match string) string {
		// Avoid false positives on real prose/paths containing slashes.
		if strings.ContainsRune(match, ' ') || strings.ContainsRune(match, '\n') {
			return match
		}
		sum := sha256.Sum256([]byte(match))
		return fmt.Sprintf("[wiretrim: stripped base64 blob (%d chars, sha256:%s)]", len(match), hex.EncodeToString(sum[:3]))
	})
}

func compactJSON(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 256 {
		return s
	}
	first := trimmed[0]
	if first != '{' && first != '[' {
		return s
	}

	var val any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return s
	}
	// Ensure trailing non-whitespace tokens aren't silently dropped.
	if dec.More() {
		return s
	}

	val = foldHomogeneousArrays(val)
	val = compressMCPTextNodes(val)
	compact, err := marshalCompact(val)
	if err != nil {
		return s
	}
	out := string(compact)
	if len(out) >= len(s) {
		return s
	}
	return out
}

// foldHomogeneousArrays collapses arrays of >= 8 uniform objects with >= 4 shared keys
// into a compact columnar table object to remove repeated key names.
func foldHomogeneousArrays(v any) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, child := range node {
			out[k] = foldHomogeneousArrays(child)
		}
		return out
	case []any:
		if tbl, ok := tryColumnarTable(node); ok {
			return tbl
		}
		out := make([]any, len(node))
		for i, child := range node {
			out[i] = foldHomogeneousArrays(child)
		}
		return out
	default:
		return v
	}
}

func tryColumnarTable(items []any) (map[string]any, bool) {
	if len(items) < 8 {
		return nil, false
	}
	firstMap, ok := items[0].(map[string]any)
	if !ok || len(firstMap) < 4 {
		return nil, false
	}

	cols := make([]string, 0, len(firstMap))
	for k := range firstMap {
		cols = append(cols, k)
	}
	sort.Strings(cols)

	rows := make([][]any, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok || len(m) != len(cols) {
			return nil, false
		}
		row := make([]any, len(cols))
		for i, col := range cols {
			val, exists := m[col]
			if !exists {
				return nil, false
			}
			row[i] = foldHomogeneousArrays(val)
		}
		rows = append(rows, row)
	}

	tbl := map[string]any{
		"_wiretrim_table": map[string]any{
			"columns": cols,
			"rows":    rows,
		},
	}
	origBytes, err1 := marshalCompact(items)
	tblBytes, err2 := marshalCompact(tbl)
	if err1 != nil || err2 != nil || len(tblBytes)*100 >= len(origBytes)*78 {
		return nil, false
	}
	return tbl, true
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

func compactTestAndBuildLogs(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) < 16 {
		return s
	}

	// Mark lines worth keeping verbatim (errors + 3 lines of surrounding context).
	important := make([]bool, len(lines))
	for i, line := range lines {
		if isErrorOrDiagnosticLine(line) {
			for k := max(0, i-2); k <= min(len(lines)-1, i+3); k++ {
				important[k] = true
			}
		}
	}

	var out []string
	i := 0
	collapsed := false
	for i < len(lines) {
		if important[i] || !isBoilerplateLogLine(lines[i]) {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i
		for j < len(lines) && !important[j] && isBoilerplateLogLine(lines[j]) {
			j++
		}
		runLen := j - i
		if runLen < 6 {
			out = append(out, lines[i:j]...)
			i = j
			continue
		}
		// Keep first 2 and last 2 lines of the passing/progress run for orientation.
		out = append(out, lines[i], lines[i+1])
		out = append(out, fmt.Sprintf("... [wiretrim: %d passing/progress log lines omitted] ...", runLen-4))
		out = append(out, lines[j-2], lines[j-1])
		collapsed = true
		i = j
	}

	if !collapsed {
		return s
	}
	return strings.Join(out, "\n")
}

func isErrorOrDiagnosticLine(line string) bool {
	low := strings.ToLower(line)
	for _, kw := range []string{
		"fail", "error", "panic:", "traceback", "exception", "fatal",
		"assertionerror", "segmentation fault", "undefined:", "cannot ",
		"warn:", "warning:", "expected:", "actual:",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func isBoilerplateLogLine(line string) bool {
	tr := strings.TrimSpace(line)
	if tr == "" {
		return false
	}
	prefixes := []string{
		"--- PASS:", "=== RUN", "=== PAUSE", "=== CONT", "ok  \t", "ok \t", "?   \t",
		"PASS ", "PASSED", "✓ ", "✔ ", "[PASS]",
		"Downloading ", "Using cached ", "Collecting ", "Installing ", "Compiling ",
		"Checking ", "Fresh ", "Locking ", "Creating ", "Pulling ", "Waiting ",
		"Get:", "Hit:", "Fetched ", "added ", "up to date",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(tr, p) {
			return true
		}
	}
	if strings.Contains(tr, " ... ok") || strings.Contains(tr, " ... PASSED") {
		return true
	}
	if strings.Contains(tr, "::") && (strings.HasSuffix(tr, " PASSED") || strings.Contains(tr, " PASSED [")) {
		return true
	}
	// Docker BuildKit step lines like "#14 [internal] ..."
	if strings.HasPrefix(tr, "#") && (strings.Contains(tr, " DONE ") || strings.Contains(tr, " CACHED") || strings.Contains(tr, " [")) {
		return true
	}
	return false
}

func trimLockfilesAndBundles(s string) string {
	if strings.Contains(s, "diff --git ") {
		if trimmed := trimLockfileDiffHunks(s); len(trimmed) < len(s) {
			return trimmed
		}
	}

	lines := strings.Split(s, "\n")
	// Catch giant minified single/few-line JS/CSS bundles (>2000 chars on a line with tiny whitespace ratio).
	if len(lines) <= 10 && len(s) > 3000 {
		for _, ln := range lines {
			if len(ln) > 2500 && strings.Count(ln, " ") < len(ln)/40 {
				return ln[:400] + fmt.Sprintf("\n... [wiretrim: minified bundle line truncated (%d bytes)] ...\n", len(ln)) + ln[len(ln)-200:]
			}
		}
	}

	if len(lines) < 80 {
		return s
	}
	if looksLikeLockfile(lines) {
		sum := sha256.Sum256([]byte(s))
		head := strings.Join(lines[:20], "\n")
		tail := strings.Join(lines[len(lines)-10:], "\n")
		return fmt.Sprintf("%s\n... [wiretrim: %d lockfile lines omitted, sha256:%s] ...\n%s",
			head, len(lines)-30, hex.EncodeToString(sum[:4]), tail)
	}
	return s
}

func trimLockfileDiffHunks(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	changed := false
	i := 0
	for i < len(lines) {
		if !strings.HasPrefix(lines[i], "diff --git ") {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i + 1
		for j < len(lines) && !strings.HasPrefix(lines[j], "diff --git ") {
			j++
		}
		if j-i >= 30 && isLockfileDiffHeader(lines[i]) {
			out = append(out, lines[i])
			if i+1 < j && strings.HasPrefix(lines[i+1], "index ") {
				out = append(out, lines[i+1])
			}
			out = append(out, fmt.Sprintf("... [wiretrim: lockfile diff omitted (%d lines)] ...", j-i))
			changed = true
		} else {
			out = append(out, lines[i:j]...)
		}
		i = j
	}
	if !changed {
		return s
	}
	return strings.Join(out, "\n")
}

func isLockfileDiffHeader(line string) bool {
	for _, name := range []string{
		"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum",
		"Cargo.lock", "poetry.lock", "uv.lock", "composer.lock", "Gemfile.lock",
	} {
		if strings.HasSuffix(line, "/"+name) || strings.HasSuffix(line, " b/"+name) {
			return true
		}
	}
	return false
}

func looksLikeLockfile(lines []string) bool {
	sample := strings.Join(lines[:min(len(lines), 40)], "\n")
	if strings.Contains(sample, `"lockfileVersion"`) || strings.Contains(sample, "# yarn lockfile") {
		return true
	}
	if strings.Contains(sample, "[[package]]") && strings.Contains(sample, "checksum = ") {
		return true
	}
	// go.sum signature: majority of sampled lines contain h1: hashes.
	h1Count := 0
	checked := min(len(lines), 30)
	for _, l := range lines[:checked] {
		if strings.Contains(l, " h1:") || strings.Contains(l, "/go.mod h1:") {
			h1Count++
		}
	}
	return h1Count >= checked/2
}

func trimExcessWhitespace(s string) string {
	// Skip unified diffs so context whitespace stays exact.
	if strings.Contains(s, "\ndiff --git ") || strings.HasPrefix(s, "diff --git ") || strings.Contains(s, "\n@@ ") {
		return multiNLRe.ReplaceAllString(s, "\n\n")
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return multiNLRe.ReplaceAllString(strings.Join(lines, "\n"), "\n\n")
}

func capHugeLines(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) <= 220 {
		return s
	}
	head := strings.Join(lines[:120], "\n")
	tail := strings.Join(lines[len(lines)-80:], "\n")
	return fmt.Sprintf("%s\n... [wiretrim aggressive cap: %d middle lines omitted] ...\n%s", head, len(lines)-200, tail)
}

// compressMCPTextNodes shrinks verbose text embedded inside MCP {"content":[{"type":"text","text":...}]} JSON wrappers.
func compressMCPTextNodes(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	content, ok := m["content"].([]any)
	if !ok {
		return v
	}
	for _, item := range content {
		blk, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if typ, _ := blk["type"].(string); typ != "text" {
			continue
		}
		txt, ok := blk["text"].(string)
		if !ok || len(txt) < 256 {
			continue
		}
		cur := stripANSIAndSpinners(txt)
		cur = stripBase64Blobs(cur)
		cur = trimLockfilesAndBundles(cur)
		cur = compactTestAndBuildLogs(cur)
		cur = collapseRepeatedLines(cur)
		cur = trimExcessWhitespace(cur)
		if len(cur) < len(txt) {
			blk["text"] = cur
		}
	}
	return m
}

func collapseRepeatedLines(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) < 8 {
		return s
	}
	var out []string
	changed := false
	i := 0
	for i < len(lines) {
		j := i + 1
		if strings.TrimSpace(lines[i]) != "" {
			for j < len(lines) && lines[j] == lines[i] {
				j++
			}
		}
		run := j - i
		if run >= 4 {
			out = append(out, lines[i], fmt.Sprintf("... [wiretrim: previous line repeated %d more times] ...", run-1))
			changed = true
		} else {
			out = append(out, lines[i:j]...)
		}
		i = j
	}
	if !changed {
		return s
	}
	return strings.Join(out, "\n")
}

func trimLicenseBoilerplate(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) < 16 {
		return s
	}
	// Only inspect top 35 lines for standard OSS license comment blocks.
	scanEnd := min(len(lines), 35)
	start := -1
	end := -1
	for i := 0; i < scanEnd; i++ {
		if isCommentLine(lines[i]) {
			if start == -1 {
				start = i
			}
			end = i
		} else if start != -1 && strings.TrimSpace(lines[i]) != "" {
			break
		}
	}
	if start == -1 || end-start+1 < 8 {
		return s
	}
	block := strings.Join(lines[start:end+1], "\n")
	licenseName := detectLicenseKind(block)
	if licenseName == "" {
		return s
	}
	marker := fmt.Sprintf("// [wiretrim: %s license header omitted (%d lines)]", licenseName, end-start+1)
	var out []string
	out = append(out, lines[:start]...)
	out = append(out, marker)
	out = append(out, lines[end+1:]...)
	return strings.Join(out, "\n")
}

func isCommentLine(line string) bool {
	tr := strings.TrimSpace(line)
	return strings.HasPrefix(tr, "//") || strings.HasPrefix(tr, "/*") ||
		strings.HasPrefix(tr, "*") || strings.HasPrefix(tr, "*/") ||
		strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, "<!--") ||
		strings.HasPrefix(tr, "-->") || strings.HasPrefix(tr, "{{-/*") ||
		strings.HasPrefix(tr, "{{- /*")
}

func detectLicenseKind(block string) string {
	switch {
	case strings.Contains(block, "Apache License"):
		return "Apache-2.0"
	case strings.Contains(block, "Permission is hereby granted, free of charge"):
		return "MIT"
	case strings.Contains(block, "Redistribution and use in source and binary forms"):
		return "BSD"
	default:
		return ""
	}
}

func truncateSample(s string) string {
	if len(s) <= maxSampleChars {
		return s
	}
	return s[:maxSampleChars] + "\n...[truncated]"
}
