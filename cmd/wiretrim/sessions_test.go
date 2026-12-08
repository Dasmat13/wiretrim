package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dasmat13/wiretrim/internal/schema"
	"github.com/Dasmat13/wiretrim/internal/store"
)

func TestBuildRequestFromCodexSessionJSONL(t *testing.T) {
	dir := t.TempDir()
	fpath := filepath.Join(dir, "session.jsonl")

	var testLog strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&testLog, "=== RUN   TestSess%d\n--- PASS: TestSess%d (0.00s)\n", i, i)
	}
	lines := []string{
		`{"type":"turn_context","payload":{"model":"gpt-5"}}`,
		`{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"run tests"}]}}`,
		fmt.Sprintf(`{"type":"response_item","payload":{"type":"custom_tool_call_output","output":[{"type":"input_text","text":%q}]}}`, testLog.String()),
	}
	if err := os.WriteFile(fpath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	prov, path, raw, ok := buildRequestFromSessionJSONL(fpath)
	if !ok || prov != schema.ProviderOpenAI || path != "/v1/responses" {
		t.Fatalf("unexpected parse result: ok=%v prov=%s path=%s", ok, prov, path)
	}
	res := schema.ProcessRequest(prov, path, raw, store.Config{Mode: store.ModeSafe, RedactSecrets: true})
	if res.SavedTokens <= 0 {
		t.Fatalf("expected positive token savings on codex session log")
	}
}
