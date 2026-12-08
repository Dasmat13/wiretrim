package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestMergeProxyEnvOverridesExistingVars(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_BASE_URL=https://old.example",
		"OPENAI_BASE_URL=https://old.example/v1",
		"HOME=/home/user",
	}
	out := mergeProxyEnv(in, "http://127.0.0.1:9999")

	joined := strings.Join(out, "\n")
	if strings.Contains(joined, "old.example") {
		t.Fatalf("expected old base URLs stripped, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ANTHROPIC_BASE_URL=http://127.0.0.1:9999") {
		t.Fatalf("missing ANTHROPIC_BASE_URL in:\n%s", joined)
	}
	if !strings.Contains(joined, "OPENAI_BASE_URL=http://127.0.0.1:9999/v1") {
		t.Fatalf("missing OPENAI_BASE_URL in:\n%s", joined)
	}
}

func TestRunWrapPreservesExitCode(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	if code := runWrap([]string{"--no-ui", "--", shPath, "-c", "exit 0"}); code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if code := runWrap([]string{"--no-ui", "--", shPath, "-c", "exit 7"}); code != 7 {
		t.Fatalf("expected exit 7, got %d", code)
	}
}
