package compress

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Dasmat13/wiretrim/internal/store"
)

func TestANSIAndSpinnerStrip(t *testing.T) {
	raw := "\x1b[32mDownloading\x1b[0m 10%\r\x1b[32mDownloading\x1b[0m 50%\r\x1b[32mDownloading\x1b[0m 100%\n" +
		strings.Repeat("done line\n", 15)

	pt := NewPrefixTracker()
	res := pt.CompressBlock(raw, BlockOptions{
		Label:       "bash",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected ansi/spinner block to compress")
	}
	if strings.Contains(res.Text, "\x1b[") || strings.Contains(res.Text, "10%") {
		t.Fatalf("expected ANSI codes and stale spinner frames stripped, got:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "Downloading 100%") {
		t.Fatalf("expected final frame preserved, got:\n%s", res.Text)
	}
}

func TestTestLogCompactorPreservesFailures(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "=== RUN   TestCase%d\n--- PASS: TestCase%d (0.00s)\n", i, i)
	}
	b.WriteString("=== RUN   TestBroken\n    foo_test.go:42: expected 42, got 0\n--- FAIL: TestBroken (0.01s)\n")
	for i := 31; i <= 45; i++ {
		fmt.Fprintf(&b, "=== RUN   TestCase%d\n--- PASS: TestCase%d (0.00s)\n", i, i)
	}
	b.WriteString("FAIL\texample.com/pkg\t0.15s\n")

	pt := NewPrefixTracker()
	res := pt.CompressBlock(b.String(), BlockOptions{
		Label:       "go test",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected test log to compress")
	}
	if !strings.Contains(res.Text, "foo_test.go:42: expected 42, got 0") || !strings.Contains(res.Text, "--- FAIL: TestBroken") {
		t.Fatalf("failure details must stay intact:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "omitted") {
		t.Fatalf("expected omitted marker in compacted output:\n%s", res.Text)
	}
}

func TestPytestVerboseLogCompaction(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&b, "tests/test_router.py::test_case_%02d PASSED [ %2d%%]\n", i, i*3)
	}
	b.WriteString("Traceback (most recent call last):\nAssertionError: boom\n")

	pt := NewPrefixTracker()
	res := pt.CompressBlock(b.String(), BlockOptions{
		Label:       "pytest",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected pytest verbose output to compress")
	}
	if !strings.Contains(res.Text, "AssertionError: boom") {
		t.Fatalf("expected traceback preserved")
	}
	if !strings.Contains(res.Text, "omitted") {
		t.Fatalf("expected omitted marker in pytest output:\n%s", res.Text)
	}
}

func TestLockfileDiffHunkTrimmingKeepsCodeHunks(t *testing.T) {
	var b strings.Builder
	b.WriteString("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1,2 +1,2 @@\n-old()\n+new()\n")
	b.WriteString("diff --git a/go.sum b/go.sum\nindex 111..222 100644\n")
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&b, "+github.com/example/pkg%02d v1.0.0 h1:hashvalue=\n", i)
	}

	pt := NewPrefixTracker()
	res := pt.CompressBlock(b.String(), BlockOptions{
		Label:       "git diff",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected lockfile diff hunk to compress")
	}
	if !strings.Contains(res.Text, "+new()") {
		t.Fatalf("code hunk must stay verbatim:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "lockfile diff omitted") {
		t.Fatalf("expected lockfile diff omitted marker:\n%s", res.Text)
	}
}

func TestLicenseHeaderAndRepeatedLines(t *testing.T) {
	raw := strings.Join([]string{
		"/*",
		" * Copyright 2026 The Kubernetes Authors.",
		" *",
		" * Licensed under the Apache License, Version 2.0 (the \"License\");",
		" * you may not use this file except in compliance with the License.",
		" * You may obtain a copy of the License at",
		" *     http://www.apache.org/licenses/LICENSE-2.0",
		" * Unless required by applicable law or agreed to in writing, software",
		" * distributed under the License is distributed on an \"AS IS\" BASIS,",
		" * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.",
		" */",
		"package main",
		"",
		"func hello() {}",
		strings.Repeat("touch: cannot touch '/tmp/x': Read-only file system\n", 10),
	}, "\n")

	pt := NewPrefixTracker()
	res := pt.CompressBlock(raw, BlockOptions{
		Label:       "read",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected license header and repeated errors to compress")
	}
	if !strings.Contains(res.Text, "Apache-2.0 license header omitted") {
		t.Fatalf("expected Apache-2.0 marker:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "previous line repeated 9 more times") {
		t.Fatalf("expected repeated line collapse:\n%s", res.Text)
	}
	if !strings.Contains(res.Text, "func hello() {}") {
		t.Fatalf("expected code body kept:\n%s", res.Text)
	}
}

func TestJSONColumnarTable(t *testing.T) {
	var rows []string
	for i := 0; i < 15; i++ {
		rows = append(rows, fmt.Sprintf(`  {
    "namespace": "production",
    "pod_name": "worker-%d",
    "status": "Running",
    "restarts": 0,
    "node_name": "ip-10-0-1-%d"
  }`, i, i+10))
	}
	raw := "[\n" + strings.Join(rows, ",\n") + "\n]"

	pt := NewPrefixTracker()
	res := pt.CompressBlock(raw, BlockOptions{
		Label:       "kubectl",
		Role:        "tool_result",
		Mode:        store.ModeSafe,
		AllowReduce: true,
	})
	if !res.Changed {
		t.Fatalf("expected pretty JSON array to compress")
	}
	if !strings.Contains(res.Text, `"_wiretrim_table"`) {
		t.Fatalf("expected columnar table fold, got:\n%s", res.Text)
	}
	if res.AfterTokens*100 >= res.BeforeTokens*60 {
		t.Fatalf("expected >40%% savings on repetitive 15-row JSON, got %d -> %d", res.BeforeTokens, res.AfterTokens)
	}
}

func TestPrefixDeterminismAndDedup(t *testing.T) {
	fileBody := strings.Repeat("func compute(x int) int { return x * 2 }\n", 30)

	runPrefix := func(blocks []string) []string {
		pt := NewPrefixTracker()
		out := make([]string, len(blocks))
		for i, blk := range blocks {
			r := pt.CompressBlock(blk, BlockOptions{
				Label:       "read_file",
				Role:        "tool_result",
				Mode:        store.ModeSafe,
				AllowDedup:  true,
				AllowReduce: true,
			})
			out[i] = r.Text
		}
		return out
	}

	turn2 := runPrefix([]string{fileBody, "short ack", fileBody})
	turn3 := runPrefix([]string{fileBody, "short ack", fileBody, "next prompt"})

	if !strings.Contains(turn2[2], "identical to earlier context block") {
		t.Fatalf("expected second occurrence to deduplicate, got:\n%s", turn2[2])
	}
	for i := 0; i < 3; i++ {
		if turn2[i] != turn3[i] {
			t.Fatalf("prefix broke at index %d between turns", i)
		}
	}
}
