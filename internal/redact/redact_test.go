package redact

import (
	"strings"
	"testing"
)

func TestScanAndRedactDeterministic(t *testing.T) {
	input := strings.Join([]string{
		"GITHUB_TOKEN=ghp_1234567890abcdefghijklmnop",
		"DATABASE_URL=postgres://app:super_secret_pw@db.internal:5432/prod",
		"OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"APP_SECRET=my_real_signing_secret_9876",
		"EXAMPLE_API_KEY=your_example_key_here",
	}, "\n")

	out1, f1 := ScanAndRedact(input)
	out2, f2 := ScanAndRedact(input)

	if out1 != out2 {
		t.Fatalf("redaction was not deterministic:\n%s\n!=\n%s", out1, out2)
	}
	if len(f1) != len(f2) || len(f1) == 0 {
		t.Fatalf("unexpected findings count: %d vs %d", len(f1), len(f2))
	}

	for _, leaked := range []string{
		"ghp_1234567890abcdefghijklmnop",
		"super_secret_pw",
		"sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"my_real_signing_secret_9876",
	} {
		if strings.Contains(out1, leaked) {
			t.Fatalf("secret leaked in redacted output: %s\n%s", leaked, out1)
		}
	}

	if !strings.Contains(out1, "your_example_key_here") {
		t.Fatalf("placeholder value should not have been redacted:\n%s", out1)
	}
	if !strings.Contains(out1, "postgres://app:[REDACTED:DB_PASSWORD#") {
		t.Fatalf("DSN structure should be preserved around redacted password:\n%s", out1)
	}
}

func TestScanAndRedactCleanTextUnchanged(t *testing.T) {
	clean := "func Add(a, b int) int { return a + b }"
	out, findings := ScanAndRedact(clean)
	if out != clean {
		t.Fatalf("expected clean text unchanged, got %q", out)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", findings)
	}
}
