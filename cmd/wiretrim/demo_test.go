package main

import (
	"net/http/httptest"
	"testing"

	"github.com/Dasmat13/wiretrim/internal/proxy"
	"github.com/Dasmat13/wiretrim/internal/store"
)

func TestDemoRequestsThroughMockUpstream(t *testing.T) {
	up := startMockLLMUpstream()
	defer up.Close()

	st := store.New(store.Config{Mode: store.ModeSafe, RedactSecrets: true}, 20)
	h, err := proxy.New(proxy.Options{
		AnthropicUpstream: up.URL,
		OpenAIUpstream:    up.URL,
		Store:             st,
	})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	srv := httptest.NewServer(h)
	defer srv.Close()

	replayDemoTurns(srv.URL)

	snap := st.Snapshot()
	if snap.Stats.Requests != len(demoRequests()) {
		t.Fatalf("expected %d requests, got %d", len(demoRequests()), snap.Stats.Requests)
	}
	if snap.Stats.SavedTokens <= 0 || snap.Stats.SecretsBlocked < 2 {
		t.Fatalf("expected savings and >=2 secrets blocked, got %+v", snap.Stats)
	}
}
