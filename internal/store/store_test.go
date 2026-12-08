package store

import "testing"

func TestRingBufferAndSnapshotOrdering(t *testing.T) {
	st := New(Config{Mode: ModeSafe, RedactSecrets: true}, 3)

	for i := 1; i <= 5; i++ {
		st.Record(TurnEvent{
			Model:       "gpt-4o",
			OrigTokens:  1000,
			SentTokens:  600,
			SavedTokens: 400,
			Diffs:       []BlockDiff{{Label: "b"}},
		})
	}

	snap := st.Snapshot()
	if snap.Stats.Requests != 5 || snap.Stats.SavedTokens != 2000 {
		t.Fatalf("unexpected aggregate stats: %+v", snap.Stats)
	}
	if len(snap.Events) != 3 {
		t.Fatalf("expected ring buffer capped at 3, got %d", len(snap.Events))
	}
	for _, ev := range snap.Events {
		if len(ev.Diffs) != 0 {
			t.Fatalf("snapshot list should omit diffs for lightweight polling")
		}
	}

	full, ok := st.EventByID(snap.Events[0].ID)
	if !ok || len(full.Diffs) != 1 {
		t.Fatalf("EventByID should return full diffs")
	}
}
