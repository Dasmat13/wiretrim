// Package store holds runtime configuration, aggregate token/cost counters,
// and a bounded history of proxied API turns with live SSE subscriptions.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Mode controls how wiretrim handles outgoing request payloads.
type Mode string

const (
	ModeSafe       Mode = "safe"       // Deterministic prefix-cache-safe tool/log compression.
	ModeAggressive Mode = "aggressive" // Tighter thresholds across tool and pasted text blocks.
	ModeObserve    Mode = "observe"    // Dry-run: measures savings without modifying requests.
	ModeOff        Mode = "off"        // Pure passthrough for compression.
)

// ValidMode reports whether m is a supported compression mode.
func ValidMode(m Mode) bool {
	switch m {
	case ModeSafe, ModeAggressive, ModeObserve, ModeOff:
		return true
	default:
		return false
	}
}

// Config contains live-toggleable proxy settings.
type Config struct {
	Mode          Mode    `json:"mode"`
	RedactSecrets bool    `json:"redact_secrets"`
	BudgetUSD     float64 `json:"budget_usd"` // 0 disables spend circuit breaker.
}

// ContextBreakdown attributes input tokens by role/section.
type ContextBreakdown struct {
	SystemTokens     int `json:"system_tokens"`
	ToolsTokens      int `json:"tools_tokens"`
	ToolOutputTokens int `json:"tool_output_tokens"`
	ChatTokens       int `json:"chat_tokens"`
}

// Total returns the sum of all tracked context sections.
func (b ContextBreakdown) Total() int {
	return b.SystemTokens + b.ToolsTokens + b.ToolOutputTokens + b.ChatTokens
}

// ReducerStat records how many characters and estimated tokens one pass removed.
type ReducerStat struct {
	Name        string `json:"name"`
	SavedChars  int    `json:"saved_chars"`
	SavedTokens int    `json:"saved_tokens"`
	Hits        int    `json:"hits"`
}

// SecretFinding describes a redacted credential without storing raw secret text.
type SecretFinding struct {
	Kind   string `json:"kind"`
	Masked string `json:"masked"`
	Count  int    `json:"count"`
}

// BlockDiff captures a concise before/after preview of a compressed block.
type BlockDiff struct {
	Label        string   `json:"label"`
	BeforeTokens int      `json:"before_tokens"`
	AfterTokens  int      `json:"after_tokens"`
	Reducers     []string `json:"reducers"`
	BeforeSample string   `json:"before_sample"`
	AfterSample  string   `json:"after_sample"`
}

// TurnEvent captures one proxied LLM API request and response summary.
type TurnEvent struct {
	ID              string           `json:"id"`
	Timestamp       time.Time        `json:"timestamp"`
	Provider        string           `json:"provider"`
	Endpoint        string           `json:"endpoint"`
	Model           string           `json:"model"`
	Mode            Mode             `json:"mode"`
	StatusCode      int              `json:"status_code"`
	Stream          bool             `json:"stream"`
	DurationMs      int64            `json:"duration_ms"`
	OrigTokens      int              `json:"orig_tokens"`
	SentTokens      int              `json:"sent_tokens"`
	SavedTokens     int              `json:"saved_tokens"`
	PotentialTokens int              `json:"potential_tokens"` // Equal to SavedTokens unless mode=observe.
	SavedPct        float64          `json:"saved_pct"`
	SavedUSD        float64          `json:"saved_usd"`
	SpentUSD        float64          `json:"spent_usd"`
	UpstreamInTok   int              `json:"upstream_in_tokens"`
	UpstreamOutTok  int              `json:"upstream_out_tokens"`
	CacheReadTok    int              `json:"cache_read_tokens"`
	CacheCreateTok  int              `json:"cache_create_tokens"`
	CacheSafe       bool             `json:"cache_safe"`
	BreakdownBefore ContextBreakdown `json:"breakdown_before"`
	BreakdownAfter  ContextBreakdown `json:"breakdown_after"`
	Reducers        []ReducerStat    `json:"reducers,omitempty"`
	Secrets         []SecretFinding  `json:"secrets,omitempty"`
	Diffs           []BlockDiff      `json:"diffs,omitempty"`
	Error           string           `json:"error,omitempty"`
}

// AggregateStats summarizes session-wide savings and context composition.
type AggregateStats struct {
	StartedAt       time.Time        `json:"started_at"`
	Requests        int              `json:"requests"`
	OrigTokens      int              `json:"orig_tokens"`
	SentTokens      int              `json:"sent_tokens"`
	SavedTokens     int              `json:"saved_tokens"`
	PotentialTokens int              `json:"potential_tokens"`
	SavedPct        float64          `json:"saved_pct"`
	SavedUSD        float64          `json:"saved_usd"`
	SpentUSD        float64          `json:"spent_usd"`
	CacheReadTokens int              `json:"cache_read_tokens"`
	SecretsBlocked  int              `json:"secrets_blocked"`
	Breakdown       ContextBreakdown `json:"breakdown"`
	ReducerTotals   []ReducerStat    `json:"reducer_totals"`
}

// Snapshot combines current config, stats, and recent turn summaries.
type Snapshot struct {
	Config Config         `json:"config"`
	Stats  AggregateStats `json:"stats"`
	Events []TurnEvent    `json:"events"`
}

// Store maintains bounded turn history, cumulative metrics, and SSE subscribers.
type Store struct {
	mu          sync.RWMutex
	startedAt   time.Time
	cfg         Config
	maxEvents   int
	events      []TurnEvent
	stats       AggregateStats
	reducerMap  map[string]ReducerStat
	subscribers map[chan TurnEvent]struct{}
}

// New creates a Store holding up to maxEvents recent turns.
func New(cfg Config, maxEvents int) *Store {
	if !ValidMode(cfg.Mode) {
		cfg.Mode = ModeSafe
	}
	if maxEvents <= 0 {
		maxEvents = 200
	}
	now := time.Now()
	return &Store{
		startedAt:   now,
		cfg:         cfg,
		maxEvents:   maxEvents,
		events:      make([]TurnEvent, 0, maxEvents),
		stats:       AggregateStats{StartedAt: now},
		reducerMap:  make(map[string]ReducerStat),
		subscribers: make(map[chan TurnEvent]struct{}),
	}
}

// Config returns a copy of the active runtime config.
func (s *Store) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// UpdateConfig updates runtime configuration atomically.
func (s *Store) UpdateConfig(fn func(*Config)) Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.cfg)
	if !ValidMode(s.cfg.Mode) {
		s.cfg.Mode = ModeSafe
	}
	return s.cfg
}

// SpentUSD returns total upstream spend recorded in this session.
func (s *Store) SpentUSD() float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stats.SpentUSD
}

// Record stores a completed turn and broadcasts it to live subscribers.
func (s *Store) Record(ev TurnEvent) TurnEvent {
	if ev.ID == "" {
		ev.ID = newID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}

	s.mu.Lock()
	s.stats.Requests++
	s.stats.OrigTokens += ev.OrigTokens
	s.stats.SentTokens += ev.SentTokens
	s.stats.SavedTokens += ev.SavedTokens
	s.stats.PotentialTokens += ev.PotentialTokens
	s.stats.SavedUSD += ev.SavedUSD
	s.stats.SpentUSD += ev.SpentUSD
	s.stats.CacheReadTokens += ev.CacheReadTok
	for _, f := range ev.Secrets {
		s.stats.SecretsBlocked += f.Count
	}
	s.stats.Breakdown.SystemTokens += ev.BreakdownAfter.SystemTokens
	s.stats.Breakdown.ToolsTokens += ev.BreakdownAfter.ToolsTokens
	s.stats.Breakdown.ToolOutputTokens += ev.BreakdownAfter.ToolOutputTokens
	s.stats.Breakdown.ChatTokens += ev.BreakdownAfter.ChatTokens

	for _, r := range ev.Reducers {
		cur := s.reducerMap[r.Name]
		cur.Name = r.Name
		cur.SavedChars += r.SavedChars
		cur.SavedTokens += r.SavedTokens
		cur.Hits += r.Hits
		s.reducerMap[r.Name] = cur
	}
	if s.stats.OrigTokens > 0 {
		s.stats.SavedPct = float64(s.stats.SavedTokens) * 100 / float64(s.stats.OrigTokens)
	}
	s.stats.ReducerTotals = sortedReducers(s.reducerMap)

	s.events = append(s.events, ev)
	if len(s.events) > s.maxEvents {
		copy(s.events, s.events[len(s.events)-s.maxEvents:])
		s.events = s.events[:s.maxEvents]
	}

	subs := make([]chan TurnEvent, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			// Drop slow UI subscriber frames instead of stalling proxied traffic.
		}
	}
	return ev
}

// Reset clears recorded history and counters while keeping config intact.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startedAt = time.Now()
	s.events = s.events[:0]
	s.stats = AggregateStats{StartedAt: s.startedAt}
	s.reducerMap = make(map[string]ReducerStat)
}

// Snapshot returns current config, aggregate stats, and newest-first events.
// Diffs are omitted from list responses to keep payloads fast; use EventByID for details.
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]TurnEvent, 0, len(s.events))
	for i := len(s.events) - 1; i >= 0; i-- {
		ev := s.events[i]
		ev.Diffs = nil
		out = append(out, ev)
	}
	return Snapshot{
		Config: s.cfg,
		Stats:  s.stats,
		Events: out,
	}
}

// EventByID returns the full event including block diffs for inspection.
func (s *Store) EventByID(id string) (TurnEvent, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].ID == id {
			return s.events[i], true
		}
	}
	return TurnEvent{}, false
}

// Subscribe registers a buffered channel receiving new TurnEvents.
func (s *Store) Subscribe() (<-chan TurnEvent, func()) {
	ch := make(chan TurnEvent, 32)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()

	cancel := func() {
		s.mu.Lock()
		if _, ok := s.subscribers[ch]; ok {
			delete(s.subscribers, ch)
			close(ch)
		}
		s.mu.Unlock()
	}
	return ch, cancel
}

func sortedReducers(m map[string]ReducerStat) []ReducerStat {
	out := make([]ReducerStat, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	// Simple insertion sort; map has <= 8 reducers.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].SavedTokens > out[j-1].SavedTokens; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func newID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return time.Now().Format("150405.000")
	}
	return hex.EncodeToString(b[:])
}
