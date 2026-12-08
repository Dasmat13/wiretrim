// Package proxy implements the HTTP reverse proxy for Anthropic and OpenAI APIs,
// live DevTools control endpoints, and zero-lag SSE streaming telemetry.
package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Dasmat13/wiretrim/internal/schema"
	"github.com/Dasmat13/wiretrim/internal/store"
)

const (
	maxReqBodyBytes  = 32 << 20
	maxRespBodyBytes = 16 << 20
)

// Options configures upstream targets, store, UI handler, and callbacks.
type Options struct {
	AnthropicUpstream string
	OpenAIUpstream    string
	Store             *store.Store
	UIHandler         http.Handler
	HTTPClient        *http.Client
	OnTurn            func(store.TurnEvent)
}

// Handler serves local DevTools endpoints and proxies LLM traffic.
type Handler struct {
	anthropicURL *url.URL
	openaiURL    *url.URL
	store        *store.Store
	uiHandler    http.Handler
	client       *http.Client
	onTurn       func(store.TurnEvent)
	mux          *http.ServeMux
}

// New constructs a proxy Handler from opts.
func New(opts Options) (*Handler, error) {
	if opts.AnthropicUpstream == "" {
		opts.AnthropicUpstream = "https://api.anthropic.com"
	}
	if opts.OpenAIUpstream == "" {
		opts.OpenAIUpstream = "https://api.openai.com"
	}
	aURL, err := url.Parse(strings.TrimRight(opts.AnthropicUpstream, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid anthropic upstream %q: %w", opts.AnthropicUpstream, err)
	}
	oURL, err := url.Parse(strings.TrimRight(opts.OpenAIUpstream, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid openai upstream %q: %w", opts.OpenAIUpstream, err)
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				MaxIdleConns:          100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   15 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			},
		}
	}

	h := &Handler{
		anthropicURL: aURL,
		openaiURL:    oURL,
		store:        opts.Store,
		uiHandler:    opts.UIHandler,
		client:       client,
		onTurn:       opts.OnTurn,
		mux:          http.NewServeMux(),
	}
	h.registerRoutes()
	return h, nil
}

func (h *Handler) registerRoutes() {
	h.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	h.mux.HandleFunc("/_api/stats", h.handleStats)
	h.mux.HandleFunc("/_api/events/", h.handleEventDetail)
	h.mux.HandleFunc("/_api/config", h.handleConfig)
	h.mux.HandleFunc("/_api/reset", h.handleReset)
	h.mux.HandleFunc("/_api/stream", h.handleStream)

	if h.uiHandler != nil {
		h.mux.Handle("/_ui", http.RedirectHandler("/_ui/", http.StatusMovedPermanently))
		h.mux.Handle("/_ui/", http.StripPrefix("/_ui/", h.uiHandler))
	}
	h.mux.HandleFunc("/", h.handleProxy)
}

// ServeHTTP dispatches local API/UI routes and upstream proxy calls.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" && h.uiHandler != nil && r.Method == http.MethodGet &&
		strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/_ui/", http.StatusFound)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, h.store.Snapshot())
}

func (h *Handler) handleEventDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/_api/events/")
	ev, ok := h.store.EventByID(id)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (h *Handler) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, h.store.Config())
	case http.MethodPost, http.MethodPatch:
		var patch struct {
			Mode          *store.Mode `json:"mode"`
			RedactSecrets *bool       `json:"redact_secrets"`
			BudgetUSD     *float64    `json:"budget_usd"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&patch); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if patch.Mode != nil && !store.ValidMode(*patch.Mode) {
			http.Error(w, "invalid mode", http.StatusBadRequest)
			return
		}
		updated := h.store.UpdateConfig(func(c *store.Config) {
			if patch.Mode != nil {
				c.Mode = *patch.Mode
			}
			if patch.RedactSecrets != nil {
				c.RedactSecrets = *patch.RedactSecrets
			}
			if patch.BudgetUSD != nil && *patch.BudgetUSD >= 0 {
				c.BudgetUSD = *patch.BudgetUSD
			}
		})
		writeJSON(w, http.StatusOK, updated)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.store.Reset()
	writeJSON(w, http.StatusOK, h.store.Snapshot())
}

func (h *Handler) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, cancel := h.store.Subscribe()
	defer cancel()

	// Send initial snapshot immediately so UI renders without waiting for next turn.
	if b, err := json.Marshal(h.store.Snapshot()); err == nil {
		fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", b)
		flusher.Flush()
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			ev.Diffs = nil
			if b, err := json.Marshal(struct {
				Event store.TurnEvent      `json:"event"`
				Stats store.AggregateStats `json:"stats"`
			}{
				Event: ev,
				Stats: h.store.Snapshot().Stats,
			}); err == nil {
				fmt.Fprintf(w, "event: turn\ndata: %s\n\n", b)
				flusher.Flush()
			}
		case <-keepalive.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (h *Handler) handleProxy(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	cfg := h.store.Config()

	baseURL, provider, forwardPath := h.resolveUpstream(r)
	isProcessPOST := r.Method == http.MethodPost && isProcessablePath(forwardPath)
	isBillablePOST := r.Method == http.MethodPost && isBillablePath(forwardPath)

	if isBillablePOST && cfg.BudgetUSD > 0 && h.store.SpentUSD() >= cfg.BudgetUSD {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error": map[string]any{
				"type":    "budget_exceeded",
				"message": fmt.Sprintf("wiretrim session budget cap ($%.2f) reached", cfg.BudgetUSD),
			},
		})
		return
	}

	rawBody, err := readMaybeGunzip(r, maxReqBodyBytes)
	if err != nil {
		http.Error(w, "failed reading request body", http.StatusBadRequest)
		return
	}

	var proc schema.ProcessResult
	sendBody := rawBody
	if isProcessPOST && len(rawBody) > 0 {
		proc = schema.ProcessRequest(provider, forwardPath, rawBody, cfg)
		if proc.Modified {
			sendBody = proc.Body
		}
		if proc.Provider != "" && proc.Provider != schema.ProviderUnknown {
			provider = proc.Provider
		}
	}

	target := buildTargetURL(baseURL, forwardPath, r.URL.RawQuery)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(sendBody))
	if err != nil {
		http.Error(w, "failed creating upstream request", http.StatusBadGateway)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header)
	// Let Go's transport decode gzip transparently so SSE/JSON telemetry is always readable.
	outReq.Header.Del("Accept-Encoding")
	outReq.Header.Del("Content-Encoding")
	outReq.Host = baseURL.Host

	resp, err := h.client.Do(outReq)
	if err != nil {
		if isBillablePOST {
			ev := h.buildEvent(provider, forwardPath, cfg.Mode, proc, schema.Usage{}, http.StatusBadGateway, start, err.Error())
			h.recordAndNotify(ev)
		}
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyProxyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Encoding")
	w.Header().Del("Content-Length")
	if proc.OrigTokens > 0 {
		w.Header().Set("X-Wiretrim-Saved-Tokens", fmt.Sprintf("%d", proc.SavedTokens))
		w.Header().Set("X-Wiretrim-Mode", string(cfg.Mode))
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	w.WriteHeader(resp.StatusCode)

	var usage schema.Usage
	if isSSE {
		usage = streamAndCollectUsage(w, resp.Body, provider)
	} else {
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRespBodyBytes))
		if len(respBytes) > 0 {
			_, _ = w.Write(respBytes)
		}
		if readErr == nil && isBillablePOST {
			usage = schema.ParseUsageJSON(provider, respBytes)
		}
	}

	if isBillablePOST {
		ev := h.buildEvent(provider, forwardPath, cfg.Mode, proc, usage, resp.StatusCode, start, "")
		h.recordAndNotify(ev)
	}
}

func (h *Handler) buildEvent(
	provider, endpoint string,
	mode store.Mode,
	proc schema.ProcessResult,
	usage schema.Usage,
	status int,
	start time.Time,
	errMsg string,
) store.TurnEvent {
	uncachedIn := usage.InputTokens
	if uncachedIn == 0 && proc.SentTokens > 0 && status < 400 {
		uncachedIn = proc.SentTokens
	}
	// OpenAI reports prompt_tokens inclusive of cached_tokens; Anthropic separates input_tokens from cache_read_input_tokens.
	if provider == schema.ProviderOpenAI && usage.CacheReadTokens > 0 && uncachedIn >= usage.CacheReadTokens {
		uncachedIn -= usage.CacheReadTokens
	}

	spent := schema.EstimateSpendUSD(proc.Model, uncachedIn, usage.CacheReadTokens, usage.OutputTokens)
	return store.TurnEvent{
		Timestamp:       time.Now(),
		Provider:        provider,
		Endpoint:        endpoint,
		Model:           proc.Model,
		Mode:            mode,
		StatusCode:      status,
		Stream:          proc.Stream,
		DurationMs:      time.Since(start).Milliseconds(),
		OrigTokens:      proc.OrigTokens,
		SentTokens:      proc.SentTokens,
		SavedTokens:     proc.SavedTokens,
		PotentialTokens: proc.PotentialTokens,
		SavedPct:        proc.SavedPct,
		SavedUSD:        proc.SavedUSD,
		SpentUSD:        spent,
		UpstreamInTok:   usage.InputTokens,
		UpstreamOutTok:  usage.OutputTokens,
		CacheReadTok:    usage.CacheReadTokens,
		CacheCreateTok:  usage.CacheCreationTokens,
		CacheSafe:       proc.CacheSafe,
		BreakdownBefore: proc.BreakdownBefore,
		BreakdownAfter:  proc.BreakdownAfter,
		Reducers:        proc.Reducers,
		Secrets:         proc.Secrets,
		Diffs:           proc.Diffs,
		Error:           errMsg,
	}
}

func (h *Handler) recordAndNotify(ev store.TurnEvent) {
	recorded := h.store.Record(ev)
	if h.onTurn != nil {
		h.onTurn(recorded)
	}
}

func (h *Handler) resolveUpstream(r *http.Request) (*url.URL, string, string) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/anthropic/") || path == "/anthropic" {
		trimmed := strings.TrimPrefix(path, "/anthropic")
		if trimmed == "" {
			trimmed = "/"
		}
		return h.anthropicURL, schema.ProviderAnthropic, trimmed
	}
	if strings.HasPrefix(path, "/openai/") || path == "/openai" {
		trimmed := strings.TrimPrefix(path, "/openai")
		if trimmed == "" {
			trimmed = "/"
		}
		return h.openaiURL, schema.ProviderOpenAI, trimmed
	}

	hasAnthropicHdr := r.Header.Get("x-api-key") != "" || r.Header.Get("anthropic-version") != ""
	provider := schema.DetectProvider(path, hasAnthropicHdr)
	if provider == schema.ProviderAnthropic {
		return h.anthropicURL, schema.ProviderAnthropic, path
	}
	return h.openaiURL, schema.ProviderOpenAI, path
}

func isProcessablePath(path string) bool {
	return isBillablePath(path) || path == "/v1/messages/count_tokens"
}

func isBillablePath(path string) bool {
	return path == "/v1/messages" ||
		strings.HasPrefix(path, "/v1/chat/completions") ||
		strings.HasPrefix(path, "/v1/responses") ||
		strings.HasPrefix(path, "/v1/completions")
}

func buildTargetURL(base *url.URL, forwardPath, rawQuery string) string {
	joinedPath := strings.TrimRight(base.Path, "/") + forwardPath
	u := *base
	u.Path = joinedPath
	u.RawQuery = rawQuery
	return u.String()
}

func readMaybeGunzip(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()

	var reader io.Reader = io.LimitReader(r.Body, limit)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		reader = io.LimitReader(gz, limit)
	}
	return io.ReadAll(reader)
}

func streamAndCollectUsage(w http.ResponseWriter, body io.Reader, provider string) schema.Usage {
	flusher, canFlush := w.(http.Flusher)
	pr, pw := io.Pipe()
	usageCh := make(chan schema.Usage, 1)

	go func() {
		usageCh <- schema.ParseUsageSSE(provider, pr)
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = w.Write(chunk)
			if canFlush {
				flusher.Flush()
			}
			_, _ = pw.Write(chunk)
		}
		if err != nil {
			break
		}
	}
	_ = pw.Close()
	return <-usageCh
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
	"Host":                true,
}

func copyProxyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
