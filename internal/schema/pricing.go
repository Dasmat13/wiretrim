package schema

import "strings"

// ModelPrice defines USD per 1M tokens for a model family.
type ModelPrice struct {
	InputPer1M     float64
	CacheReadPer1M float64
	OutputPer1M    float64
}

var priceTable = []struct {
	prefix string
	price  ModelPrice
}{
	{"claude-opus-4", ModelPrice{InputPer1M: 15.0, CacheReadPer1M: 1.50, OutputPer1M: 75.0}},
	{"claude-3-opus", ModelPrice{InputPer1M: 15.0, CacheReadPer1M: 1.50, OutputPer1M: 75.0}},
	{"claude-sonnet-4", ModelPrice{InputPer1M: 3.0, CacheReadPer1M: 0.30, OutputPer1M: 15.0}},
	{"claude-3-7-sonnet", ModelPrice{InputPer1M: 3.0, CacheReadPer1M: 0.30, OutputPer1M: 15.0}},
	{"claude-3-5-sonnet", ModelPrice{InputPer1M: 3.0, CacheReadPer1M: 0.30, OutputPer1M: 15.0}},
	{"claude-haiku-4", ModelPrice{InputPer1M: 0.80, CacheReadPer1M: 0.08, OutputPer1M: 4.0}},
	{"claude-3-5-haiku", ModelPrice{InputPer1M: 0.80, CacheReadPer1M: 0.08, OutputPer1M: 4.0}},
	{"claude-3-haiku", ModelPrice{InputPer1M: 0.25, CacheReadPer1M: 0.03, OutputPer1M: 1.25}},
	{"gpt-4o-mini", ModelPrice{InputPer1M: 0.15, CacheReadPer1M: 0.075, OutputPer1M: 0.60}},
	{"gpt-4o", ModelPrice{InputPer1M: 2.50, CacheReadPer1M: 1.25, OutputPer1M: 10.0}},
	{"gpt-4.1-mini", ModelPrice{InputPer1M: 0.40, CacheReadPer1M: 0.10, OutputPer1M: 1.60}},
	{"gpt-4.1-nano", ModelPrice{InputPer1M: 0.10, CacheReadPer1M: 0.025, OutputPer1M: 0.40}},
	{"gpt-4.1", ModelPrice{InputPer1M: 2.00, CacheReadPer1M: 0.50, OutputPer1M: 8.00}},
	{"gpt-5", ModelPrice{InputPer1M: 1.25, CacheReadPer1M: 0.125, OutputPer1M: 10.00}},
	{"o3-mini", ModelPrice{InputPer1M: 1.10, CacheReadPer1M: 0.55, OutputPer1M: 4.40}},
	{"o4-mini", ModelPrice{InputPer1M: 1.10, CacheReadPer1M: 0.275, OutputPer1M: 4.40}},
	{"o3", ModelPrice{InputPer1M: 2.00, CacheReadPer1M: 0.50, OutputPer1M: 8.00}},
	{"gemini-2.5-pro", ModelPrice{InputPer1M: 1.25, CacheReadPer1M: 0.31, OutputPer1M: 10.00}},
	{"gemini-2.5-flash", ModelPrice{InputPer1M: 0.15, CacheReadPer1M: 0.0375, OutputPer1M: 0.60}},
}

var defaultPrice = ModelPrice{InputPer1M: 3.0, CacheReadPer1M: 0.30, OutputPer1M: 15.0}

// LookupPrice finds per-million pricing for a model name using prefix matching.
func LookupPrice(model string) ModelPrice {
	low := strings.ToLower(strings.TrimSpace(model))
	for _, entry := range priceTable {
		if strings.Contains(low, entry.prefix) {
			return entry.price
		}
	}
	return defaultPrice
}

// EstimateSavingsUSD calculates input token dollars avoided.
func EstimateSavingsUSD(model string, savedTokens int) float64 {
	if savedTokens <= 0 {
		return 0
	}
	p := LookupPrice(model)
	return float64(savedTokens) * p.InputPer1M / 1_000_000.0
}

// EstimateSpendUSD calculates actual turn spend from upstream token counts.
func EstimateSpendUSD(model string, uncachedIn, cacheReadIn, out int) float64 {
	p := LookupPrice(model)
	return (float64(uncachedIn)*p.InputPer1M +
		float64(cacheReadIn)*p.CacheReadPer1M +
		float64(out)*p.OutputPer1M) / 1_000_000.0
}
