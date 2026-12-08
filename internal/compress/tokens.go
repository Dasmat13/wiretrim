package compress

import (
	"math"
	"unicode"
)

// EstimateTokens approximates BPE token count quickly without external tokenizer tables.
// JSON/code syntax splits more densely than English prose, so punctuation runs are weighted.
func EstimateTokens(s string) int {
	if len(s) == 0 {
		return 0
	}
	words := 0
	punct := 0
	inWord := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			inWord = false
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			if !inWord {
				words++
				inWord = true
			}
			continue
		}
		inWord = false
		punct++
	}

	// Combine word-based estimate and byte-length floor (~3.8 bytes/token).
	byUnits := float64(words)*1.25 + float64(punct)*0.55
	byBytes := float64(len(s)) / 3.8
	est := int(math.Round((byUnits + byBytes) / 2.0))
	if est < 1 {
		return 1
	}
	return est
}
