package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Dasmat13/wiretrim/internal/schema"
	"github.com/Dasmat13/wiretrim/internal/store"
)

type sessionReport struct {
	FilesAnalyzed int
	OrigTokens    int
	SentTokens    int
	SavedTokens   int
	SavedUSD      float64
	SecretsFound  int
	Before        store.ContextBreakdown
	After         store.ContextBreakdown
	Reducers      map[string]store.ReducerStat
	SecretKinds   map[string]int
}

func runSessionsBench(rootDir string, limit int, mode store.Mode) int {
	paths, err := collectSessionFiles(rootDir, limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan sessions: %v\n", err)
		return 1
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "no .jsonl session logs found (checked ~/.codex/sessions and ~/.claude/projects, or pass --sessions <dir>)")
		return 1
	}

	rep := sessionReport{
		Reducers:    make(map[string]store.ReducerStat),
		SecretKinds: make(map[string]int),
	}

	for _, p := range paths {
		provider, apiPath, rawReq, ok := buildRequestFromSessionJSONL(p)
		if !ok {
			continue
		}
		res := schema.ProcessRequest(provider, apiPath, rawReq, store.Config{
			Mode:          mode,
			RedactSecrets: true,
		})
		if res.OrigTokens == 0 {
			continue
		}
		rep.FilesAnalyzed++
		rep.OrigTokens += res.OrigTokens
		rep.SentTokens += res.SentTokens
		rep.SavedTokens += res.SavedTokens
		rep.SavedUSD += res.SavedUSD
		rep.Before.SystemTokens += res.BreakdownBefore.SystemTokens
		rep.Before.ToolsTokens += res.BreakdownBefore.ToolsTokens
		rep.Before.ToolOutputTokens += res.BreakdownBefore.ToolOutputTokens
		rep.Before.ChatTokens += res.BreakdownBefore.ChatTokens
		rep.After.SystemTokens += res.BreakdownAfter.SystemTokens
		rep.After.ToolsTokens += res.BreakdownAfter.ToolsTokens
		rep.After.ToolOutputTokens += res.BreakdownAfter.ToolOutputTokens
		rep.After.ChatTokens += res.BreakdownAfter.ChatTokens

		for _, r := range res.Reducers {
			cur := rep.Reducers[r.Name]
			cur.Name = r.Name
			cur.SavedTokens += r.SavedTokens
			cur.SavedChars += r.SavedChars
			cur.Hits += r.Hits
			rep.Reducers[r.Name] = cur
		}
		for _, s := range res.Secrets {
			rep.SecretsFound += s.Count
			rep.SecretKinds[s.Kind] += s.Count
		}
	}

	if rep.FilesAnalyzed == 0 {
		fmt.Fprintln(os.Stderr, "no parseable session turns found in discovered .jsonl files")
		return 1
	}

	savedPct := 0.0
	if rep.OrigTokens > 0 {
		savedPct = float64(rep.SavedTokens) * 100 / float64(rep.OrigTokens)
	}
	toolBefore := rep.Before.ToolOutputTokens
	toolAfter := rep.After.ToolOutputTokens
	toolCutPct := 0.0
	if toolBefore > 0 {
		toolCutPct = float64(toolBefore-toolAfter) * 100 / float64(toolBefore)
	}

	fmt.Printf("wiretrim session bench (%s mode, %d real sessions)\n", mode, rep.FilesAnalyzed)
	fmt.Println(strings.Repeat("-", 62))
	fmt.Printf("Total context tokens:  %d -> %d\n", rep.OrigTokens, rep.SentTokens)
	fmt.Printf("Total tokens saved:    %d (%.1f%%)\n", rep.SavedTokens, savedPct)
	fmt.Printf("Tool output tokens:    %d -> %d (-%.1f%%)\n", toolBefore, toolAfter, toolCutPct)
	fmt.Printf("Est. final-turn USD:   $%.4f saved\n", rep.SavedUSD)

	if len(rep.Reducers) > 0 {
		fmt.Println("\nReducers:")
		var list []store.ReducerStat
		for _, v := range rep.Reducers {
			list = append(list, v)
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].SavedTokens > list[j].SavedTokens
		})
		for _, r := range list {
			fmt.Printf("  %-16s -%6d tok  (%dx)\n", r.Name, r.SavedTokens, r.Hits)
		}
	}
	if rep.SecretsFound > 0 {
		fmt.Printf("\nSecrets detected across logs: %d\n", rep.SecretsFound)
		for k, c := range rep.SecretKinds {
			fmt.Printf("  %-16s x%d\n", k, c)
		}
	}
	return 0
}

func collectSessionFiles(rootDir string, limit int) ([]string, error) {
	var roots []string
	if strings.TrimSpace(rootDir) != "" {
		roots = []string{rootDir}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		for _, candidate := range []string{
			filepath.Join(home, ".codex", "sessions"),
			filepath.Join(home, ".claude", "projects"),
		} {
			if info, err := os.Stat(candidate); err == nil && info.IsDir() {
				roots = append(roots, candidate)
			}
		}
	}

	type fileEntry struct {
		path    string
		mtimeNs int64
	}
	var found []fileEntry
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
				return nil
			}
			info, statErr := d.Info()
			if statErr != nil || info.Size() < 1024 {
				return nil
			}
			found = append(found, fileEntry{path: path, mtimeNs: info.ModTime().UnixNano()})
			return nil
		})
	}

	sort.Slice(found, func(i, j int) bool {
		return found[i].mtimeNs > found[j].mtimeNs
	})
	if limit > 0 && len(found) > limit {
		found = found[:limit]
	}
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = f.path
	}
	return out, nil
}

func buildRequestFromSessionJSONL(path string) (provider, apiPath string, raw []byte, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", nil, false
	}
	defer f.Close()

	var codexItems []any
	var claudeMsgs []any
	model := ""

	br := bufio.NewReaderSize(f, 128*1024)
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			var row map[string]any
			if json.Unmarshal(line, &row) == nil {
				rowType, _ := row["type"].(string)
				switch rowType {
				case "turn_context":
					if p, isMap := row["payload"].(map[string]any); isMap {
						if m, hasM := p["model"].(string); hasM && m != "" {
							model = m
						}
					}
				case "response_item":
					if p, isMap := row["payload"].(map[string]any); isMap {
						pt, _ := p["type"].(string)
						if pt == "message" || pt == "function_call_output" || pt == "custom_tool_call_output" || pt == "function_call" || pt == "custom_tool_call" {
							codexItems = append(codexItems, p)
						}
					}
				case "user", "assistant":
					if msg, isMap := row["message"].(map[string]any); isMap {
						if m, hasM := msg["model"].(string); hasM && m != "" {
							model = m
						}
						claudeMsgs = append(claudeMsgs, msg)
					}
				}
			}
		}
		if readErr != nil {
			break
		}
	}

	if len(codexItems) > 0 {
		if model == "" {
			model = "gpt-5"
		}
		b, err := json.Marshal(map[string]any{
			"model": model,
			"input": codexItems,
		})
		return schema.ProviderOpenAI, "/v1/responses", b, err == nil
	}
	if len(claudeMsgs) > 0 {
		if model == "" {
			model = "claude-sonnet-4-20250514"
		}
		b, err := json.Marshal(map[string]any{
			"model":    model,
			"messages": claudeMsgs,
		})
		return schema.ProviderAnthropic, "/v1/messages", b, err == nil
	}
	return "", "", nil, false
}
