package main

import (
	"log"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

var secretPartsByEntity = map[string][]string{
	"AWS":           {"secret_access_key"},
	"AWSSessionKey": {"secret_access_key", "session_token"},
}

var urlEncodableChars = map[rune]string{
	'/': `(?:/|%2[fF])`,
	'+': `(?:\+|%2[bB])`,
	'=': `(?:=|%3[dD])`,
}

func secretPartResults(runes *runeIndex, entity string, res detectors.Result, score float64, runeBase int) []analyzeResult {
	var out []analyzeResult
	for _, name := range secretPartsByEntity[entity] {
		secret := res.SecretParts[name]
		if secret == "" || secret == string(res.Raw) || isObviousPlaceholder(secret) {
			continue
		}
		pattern := secretPattern(secret)
		if pattern == nil {
			continue
		}
		for _, loc := range pattern.FindAllIndex(runes.data, -1) {
			found := runes.data[loc[0]:loc[1]]
			start, end, ok := runes.offsets(found, loc[0])
			if !ok {
				continue
			}
			out = append(out, analyzeResult{
				EntityType: entity,
				Start:      runeBase + start,
				End:        runeBase + end,
				Score:      score,
				Source:     "trufflehog",
				raw:        string(found),
				partSecret: secret,
			})
		}
	}
	return out
}

func secretPattern(secret string) *regexp.Regexp {
	var pattern strings.Builder
	for _, r := range secret {
		if alternation, ok := urlEncodableChars[r]; ok {
			pattern.WriteString(alternation)
			continue
		}
		pattern.WriteString(regexp.QuoteMeta(string(r)))
	}
	compiled, err := regexp.Compile(pattern.String())
	if err != nil { // an oversized secret must not take the analyzer down
		return nil
	}
	return compiled
}

// repeatedSecretParts finds, across the whole request, every further copy of the
// secret parts found inside a window; a copy outside that window has no key ID
// near it for the detector to pair it with.
func repeatedSecretParts(data []byte, found []analyzeResult) []analyzeResult {
	var out []analyzeResult
	seen := map[string]bool{}
	type span struct {
		entity     string
		start, end int
	}
	reported := map[span]bool{} // already reported by a window; a second finding adds nothing
	for _, f := range found {
		if f.partSecret != "" {
			reported[span{f.EntityType, f.Start, f.End}] = true
		}
	}
	for _, f := range found {
		if f.partSecret == "" || seen[f.EntityType+"\x00"+f.partSecret] {
			continue
		}
		seen[f.EntityType+"\x00"+f.partSecret] = true
		pattern := secretPattern(f.partSecret)
		if pattern == nil {
			log.Printf("scan secret_part_uncompilable entity=%s secret_len=%d", f.EntityType, len(f.partSecret))
			continue
		}
		runes := &runeIndex{data: data}
		for _, loc := range pattern.FindAllIndex(data, -1) {
			match := data[loc[0]:loc[1]]
			start, end, ok := runes.offsets(match, loc[0])
			if !ok || reported[span{f.EntityType, start, end}] {
				continue
			}
			out = append(out, analyzeResult{EntityType: f.EntityType, Start: start, End: end, Score: f.Score, Source: f.Source, raw: string(match), partSecret: f.partSecret})
		}
	}
	return out
}
