package main

import (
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
