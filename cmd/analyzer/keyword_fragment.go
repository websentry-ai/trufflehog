package main

import (
	"bytes"
	"unicode"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
)

const (
	reasonVendorKeywordFragment = "vendor_keyword_fragment"
	keywordLookbehind           = 64
)

func keywordOnlyInsideWords(data []byte, raw string, keywords []string) bool {
	if len(keywords) == 0 || hasDistinctiveKeyPrefix(raw) {
		return false
	}
	rb := []byte(raw)
	fragmentOnly := false
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		off = pos + 1
		before := data[max(0, pos-keywordLookbehind):pos]
		label := string(before[max(0, len(before)-credentialContextWindow):])
		if classify.IsCredentialContext(labelSeparatorsToSpace(label)) ||
			classify.IsCredentialAssignment(label) {
			return false
		}
		fragments, whole := keywordUses(before, keywords)
		if whole > 0 {
			return false
		}
		fragmentOnly = fragmentOnly || fragments > 0
	}
	return fragmentOnly
}

func keywordUses(before []byte, keywords []string) (fragments, whole int) {
	lower := bytes.ToLower(before)
	for _, kw := range keywords {
		k := bytes.ToLower([]byte(kw))
		for off := 0; len(k) > 0; {
			i := bytes.Index(lower[off:], k)
			if i < 0 {
				break
			}
			start := off + i
			off = start + 1
			if isWholeWordAt(before, start, start+len(k)) {
				whole++
			} else {
				fragments++
			}
		}
	}
	return fragments, whole
}

func isWholeWordAt(text []byte, start, end int) bool {
	return wordBreak(text, start) && wordBreak(text, end)
}

func wordBreak(text []byte, at int) bool {
	if at <= 0 || at >= len(text) {
		return true
	}
	prev, next := rune(text[at-1]), rune(text[at])
	if !unicode.IsLetter(prev) || !unicode.IsLetter(next) {
		return true
	}
	return unicode.IsLower(prev) && unicode.IsUpper(next)
}
