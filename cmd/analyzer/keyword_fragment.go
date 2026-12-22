package main

import (
	"bytes"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
)

const (
	reasonVendorKeywordFragment = "vendor_keyword_fragment"
	keywordLookbehind           = 64
)

func keywordOnlyInsideWords(data []byte, raw string, keywords []string) bool {
	if len(keywords) == 0 || hasDistinctiveKeyPrefix(raw) || containsKeyword(raw, keywords) {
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
		if whole > 0 || keywordEndsOwningKey(before, keywords) {
			return false
		}
		fragmentOnly = fragmentOnly || fragments > 0
	}
	return fragmentOnly
}

func keywordEndsOwningKey(before []byte, keywords []string) bool {
	key := bytes.TrimRight(before, " \t\"'`")
	assigned := bytes.TrimRight(key, ":=>")
	if len(assigned) == len(key) {
		return false
	}
	name := asciiLower(bytes.TrimRight(assigned, " \t\"'`"))
	for _, kw := range keywords {
		if kw != "" && bytes.HasSuffix(name, asciiLower([]byte(kw))) {
			return true
		}
	}
	return false
}

func (d *documentFacts) hasWholeKeyword(keywords []string) bool {
	if d.lower == nil {
		d.lower = asciiLower(d.data)
		d.wholeKeyword = map[string]bool{}
	}
	for _, kw := range keywords {
		whole, seen := d.wholeKeyword[kw]
		if !seen {
			whole = hasWholeUse(d.data, d.lower, asciiLower([]byte(kw)))
			d.wholeKeyword[kw] = whole
		}
		if whole {
			return true
		}
	}
	return false
}

func hasWholeUse(text, lower, keyword []byte) bool {
	for off := 0; len(keyword) > 0; {
		i := bytes.Index(lower[off:], keyword)
		if i < 0 {
			return false
		}
		if startsWord(text, off+i) {
			return true
		}
		off += i + 1
	}
	return false
}

func containsKeyword(raw string, keywords []string) bool {
	lower := asciiLower([]byte(raw))
	for _, kw := range keywords {
		if kw != "" && bytes.Contains(lower, asciiLower([]byte(kw))) {
			return true
		}
	}
	return false
}

func keywordUses(before []byte, keywords []string) (fragments, whole int) {
	lower := asciiLower(before)
	for _, kw := range keywords {
		k := asciiLower([]byte(kw))
		for off := 0; len(k) > 0; {
			i := bytes.Index(lower[off:], k)
			if i < 0 {
				break
			}
			start := off + i
			off = start + 1
			if startsWord(before, start) {
				whole++
			} else {
				fragments++
			}
		}
	}
	return fragments, whole
}

func asciiLower(text []byte) []byte {
	lower := bytes.Clone(text)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	return lower
}

func startsWord(text []byte, at int) bool {
	if at <= 0 {
		return true
	}
	prev, next := text[at-1], text[at]
	if !isASCIILetter(prev) {
		return true
	}
	return isASCIILower(prev) && !isASCIILower(next)
}

func isASCIILower(c byte) bool { return c >= 'a' && c <= 'z' }

func isASCIILetter(c byte) bool { return isASCIILower(c) || (c >= 'A' && c <= 'Z') }
