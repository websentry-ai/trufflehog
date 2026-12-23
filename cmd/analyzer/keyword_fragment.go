package main

import (
	"bytes"
	"context"
	"sort"
	"strings"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
)

const (
	reasonVendorKeywordFragment = "vendor_keyword_fragment"
	keywordLookbehind           = 64
	maxWordRunLen               = 32
	fragmentScanBudgetBytes     = 64 << 20
)

const (
	secretLabelTail  = `(?:\d*\b|[A-Z])`
	secretLabelNames = `tokens?|key|secret|pwd|pass(?:word|wd|phrase|code)?|auth|creds?|credentials?|authorization|psk|pat`
)

var secretLabelWord = regexp.MustCompile(
	`(?:^|[^A-Za-z])(?i:` + secretLabelNames + `)` + secretLabelTail +
		`|[a-z](?:Tokens?|Key|Secret|Pwd|Pass(?:word|wd|phrase|code)?|Auth|Creds?|Credentials?|Authorization)` + secretLabelTail)

var trailingSecretLabel = regexp.MustCompile(
	"^[ \t\"'`)\\]]*(?i:is|was|are|as)[ \t]+(?:[A-Za-z]+[ \t]+){0,3}?(?i:" + secretLabelNames + `)\b`)

var quotedName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_\-]*$`)

const (
	assignmentPadding   = " \t\r\n\"'`\\([{|>-"
	stringPrefixes      = "bfruBFRU"
	assignmentOperators = "=:>"
	rowSeparators       = "|,;\t"
	valueQuotes         = " \"'`"
	fullwidthColon      = "："
	headingRule         = "==="
)

func (d *documentFacts) keywordOnlyInsideWords(raw string, keywords []string) bool {
	if len(keywords) == 0 || d.labelledOuter || hasDistinctiveKeyPrefix(raw) || containsKeyword(raw, keywords) {
		return false
	}
	memo := raw + "\x00" + strings.Join(keywords, "\x00")
	decided, seen := d.fragmentOnly[memo]
	if !seen {
		decided = !d.hasWholeKeyword(keywords) && d.spendScan() && d.everyUseIsAFragment(raw, keywords)
		if d.fragmentOnly == nil {
			d.fragmentOnly = map[string]bool{}
		}
		d.fragmentOnly[memo] = decided
	}
	return decided
}

func (d *documentFacts) spendScan() bool {
	d.scannedBytes += len(d.data)
	return d.scannedBytes <= fragmentScanBudgetBytes
}

func (d *documentFacts) everyUseIsAFragment(raw string, keywords []string) bool {
	rb := []byte(raw)
	fragmentOnly := false
	for off := 0; off+len(rb) <= len(d.data); {
		i := bytes.Index(d.data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		off = pos + 1
		before := d.data[max(0, pos-credentialContextWindow):pos]
		if hasSecretLabel(before) || isAssigned(before) || inUserinfoAt(d.data, pos, len(raw)) ||
			trailingSecretLabel.Match(d.data[pos+len(rb):min(len(d.data), pos+len(rb)+credentialContextWindow)]) {
			return false
		}
		fragments, evidence := d.keywordUsesBefore(pos, keywords)
		if evidence > 0 {
			return false
		}
		fragmentOnly = fragmentOnly || fragments > 0
	}
	return fragmentOnly
}

func (d *documentFacts) keywordUsesBefore(pos int, keywords []string) (fragments, evidence int) {
	lower := d.lowered()
	from := max(0, pos-keywordLookbehind)
	for _, kw := range keywords {
		k := asciiLower([]byte(kw))
		for off := from; len(k) > 0 && off < pos; {
			i := bytes.Index(lower[off:pos], k)
			if i < 0 {
				break
			}
			at := off + i
			off = at + 1
			if isInsideDictionaryWord(d.data, lower, at, len(k)) && !assignsTowards(d.data[at+len(k):pos]) {
				fragments++
			} else {
				evidence++
			}
		}
	}
	return fragments, evidence
}

func (s *scanner) preferWholeKeywordVendors(ctx context.Context, findings []analyzeResult, data []byte) []analyzeResult {
	if s.vendorMode != suppressionEnforce || len(findings) < 2 {
		return findings
	}
	return factsFor(ctx, data).withoutOutrankedFragments(findings)
}

func (d *documentFacts) withoutOutrankedFragments(findings []analyzeResult) []analyzeResult {
	order := make([]int, len(findings))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return findings[order[a]].Start < findings[order[b]].Start })
	outranked := make([]bool, len(findings))
	var open []int
	for _, i := range order {
		live := open[:0]
		for _, j := range open {
			if findings[j].End <= findings[i].Start {
				continue
			}
			live = append(live, j)
			outranked[i] = outranked[i] || d.outranks(findings[j], findings[i])
			outranked[j] = outranked[j] || d.outranks(findings[i], findings[j])
		}
		open = append(live, i)
	}
	kept := make([]analyzeResult, 0, len(findings))
	for i, f := range findings {
		if !outranked[i] {
			kept = append(kept, f)
		}
	}
	return kept
}

func (d *documentFacts) outranks(winner, loser analyzeResult) bool {
	return winner.EntityType != loser.EntityType && !isGenericDetectorName(winner.EntityType) &&
		d.keywordOnlyInsideWords(loser.raw, loser.keywords) && !d.keywordOnlyInsideWords(winner.raw, winner.keywords)
}

func isInsideDictionaryWord(text, lower []byte, at, size int) bool {
	if startsWord(text, at) {
		return false
	}
	begin, end := at, at+size
	for begin > 0 && end-begin <= maxWordRunLen && isASCIILetter(text[begin-1]) {
		begin--
	}
	for end < len(text) && end-begin <= maxWordRunLen && isASCIILetter(text[end]) {
		end++
	}
	return end-begin <= maxWordRunLen && classify.IsDictionaryWord(string(lower[begin:end]))
}

func hasSecretLabel(before []byte) bool {
	label := string(before)
	spaced := labelSeparatorsToSpace(label)
	return classify.IsCredentialContext(spaced) || classify.IsCredentialAssignment(label) ||
		secretLabelWord.MatchString(spaced) || secretLabelWord.MatchString(label)
}

func isAssigned(before []byte) bool {
	flag := bytes.TrimRight(before, valueQuotes)
	if bytes.HasSuffix(flag, []byte(" -u")) || bytes.HasSuffix(flag, []byte("--user")) {
		return true
	}
	owner := bytes.TrimRight(before, assignmentPadding)
	if n := len(owner); n > 1 && strings.IndexByte(stringPrefixes, owner[n-1]) >= 0 && !isASCIILetter(owner[n-2]) {
		owner = bytes.TrimRight(owner[:n-1], assignmentPadding)
	}
	n := len(owner)
	if n == 0 {
		return false
	}
	if owner[n-1] == '=' {
		return !bytes.HasSuffix(owner, []byte(headingRule))
	}
	if owner[n-1] == ',' {
		return followsQuotedName(owner[:n-1])
	}
	if owner[n-1] != ':' || n < 2 {
		return false
	}
	key := bytes.TrimRight(owner[:n-1], " \t")
	return !isBlank(owner[n-2]) || (len(key) > 0 && isQuote(key[len(key)-1]))
}

func followsQuotedName(before []byte) bool {
	n := len(before)
	if n < 2 || !isQuote(before[n-1]) {
		return false
	}
	open := bytes.LastIndexByte(before[:n-1], before[n-1])
	return open >= 0 && quotedName.Match(before[open+1:n-1])
}

func assignsTowards(between []byte) bool {
	lines := bytes.Split(between, []byte("\n"))
	if len(lines) <= 3 && (bytes.ContainsAny(lines[0], assignmentOperators) || bytes.Contains(lines[0], []byte(fullwidthColon))) {
		return true
	}
	cells := bytes.Trim(between, valueQuotes)
	return len(lines) == 1 && len(cells) > 0 && cells[0] == cells[len(cells)-1] &&
		strings.IndexByte(rowSeparators, cells[0]) >= 0
}

func isQuote(c byte) bool { return c == '"' || c == '\'' }

func isBlank(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func (d *documentFacts) lowered() []byte {
	if d.lower == nil {
		d.lower = asciiLower(d.data)
	}
	return d.lower
}

func (d *documentFacts) hasWholeKeyword(keywords []string) bool {
	if d.wholeKeyword == nil {
		d.wholeKeyword = map[string]bool{}
	}
	for _, kw := range keywords {
		whole, seen := d.wholeKeyword[kw]
		if !seen {
			whole = hasWholeUse(d.data, d.lowered(), asciiLower([]byte(kw)))
			d.wholeKeyword[kw] = whole
		}
		if whole {
			return true
		}
	}
	return d.outer != nil && d.outer.hasWholeKeyword(keywords)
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
