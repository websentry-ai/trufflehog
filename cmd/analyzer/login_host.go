package main

import (
	"bytes"
	"context"
	"strings"
	"sync"

	regexp "github.com/wasilibs/go-re2"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

const reasonVendorStructuralLocalLogin = "vendor_structural_local_login"

const (
	labelledValueWindow = 48
	labelledValueLines  = 2
	labelledValueScan   = 8 * labelledValueWindow
	tableRuleChars      = "|-: \t\r\n"
)

const (
	loginSlotPunctuation = "-._~%!$&'()*+="
	maxShortUserLen      = 3
)

var passwordLabel = regexp.MustCompile(`(?i)(?:pass\w*|pwd|pw)\b`)

type findingSpan struct {
	start, end int
	detector   string
}

type documentFacts struct {
	data           []byte
	byPassword     map[string]bool
	lower          []byte
	wholeKeyword   map[string]bool
	fragmentOnly   map[string]bool
	scannedBytes   int
	loginCount     map[string]int
	loginSlots     map[string]int
	labelledValues map[string]bool
	spans          []findingSpan
	outer          *documentFacts
	decoded        func() *documentFacts
	labelledOuter  bool
}

func (d *documentFacts) allLocalPlaceholders(password string) bool {
	request := d
	if d.outer != nil {
		request = d.outer
	}
	return d.loginsByPassword()[password] && !d.usedOutsideLogins(password) &&
		!request.usesAsRealPassword(password)
}

func (d *documentFacts) loginsByPassword() map[string]bool {
	if d.byPassword == nil {
		d.byPassword, d.loginCount = localPlaceholderPasswords(customdetectors.FindURLLogins(d.data))
	}
	return d.byPassword
}

func (d *documentFacts) usesAsRealPassword(password string) bool {
	placeholder, parsed := d.loginsByPassword()[password]
	if (parsed && !placeholder) || d.usedOutsideLogins(password) {
		return true
	}
	if d.decoded == nil {
		return false
	}
	decoded := d.decoded()
	return decoded == nil || decoded.usesAsRealPassword(password)
}

func (d *documentFacts) usedOutsideLogins(password string) bool {
	if d.loginSlots == nil {
		d.loginSlots, d.labelledValues = map[string]int{}, map[string]bool{}
		countLoginSlots(d.data, d.loginSlots)
		covered := 0
		for _, m := range passwordLabel.FindAllIndex(d.data, -1) {
			stop := m[1] + labelledValueReach(d.data[m[1]:min(len(d.data), m[1]+labelledValueScan)])
			from := max(m[1], min(covered, stop))
			for from > m[1] && !isNotPasswordChar(rune(d.data[from-1])) {
				from--
			}
			if from > m[1] {
				d.markLabelledValues(firstValue(d.data[m[1]:stop]))
			}
			d.markLabelledValues(d.data[from:stop])
			covered = max(covered, stop)
		}
	}
	return d.loginSlots[password] != d.loginsCounted(password) || d.labelledValues[password]
}

func countLoginSlots(data []byte, slots map[string]int) {
	for at := 0; ; at++ {
		next := bytes.IndexByte(data[at:], '@')
		if next < 0 {
			return
		}
		at += next
		begin := at
		for begin > 0 && isLoginSlotChar(data[begin-1]) {
			begin--
		}
		if begin > 0 && data[begin-1] == ':' && at > begin {
			slots[string(data[begin:at])]++
		}
	}
}

func isLoginSlotChar(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || strings.IndexByte(loginSlotPunctuation, c) >= 0
}

func (d *documentFacts) loginsCounted(password string) int {
	d.loginsByPassword()
	return d.loginCount[password]
}

func labelledValueReach(after []byte) int {
	reach, lines, budget := 0, 0, labelledValueWindow
	for reach < len(after) {
		line := after[reach:]
		if end := bytes.IndexByte(line, '\n'); end >= 0 {
			line = line[:end+1]
		}
		if len(bytes.Trim(line, tableRuleChars)) > 0 {
			if lines++; lines > labelledValueLines {
				break
			}
			if len(line) >= budget {
				return reach + budget
			}
			budget -= len(line)
		}
		reach += len(line)
	}
	return reach
}

func firstValue(after []byte) []byte {
	end := bytes.IndexFunc(after, isNotPasswordChar)
	if end < 0 {
		return after
	}
	return after[:end]
}

func (d *documentFacts) markLabelledValues(after []byte) {
	for _, value := range bytes.FieldsFunc(after, isNotPasswordChar) {
		d.labelledValues[string(value)] = true
		d.labelledValues[string(bytes.Trim(value, ".-_"))] = true
	}
}

func isNotPasswordChar(r rune) bool { return !isPasswordChar(r) }

func isPasswordChar(r rune) bool {
	return r < 0x80 && (isASCIILetter(byte(r)) || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-')
}

func localPlaceholderPasswords(logins []customdetectors.URLLogin) (map[string]bool, map[string]int) {
	byPassword, count := map[string]bool{}, map[string]int{}
	for _, login := range logins {
		placeholder := isLocalPlaceholderLogin(login)
		if seen, ok := byPassword[login.Password]; ok {
			placeholder = placeholder && seen
		}
		byPassword[login.Password] = placeholder
		count[login.Password]++
	}
	return byPassword, count
}

func isLocalPlaceholderLogin(login customdetectors.URLLogin) bool {
	return allNonRoutable(login.Hosts) &&
		classify.IsNaturalWordsOr(login.Password, loginUserWords(login.User))
}

func allNonRoutable(hosts []string) bool {
	for _, host := range hosts {
		if !classify.IsNonRoutableHost(host) {
			return false
		}
	}
	return len(hosts) > 0
}

func (d *documentFacts) isLocalPlaceholderLoginURL(raw string) bool {
	logins := customdetectors.FindURLLogins([]byte(strings.TrimSpace(raw)))
	if len(logins) != 1 || strings.ContainsAny(raw, "?#") {
		return false
	}
	login := logins[0]
	return isPlainUser(login.User) && isLocalPlaceholderLogin(login) && d.allLocalPlaceholders(login.Password)
}

func isPlainUser(user string) bool {
	return user == "" || classify.IsNaturalWords(user) || (len(user) <= maxShortUserLen && isLowercaseLetters(user))
}

func loginUserWords(user string) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(user, classify.IsWordSeparator) {
		if isLowercaseLetters(w) {
			words[w] = true
		}
	}
	return words
}

func isLowercaseLetters(w string) bool {
	for i := 0; i < len(w); i++ {
		if !isASCIILower(w[i]) {
			return false
		}
	}
	return w != ""
}

type outerRequestKey struct{}

type outerRequest struct {
	facts    func() *documentFacts
	labelled bool
}

func withOuterRequest(ctx context.Context, data []byte) context.Context {
	return context.WithValue(ctx, outerRequestKey{}, outerRequest{
		facts: sync.OnceValue(func() *documentFacts {
			return &documentFacts{data: data, decoded: sync.OnceValue(func() *documentFacts {
				return decodedFacts(ctx, data)
			})}
		}),
	})
}

func decodedFacts(ctx context.Context, data []byte) *documentFacts {
	var text []byte
	for _, part := range encodedParts(ctx, data, base64Run.FindAllIndex(data, -1)) {
		if len(text)+len(part.decoded) > maxDecodedBytes {
			break
		}
		text = append(append(text, part.decoded...), '\n')
	}
	if ctx.Err() != nil {
		return nil
	}
	return &documentFacts{data: text}
}

func withLabelBefore(ctx context.Context, data []byte, at int) context.Context {
	outer, ok := ctx.Value(outerRequestKey{}).(outerRequest)
	if !ok {
		return ctx
	}
	outer.labelled = hasSecretLabel(data[max(0, at-credentialContextWindow):at])
	return context.WithValue(ctx, outerRequestKey{}, outer)
}

type findingSpansKey struct{}

func withFindingSpans(ctx context.Context, findings []analyzeResult) context.Context {
	spans := make([]findingSpan, 0, len(findings))
	for _, f := range findings {
		spans = append(spans, findingSpan{f.Start, f.End, f.EntityType})
	}
	return context.WithValue(ctx, findingSpansKey{}, spans)
}

func (d *documentFacts) overlapsAnotherDetector(f analyzeResult) bool {
	for _, span := range d.spans {
		if span.overlapsOther(f) {
			return true
		}
	}
	return false
}

func (s findingSpan) overlapsOther(f analyzeResult) bool {
	return s.detector != f.EntityType && f.Start < s.end && s.start < f.End
}

func factsFor(ctx context.Context, data []byte) *documentFacts {
	spans, _ := ctx.Value(findingSpansKey{}).([]findingSpan)
	outer, ok := ctx.Value(outerRequestKey{}).(outerRequest)
	if !ok {
		return &documentFacts{data: data, spans: spans}
	}
	if request := outer.facts(); isSameText(request.data, data) {
		request.spans = spans
		return request
	}
	return &documentFacts{data: data, spans: spans, outer: outer.facts(), labelledOuter: outer.labelled}
}

func isSameText(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}
