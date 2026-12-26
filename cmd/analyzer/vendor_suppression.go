package main

import (
	"bytes"
	"context"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
	regexp "github.com/wasilibs/go-re2"
)

const (
	reasonVendorStructuralUUID       = "vendor_structural_uuid"
	reasonVendorStructuralCode       = "vendor_structural_code"
	reasonVendorStructuralConnString = "vendor_structural_connstring"
	reasonVendorStructuralDigest     = "vendor_structural_digest"
	reasonVendorStructuralEmbedded   = "vendor_structural_embedded"
	reasonVendorStructuralNoise      = "vendor_structural_noise"
	reasonVendorStructuralInURL      = "vendor_structural_in_url"
)

const digestContextWindow = 48

// A JSON key can arrive quoted and backslash-escaped several levels deep (\\\"sha\\\":\\\"<hex>).
var quoteStripper = strings.NewReplacer("\\", "", "\"", "", "'", "")

type vendorRule struct {
	match  func(string) bool
	reason string
	// vetoable rules match a shape that can overlap a real credential for that
	// detector (Privacy keys are UUIDs by design; an Atlassian token can be an
	// all-hex run), so they suppress only outside a credential context / label.
	// Rules whose shape is decisively non-secret (code fragments, benign conn
	// strings, placeholder URIs) are unconditional.
	vetoable bool
	// nameShaped rules match values that read as names, so they apply only where
	// every occurrence stands as a name (see standsAsName).
	nameShaped bool
}

var vendorStructuralRules = map[string]vendorRule{
	"JiraToken":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Atlassian":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Box":                                  {match: classify.IsWordConcat, reason: reasonVendorStructuralNoise, vetoable: true},
	"TomorrowIO":                           {match: classify.IsIdentifierName, reason: reasonVendorStructuralNoise, vetoable: true, nameShaped: true},
	"MaxMindLicense":                       {match: classify.IsIdentifierName, reason: reasonVendorStructuralNoise, vetoable: true, nameShaped: true},
	"Privacy":                              {match: classify.IsUUIDish, reason: reasonVendorStructuralUUID, vetoable: true},
	"Onesignal":                            {match: classify.IsUUIDish, reason: reasonVendorStructuralUUID, vetoable: true},
	"URI":                                  {match: classify.IsPlaceholderURI, reason: reasonVendorStructuralNoise},
	customdetectors.URLLoginCredentialName: {match: classify.IsPlaceholderPassword, reason: reasonVendorStructuralNoise},
	"Azure":                                {match: classify.IsCodeLike, reason: reasonVendorStructuralCode},
	"JDBC":                                 {match: classify.IsNonSecretConnString, reason: reasonVendorStructuralConnString},
	"Docker":                               {match: classify.IsPlaceholderBasicAuth, reason: reasonVendorStructuralNoise},
	"AsanaOauth":                           {match: isObjectLinkPath, reason: reasonVendorStructuralNoise},
}

// isObjectLinkPath reports whether v is a link path such as
// "com/0/<id>/project/<id>/list/": every segment a number or a word, with a long
// numeric object id. A token always has a segment mixing letters and digits.
func isObjectLinkPath(v string) bool {
	if strings.Count(v, "/") < 3 {
		return false
	}
	id := false
	for _, seg := range strings.Split(v, "/") {
		switch {
		case strings.Trim(seg, "0123456789") == "":
			id = id || len(seg) >= 10
		case strings.Trim(seg, "abcdefghijklmnopqrstuvwxyz") != "":
			return false
		}
	}
	return id
}

// embeddedVendors are detectors whose real token is always a standalone run, so
// a match glued to an identifier byte on either side ("app-<hex>@host",
// "fastly-<tok>-exporter") is a fragment of a larger identifier, not the token.
// Box is here because its keyword "box" also matches inside "Dropbox",
// "sandbox" and "inbox", and its 32-alphanumeric shape is any hex32 id.
var embeddedVendors = map[string]bool{
	"FastlyPersonalToken": true,
	"Box":                 true,
}

// "_" and "-" are word characters to \b, so box_token= hides "token" from the
// context pattern. Split them before matching.
func labelSeparatorsToSpace(s string) string {
	return strings.NewReplacer("_", " ", "-", " ", ".", " ").Replace(s)
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func digestAtFor(raw string) func([]byte, int) bool {
	return func(d []byte, s int) bool {
		lo := s - digestContextWindow
		if lo < 0 {
			lo = 0
		}
		return classify.IsHexDigestInContext(raw, quoteStripper.Replace(string(d[lo:s])))
	}
}

// decideURLAndUUID applies to every detector: a UUID is never reported, and a value that only
// appears inside a full http(s) URL is ignored unless it is distinctive or sits in the userinfo slot.
func decideURLAndUUID(f analyzeResult, data []byte) (bool, string) {
	if classify.IsUUIDish(f.raw) {
		return true, reasonVendorStructuralUUID
	}
	digestAt := digestAtFor(f.raw)
	if !strings.Contains(f.raw, "://") && !hasDistinctiveKeyPrefix(f.raw) && allOccurrences(data, f.raw, func(d []byte, s int) bool {
		return (inHTTPURL(d, s) && !inUserinfoAt(d, s, len(f.raw))) || digestAt(d, s)
	}) {
		return true, reasonVendorStructuralInURL
	}
	return false, ""
}

func decideVendorSuppression(f analyzeResult, data []byte) (bool, string) {
	// A login's password is a credential by its position, so the context rules
	// below, written for tokens in free text, don't apply; only its own rule does.
	if f.EntityType == customdetectors.URLLoginCredentialName {
		if rule := vendorStructuralRules[f.EntityType]; rule.match(f.raw) {
			return true, rule.reason
		}
		return false, ""
	}
	if contextSuppressed(data, f.raw, digestAtFor(f.raw)) {
		return true, reasonVendorStructuralDigest
	}
	if suppress, reason := decideURLAndUUID(f, data); suppress {
		return true, reason
	}
	if embeddedVendors[f.EntityType] && contextSuppressed(data, f.raw, func(d []byte, s int) bool {
		n := len(f.raw)
		if f.EntityType == "Box" {
			// A bare hyphen is not enough for Box: its token is 32 alphanumerics,
			// so "box_token=app-<tok>" and "<tok>-prod" are ordinary credentials
			// with a neighbour. Only the Dropbox app-id fragment, "app-<hex>@",
			// is a non-secret -- and not even that when a credential label
			// introduces it, which the shared veto cannot see because its window
			// ends inside the "app-" prefix.
			if s < 4 || !strings.EqualFold(string(d[s-4:s]), "app-") ||
				s+n >= len(d) || d[s+n] != '@' {
				return false
			}
			lo := s - 4 - credentialContextWindow
			if lo < 0 {
				lo = 0
			}
			before := string(d[lo : s-4])
			return !classify.IsCredentialContext(labelSeparatorsToSpace(before)) &&
				!classify.IsCredentialAssignment(before)
		}
		left := s > 0 && isIdentByte(d[s-1])
		right := s+n < len(d) && isIdentByte(d[s+n])
		return left || right
	}) {
		return true, reasonVendorStructuralEmbedded
	}
	// A path made only of words is never a token, whatever detector read it, unless the detector paired
	// it with a key ID (an AWS secret may contain '/').
	path := f.raw
	if !strings.HasPrefix(path, "/") && classify.IsFilePath("/"+path) && bytes.Contains(data, []byte("/"+path)) {
		path = "/" + path // a match that starts after the path's leading '/'
	}
	if _, paired := secretPartsByEntity[f.EntityType]; !paired && classify.IsFilePath(path) && !credentialVetoed(data, f.raw) && !keyLabelled(data, f.raw) {
		return true, reasonVendorStructuralCode
	}
	rule, ok := vendorStructuralRules[f.EntityType]
	if !ok {
		return false, ""
	}
	if !rule.match(f.raw) {
		return false, ""
	}
	if rule.nameShaped && (!standsAsName(data, f.raw) || keyLabelled(data, f.raw)) {
		return false, ""
	}
	if rule.vetoable && credentialVetoed(data, f.raw) {
		return false, ""
	}
	return true, rule.reason
}

// standsAsName reports whether every occurrence of raw is a name rather than a value: a key ("dbipCountryCodes": or
// name =), a declared name (class CardViews) or an item of an import or export list (import {\n  CardViews,\n}). A value
// anywhere may be the key itself.
func standsAsName(data []byte, raw string) bool {
	found := false
	for off, n := 0, 0; ; n++ {
		i := bytes.Index(data[off:], []byte(raw))
		if i < 0 {
			return found
		}
		if n == 32 {
			return false // the look-alikes seen stand once or twice; each check reads back over an import list
		}
		s, e := off+i, off+i+len(raw)
		off = e
		if s > 0 && isIdentByte(data[s-1]) || e < len(data) && isIdentByte(data[e]) {
			continue // part of a longer name
		}
		after := bytes.TrimLeft(bytes.TrimLeft(bytes.TrimPrefix(data[e:], []byte(`\`)), `"'`), " \t")
		key := len(after) > 0 && (after[0] == ':' && !bytes.HasPrefix(after, []byte("::")) || after[0] == '=' && !bytes.HasPrefix(after, []byte("==")))
		if key && keyStart(data[:s]) {
			found = true
			continue
		}
		if importItem(data[:s]) || endsWithWord(data[:s], "class", "interface", "struct", "enum", "type", "function", "func", "def") {
			found = true
			continue
		}
		return false
	}
}

// keyStart reports whether text ends where a key or assigned name starts: the text's start, a { or , of a mapping,
// let/const/var, or a line whose last non-blank, non-comment line before it has no ? and ends in { , [ or ; or is a
// plain key: value line. After anything else (cond ?, a +, a comment) a name before : may be a ternary branch, so it is not taken as a key.
func keyStart(text []byte) bool {
	text = bytes.TrimRight(bytes.TrimSuffix(bytes.TrimRight(text, `"'`), []byte(`\`)), " \t")
	if len(text) == 0 || strings.IndexByte("{,", text[len(text)-1]) >= 0 {
		return true
	}
	if prev, ok := bytes.CutSuffix(text, []byte("\n")); ok || bytes.HasSuffix(text, []byte(`\n`)) {
		if !ok {
			prev = text[:len(text)-2]
		}
		prev = bytes.TrimRight(prev, " \t\r\n")
		floor := max(len(prev)-4096, 0) // reading back at most 4 KiB keeps many keys linear
		for {
			window := prev[min(floor, len(prev)):]
			start := bytes.LastIndexByte(window, '\n') + 1
			if e := bytes.LastIndex(window[start:], []byte(`\n`)); e >= 0 {
				start += e + 2
			}
			if start == 0 && len(window) < len(prev) {
				return false // too long a line to tell
			}
			line := window[start:]
			if c := bytes.TrimLeft(line, " \t"); len(line) < len(prev) && (bytes.HasPrefix(c, []byte("//")) || bytes.HasPrefix(c, []byte("#"))) {
				prev = bytes.TrimRight(bytes.TrimSuffix(prev[:len(prev)-len(line)], []byte(`\n`)), " \t\r\n") // a comment line: look past it
				continue
			}
			return len(prev) == 0 || bytes.IndexByte(line, '?') < 0 && (strings.IndexByte("{,[;", prev[len(prev)-1]) >= 0 || mappingLine.Match(line))
		}
	}
	return endsWithWord(text, "let", "const", "var")
}

// mappingLine is a YAML key line (maxmind: or asn: 13977) with no ? and no trailing operator to carry on from.
var mappingLine = regexp.MustCompile(`^[ \t]*(?:-[ \t]+)?["']?[\w.$-]+["']?[ \t]*:(?:[ \t]+[^?\r\n]*[^?|&+\-*/=<>\s])?$`)

// endsWithWord reports whether text, less trailing blanks, ends in one of words.
func endsWithWord(text []byte, words ...string) bool {
	text = bytes.TrimRight(text, " \t")
	n := len(text)
	for n > 0 && isIdentByte(text[n-1]) {
		n--
	}
	return n < len(text) && slices.Contains(words, string(text[n:])) && (n == 0 || !isIdentByte(text[n-1]))
}

// importItem reports whether text ends inside an import or export list: back over names, commas and spaces to a { that
// follows the keyword, within 4 KiB so many distinct names stay linear.
func importItem(text []byte) bool {
	braced, lo := false, max(len(text)-4096, 0)
	for n := len(text); n > lo; {
		switch b := text[n-1]; {
		case b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ',':
			n--
		case b == '{':
			braced, n = true, n-1
		case isIdentByte(b):
			w := n
			for w > 0 && isIdentByte(text[w-1]) {
				w--
			}
			if word := string(text[w:n]); braced && (word == "import" || word == "export") {
				return true
			}
			n = w
		case b == '/' && n-2 >= lo && text[n-2] == '*': // a /* comment */
			if c := bytes.LastIndex(text[lo:n-2], []byte("/*")); c >= 0 {
				n = lo + c
				continue
			}
			return false
		default:
			ls := lo + bytes.LastIndexByte(text[lo:n], '\n') + 1
			if c := bytes.Index(text[ls:n], []byte("//")); c >= 0 { // a // comment line
				n = ls + c
				continue
			}
			return false
		}
	}
	return false
}

// credentialVetoed reports a value that sits in a credential context or after a
// credential label, where a shape rule that can overlap a real key must not apply.
func credentialVetoed(data []byte, raw string) bool {
	return !contextSuppressed(data, raw, alwaysBenignAt) || credentialSuffixLabeled(data, raw)
}

// credentialSuffixLabeled reports whether any occurrence of raw is preceded by a
// credential-suffix label (privacy_key=, lithic_token:) that the standalone-word
// credential checks miss. Used to keep vendor UUID findings that are labelled as
// a real key.
func credentialSuffixLabeled(data []byte, raw string) bool {
	return labelledBy(data, raw, credentialContextWindow, classify.IsCredentialSuffixLabel)
}

// keyLabelled reports a value with a key or password label in any case shortly before it (tomorrowKey =,
// CURLOPT_USERPWD, a YAML block, a type annotation or a CSV header), where a name-shaped value may still be the key.
func keyLabelled(data []byte, raw string) bool {
	return labelledBy(data, raw, 2*credentialContextWindow, classify.IsPasswordHint)
}

// labelledBy reports whether any occurrence of raw follows, within window characters, a label isLabel matches.
func labelledBy(data []byte, raw string, window int, isLabel func(before string) bool) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	for off, prev := 0, 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		if isLabel(string(data[min(max(charsBefore(data, pos, window), prev), pos):pos])) { // an earlier copy of raw is no label
			return true
		}
		off, prev = pos+1, pos+len(rb)
	}
	return false
}

// charsBefore returns where the n characters before data[pos] start, as detectors count their keyword prefix.
func charsBefore(data []byte, pos, n int) int {
	for ; n > 0 && pos > 0; n-- {
		_, size := utf8.DecodeLastRune(data[:pos])
		pos -= size
	}
	return pos
}

// distinctiveKeyPrefixes mark keys that cannot be an ID or SHA, so a URL cannot
// hide them: an agent sending one out in a query string is still a leak.
var distinctiveKeyPrefixes = []string{
	"AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-", "xoxe", "dop_v1_", "doo_v1_", "dor_v1_",
	"shpat_", "shpca_", "shppa_", "shpss_", "sk-", "sk_live_", "rk_live_", "AIza", "glpat-", "npm_",
}

func hasDistinctiveKeyPrefix(raw string) bool {
	for _, p := range distinctiveKeyPrefixes {
		if strings.HasPrefix(raw, p) {
			return true
		}
	}
	return false
}

// allOccurrences reports whether benign holds at every occurrence of raw. The
// in-URL rule uses it, with no credential-label veto: nobody plants a secret in a URL.
func allOccurrences(data []byte, raw string, benign func(data []byte, pos int) bool) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	found := false
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		if !benign(data, pos) {
			return false
		}
		found = true
		off = pos + 1
	}
	return found
}

// dummyLogin reports a finding whose password is a never-working word (unused, fake, invalid) in a login to this
// machine that an inline code span in prose only assigns (`DB_URL = "postgresql://app:unused@127.0.0.1/none"`), which
// reaches nothing a leak could expose. Anywhere else (an .env line, a code block) code may send it on, so it is reported.
// Anything that may send it elsewhere keeps the finding too: text after the span carrying it on, its name used other
// than as a keyword argument, a host key or flag naming another machine, or readable base64 (accepted limit: a loopback
// that reaches a remote database through a tunnel, a remapped localhost, a service file or a later rewrite of the file).
// Elsewhere the word may only start a longer name (unusedHosts).
func dummyLogin(f analyzeResult, data []byte) bool {
	pw, ok := dummyCandidate(f.raw)
	if !ok {
		return false
	}
	found, fences := false, fenceLines(data)
	checked := map[string]bool{}
	for off := 0; ; {
		i := bytes.Index(data[off:], []byte(pw))
		if i < 0 {
			return found && !remoteHost(string(data)) && len(encodedParts(context.Background(), data, base64Run.FindAllIndex(data, -1))) == 0 &&
				!encodedVeto(encodedText(data), pw)
		}
		s, e := off+i, off+i+len(pw)
		off = e
		if s > 0 && data[s-1] == ':' && e < len(data) && data[e] == '@' {
			lo, hi := unitAround(data, s)
			name, ok := localLoginUnit(data, fences, lo, hi, pw)
			if !ok {
				return false
			}
			if !checked[name] {
				// each name is traced through the whole text, so only a few are
				if len(checked) == 8 || nameReused(data, fences, name, pw) {
					return false
				}
				checked[name] = true
			}
			found = true
			off = hi // its own path may repeat the word (/fake)
		} else if s > 0 && data[s-1] == '/' && bytes.HasPrefix(data[e:], []byte(":"+pw+"@")) {
			continue // the same word as this login's username (fake:fake@)
		} else if e == len(data) || !isIdentByte(data[e]) {
			return false // the word anywhere else (a CSV field, a table cell, -pfake, PASSWORD=fake) may be another password
		}
	}
}

// localLoginUnit returns the name that the inline code span data[lo:hi] (`KEY = "<url>"` in prose) assigns a local
// login with password pw to, when nothing after the span carries the expression on. Anywhere else, code may send it on.
func localLoginUnit(data []byte, fences []int, lo, hi int, pw string) (string, bool) {
	if !inlineSpan(data, fences, lo, hi) {
		return "", false
	}
	name, u, ok := classify.LoginAssignment(strings.ReplaceAll(string(data[lo:hi]), `\/`, "/"))
	if !ok {
		return "", false
	}
	if p, local, ok := parseLogin(u); !ok || !local || p != pw {
		return "", false
	}
	t := bytes.TrimLeft(data[hi+1:], " \t\r\n")
	for bytes.HasPrefix(t, []byte(`\n`)) || bytes.HasPrefix(t, []byte(`\r`)) {
		t = bytes.TrimLeft(t[2:], " \t\r\n")
	}
	// a sentence's full stop after the span (`KEY = url`. Then) does not carry it on; .replace( or .\n  replace( does
	if len(t) > 0 && t[0] == '.' {
		if len(t) == 1 || t[1] == '"' || t[1] == '\'' || t[1] == '}' {
			return name, true
		}
		u := bytes.TrimLeft(t[1:], " \t\r\n")
		for bytes.HasPrefix(u, []byte(`\n`)) || bytes.HasPrefix(u, []byte(`\r`)) {
			u = bytes.TrimLeft(u[2:], " \t\r\n")
		}
		w := 0
		for w < len(u) && isIdentByte(u[w]) {
			w++
		}
		call := w < len(u) && strings.IndexByte("(.[", u[w]) >= 0 // .\n  Replace("localhost", …)
		return name, len(u) < len(t)-1 && (len(u) == 0 || u[0] >= 'A' && u[0] <= 'Z' && !call)
	}
	// a sentence's comma (`KEY = url`, then run) does not carry it on; a further argument (, opts) or (, new X) does
	if m := proseComma.FindSubmatch(t[:min(len(t), 64)]); m != nil && !slices.Contains(codeKeywords, string(m[1])) {
		return name, true
	}
	jsonEnd := len(t) > 0 && t[0] == '"' && (len(t) == 1 || strings.IndexByte("},]", t[1]) >= 0) // `KEY = url`"}
	return name, len(t) == 0 || jsonEnd || !continues(t[0])
}

// inlineSpan reports whether data[lo:hi] is the content of an inline code span in prose: single backticks around it,
// no space just inside them, and prose before the opening one (see proseBefore). Elsewhere it is a template literal,
// tagged template or raw string in code.
func inlineSpan(data []byte, fences []int, lo, hi int) bool {
	if lo == 0 || hi <= lo || hi == len(data) || data[lo-1] != '`' || data[hi] != '`' || hi+1 < len(data) && data[hi+1] == '`' {
		return false
	}
	space := func(b byte) bool { return b == ' ' || b == '\t' }
	return !space(data[lo]) && !space(data[hi-1]) && proseBefore(data[:lo-1]) && !inFence(fences, lo)
}

// inFence reports whether position at is inside a fenced block, given the offsets of data's fence lines.
func inFence(fences []int, at int) bool {
	i, _ := slices.BinarySearch(fences, at)
	return i%2 == 1
}

// fenceLines returns the offsets, in order, of the fences that open or close a block: a run of 3+ ` or ~ opening a line
// (after a real or escaped break, indent, blockquote or list marker), closed only by a bare run of the same character at least as long (no ```js).
func fenceLines(data []byte) []int {
	type fence struct {
		at, n int
		bare  bool
	}
	var all []fence
	for _, f := range []string{"```", "~~~"} {
		for off := 0; ; {
			i := bytes.Index(data[off:], []byte(f))
			if i < 0 {
				break
			}
			p, s := off+i, off+i
			for s > 0 && strings.IndexByte(" \t>-*+.)0123456789", data[s-1]) >= 0 { // indent, > quotes, list markers
				s--
			}
			for off = p + 3; off < len(data) && data[off] == f[0]; off++ {
			}
			if s == 0 || data[s-1] == '\n' || s > 1 && data[s-2] == '\\' && data[s-1] == 'n' {
				e := off
				for e < len(data) && (data[e] == ' ' || data[e] == '\t' || data[e] == '\r') {
					e++
				}
				bare := e == len(data) || data[e] == '\n' || data[e] == '\\' && e+1 < len(data) && data[e+1] == 'n'
				all = append(all, fence{p, off - p, bare})
			}
		}
	}
	slices.SortFunc(all, func(a, b fence) int { return a.at - b.at })
	var at []int
	var open fence
	for _, f := range all {
		if len(at)%2 == 0 || f.bare && data[f.at] == data[open.at] && f.n >= open.n {
			at, open = append(at, f.at), f
		}
	}
	return at
}

// remoteHost reports a host in text that is not loopback.
func remoteHost(text string) bool {
	return slices.ContainsFunc(classify.HostValues(text), func(h string) bool { return !isLoopback(h) })
}

// encodedVeto reports decoded text that names a remote host or holds pw (mysql://a:fake@db), which may be another login.
func encodedVeto(text, pw string) bool { return strings.Contains(text, pw) || remoteHost(text) }

// encodedText is the readable text that base64 runs of any length decode to, so a short encoded host setting
// (PGHOST=10.0.0.1) is read too.
func encodedText(data []byte) string {
	var out []string
	for _, p := range encodedParts(context.Background(), data, anyBase64Run.FindAllIndex(data, -1)) {
		out = append(out, string(p.decoded))
	}
	return strings.Join(out, "\n")
}

// anyBase64Run is a base64 run long enough to hold a short host setting or a password (ZmFrZQ==).
var anyBase64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{4,}={0,2}`)

// proseBefore reports whether text ends where prose can open a code span: a line after a blank line or one ending in
// . : ; !, a sentence's ; . ! and a space, or two words (not code keywords) and a space (Tests set `x`).
// After = ( ? : => && or a word they lead to (= dedent `x`), a backtick opens a template in code.
func proseBefore(text []byte) bool {
	lineStart := func(t []byte) bool {
		if len(t) > 0 && t[len(t)-1] == '\n' {
			t = t[:len(t)-1]
		} else if bytes.HasSuffix(t, []byte(`\n`)) {
			t = t[:len(t)-2]
		} else {
			return false
		}
		t = dropComment(bytes.TrimRight(bytes.TrimSuffix(bytes.TrimRight(t, " \t\r"), []byte(`\r`)), " \t"))
		if len(t) == 0 || t[len(t)-1] == '\n' || bytes.HasSuffix(t, []byte(`\n`)) {
			// after a blank line, unless the line before it carries an expression on (const env =)
			for t = bytes.TrimRight(t, " \t\r\n"); bytes.HasSuffix(t, []byte(`\n`)) || bytes.HasSuffix(t, []byte(`\r`)); {
				t = bytes.TrimRight(t[:len(t)-2], " \t\r\n")
			}
			t = bytes.TrimRight(dropComment(t), " \t\r\n")
			// only a sentence, a heading or a closed fence; any other line may be a template's tag (writeEnv, f(x))
			last := bytes.TrimSpace(t[lastLineStart(t):])
			return len(t) == 0 || strings.IndexByte(".!?", t[len(t)-1]) >= 0 || bytes.HasPrefix(last, []byte("#")) || len(bytes.Trim(last, "`~")) == 0
		}
		return strings.IndexByte(".;!", t[len(t)-1]) >= 0
	}
	if len(text) == 0 || lineStart(text) {
		return true
	}
	if text[len(text)-1] != ' ' && text[len(text)-1] != '\t' {
		return false
	}
	if text = bytes.TrimRight(text, " \t"); len(text) == 0 || strings.IndexByte(";.!", text[len(text)-1]) >= 0 {
		return true
	}
	if text[len(text)-1] == ':' { // a capitalised label that opens its line (Example:, For tests:)
		i := len(text) - 1
		for i > 0 && len(text)-i < 64 && (text[i-1] == ' ' || 'a' <= text[i-1]|0x20 && text[i-1]|0x20 <= 'z') {
			i--
		}
		// and does not continue an object, call or expression from the line before ({\nEnv: `x`})
		prev := bytes.TrimRight(text[:i], " \t\r\n")
		return (i == 0 || text[i-1] == '\n') && 'A' <= text[i] && text[i] <= 'Z' &&
			(len(prev) == 0 || strings.IndexByte(carriesOn, prev[len(prev)-1]) < 0)
	}
	n := len(text)
	for n > 0 && isIdentByte(text[n-1]) {
		n--
	}
	if word := string(text[n:]); word == "" || slices.Contains(codeKeywords, word) {
		return false
	}
	// one word alone may be a tag (writeEnv `x`), so it needs another word or a sentence's . ! , before it (after ; it is a statement: init(); writeEnv `x`)
	rest := text[:n]
	if len(rest) == 0 || rest[len(rest)-1] != ' ' {
		return false
	}
	if rest = bytes.TrimRight(rest, " \t"); len(rest) > 0 && strings.IndexByte(".!,", rest[len(rest)-1]) >= 0 {
		return true
	}
	m := len(rest)
	for m > 0 && isIdentByte(rest[m-1]) {
		m--
	}
	return m < len(rest) && !slices.Contains(codeKeywords, string(rest[m:]))
}

// dropComment cuts a // comment that starts t's last line (real or escaped break, within 4 KiB) or follows a space
// (const env = // dev.); a URL's // stays.
func dropComment(t []byte) []byte {
	ls := lastLineStart(t)
	for k := ls; ; {
		j := bytes.Index(t[k:], []byte("//"))
		if j < 0 {
			return t
		}
		if k += j; k == ls || t[k-1] == ' ' || t[k-1] == '\t' {
			return bytes.TrimRight(t[:k], " \t")
		}
		k += 2
	}
}

// carriesOn ends a line that carries an expression on to the next (const env =, {, f(a,).
const carriesOn = "=+-*/%(,[{:?&|<>\\"

// lastLineStart returns where t's last line starts, after a real or escaped break, looking back at most 4 KiB.
func lastLineStart(t []byte) int {
	lo := max(len(t)-4096, 0)
	ls := lo + bytes.LastIndexByte(t[lo:], '\n') + 1
	if j := bytes.LastIndex(t[lo:], []byte(`\n`)); j >= 0 {
		ls = max(ls, lo+j+2)
	}
	return ls
}

// codeKeywords lead into an expression, so a backtick after them opens a template.
var codeKeywords = []string{"return", "yield", "await", "throw", "default", "case", "typeof", "void", "delete", "new", "in", "of", "else", "do"}

// proseComma is a comma after a span followed by two words.
var proseComma = regexp.MustCompile(`^,[ \t]+([A-Za-z]+)[ \t]+[A-Za-z]`)

// continues reports a byte that carries an expression on from the text before it: an operator, a join's comma or a literal.
func continues(b byte) bool { return strings.IndexByte(`+*/%.|&?<,"'`, b) >= 0 }

// unitAround returns the text between line breaks or backticks around data[at], split at real or escaped line breaks and backticks.
func unitAround(data []byte, at int) (lo, hi int) {
	escaped := func(i int) bool { return data[i] == '\\' && i+1 < len(data) && (data[i+1] == 'n' || data[i+1] == 'r') }
	brk := func(i int) bool { return data[i] == '\n' || data[i] == '\r' || data[i] == '`' || escaped(i) }
	for lo = at; lo > 0 && !brk(lo-1) && (lo < 2 || !escaped(lo-2)); lo-- {
	}
	for hi = at; hi < len(data) && !brk(hi); hi++ {
	}
	return lo, hi
}

// nameReused reports name used anywhere but in a code span assigning it the same local login or as a keyword argument. A dotted
// name (process.env.DATABASE_URL) is traced by its last part, which a subscript (env["DATABASE_URL"]) also reaches.
func nameReused(data []byte, fences []int, name, pw string) bool {
	last := func(n string) string { return n[strings.LastIndexByte(n, '.')+1:] }
	if name = last(name); name == "" {
		return true
	}
	// a shell expansion ends a name at '-' ($URL-prod)
	word := func(b byte) bool { return b != '-' && isIdentByte(b) }
	for off := 0; ; {
		i := bytes.Index(data[off:], []byte(name))
		if i < 0 {
			return false
		}
		s, e := off+i, off+i+len(name)
		off = e
		if s > 0 && word(data[s-1]) || e < len(data) && word(data[e]) {
			continue
		}
		if keywordArgument(data, s, e) {
			continue
		}
		lo, hi := unitAround(data, s)
		if n, ok := localLoginUnit(data, fences, lo, hi, pw); !ok || last(n) != name {
			return true
		}
		off = hi
	}
}

// keywordArgument reports a use passed on unchanged as a lowercase keyword argument (f(db_url=NAME, …)):
// the callee gets the loopback URL as it is. An uppercase keyword can set an environment variable.
func keywordArgument(data []byte, s, e int) bool {
	after := bytes.TrimLeft(data[e:], " \t")
	before := bytes.TrimRight(data[:s], " \t")
	if len(after) == 0 || after[0] != ',' && after[0] != ')' || !bytes.HasSuffix(before, []byte("=")) {
		return false
	}
	before = bytes.TrimRight(before[:len(before)-1], " \t")
	n := len(before)
	for n > 0 && isIdentByte(before[n-1]) {
		n--
	}
	kw := before[n:]
	before = bytes.TrimRight(before[:n], " \t")
	return len(kw) > 0 && bytes.Equal(kw, bytes.ToLower(kw)) && len(before) > 0 && (before[len(before)-1] == '(' || before[len(before)-1] == ',')
}

// dummyCandidate returns the never-working password a finding holds: the finding itself, or the
// password of a local login URL. A match that stops at its '@' leaves the host to the text check.
func dummyCandidate(raw string) (string, bool) {
	pw := raw
	if strings.Contains(strings.ReplaceAll(raw, `\/`, "/"), "://") {
		var local, ok bool
		if pw, local, ok = parseLogin(raw); !ok || !local && !strings.HasSuffix(raw, "@") {
			return "", false
		}
	}
	return pw, classify.IsUnusedPassword(pw)
}

// parseLogin reads a non-web connection string with a plain username, no path or a plain database
// name, and no parameters where a real password could hide; local reports a host on this machine.
func parseLogin(raw string) (pw string, local, ok bool) {
	raw, rest, _ := strings.Cut(raw, "`") // a code span ends the URL; a match running on past it may hold another
	if strings.Trim(rest, ".,;:!?") != "" {
		return "", false, false
	}
	raw = strings.TrimRight(strings.ReplaceAll(raw, `\/`, "/"), ";,\\") // a shell statement's ;, a flow list's , or an escaped quote's \
	if len(raw) > 5 && strings.EqualFold(raw[:5], "jdbc:") {
		raw = raw[5:]
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || strings.ContainsAny(raw, "?#;&=,%\\") ||
		u.Path != "" && u.Path != "/" && !classify.IsPlainUsername(strings.Trim(u.Path, "/")) ||
		slices.ContainsFunc(strings.Split(strings.ToLower(u.Scheme), "+"), func(p string) bool { return slices.Contains([]string{"http", "https", "ws", "wss"}, p) }) {
		return "", false, false
	}
	pw, ok = u.User.Password()
	if name := u.User.Username(); !ok || name != "" && !classify.IsPlainUsername(name) {
		return "", false, false
	}
	return pw, isLoopback(u.Hostname()), true
}

// isLoopback reports a host, with or without a port or as a URL, on this machine.
func isLoopback(host string) bool {
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// inUserinfoAt is the credential slot of https://<user>[:<password>]@host, where a leaked clone token sits.
func inUserinfoAt(data []byte, pos, n int) bool {
	for i := pos + n; i < len(data); i++ {
		switch data[i] {
		case '@':
			return true
		case ':':
			continue
		case '/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', '`', '<', '>':
			return false
		}
		if i == pos+n {
			return false
		}
	}
	return false
}

func inHTTPURL(data []byte, pos int) bool {
	start := pos
	for start > 0 && !strings.ContainsRune(" \t\r\n\"'`<>()[]{},;|", rune(data[start-1])) {
		start--
	}
	prefix := strings.ToLower(string(data[start:pos]))
	return strings.Contains(prefix, "http://") || strings.Contains(prefix, "https://")
}
