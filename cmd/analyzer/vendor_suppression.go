package main

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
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
	// nameShaped rules match values that read as names, so a key label in any
	// case (tomorrowKey =, MAXMIND_LICENSE=) also vetoes them.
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

func isCuratedVendor(entity string) bool {
	if embeddedVendors[entity] {
		return true
	}
	_, ok := vendorStructuralRules[entity]
	return ok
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
	// A numeric id before a colon pairs it with a secret (123456:AA…), which a link does not hide.
	botID, _, paired := strings.Cut(f.raw, ":")
	paired = paired && botID != "" && strings.Trim(botID, "0123456789") == ""
	if !strings.Contains(f.raw, "://") && !paired && !hasDistinctiveKeyPrefix(f.raw) && allOccurrences(data, f.raw, func(d []byte, s int) bool {
		u, at, ok := d, s, true
		if !isGenericDetectorName(f.EntityType) {
			// A vendor match has a fixed shape beside its keyword, so a link that only decoding
			// reveals is read as a link; an arbitrary generic token keeps the raw reading.
			u, at, ok = unescapedAround(d, s, len(f.raw))
		}
		inLink := ok && inHTTPURL(u, at) && !inUserinfoAt(u, at, len(f.raw)) && !inUserinfoAt(d, s, len(f.raw))
		if inLink {
			link := u[max(0, at-maxLinkRun):at]
			link = link[bytes.LastIndex(link, []byte("://"))+3:]
			host, _, _ := bytes.Cut(link, []byte("/"))
			// A link to the vendor's own host carries its key (mainnet.infura.io/v3/<key>). In a link only
			// decoding reveals, a parameter (?auth=, #access_token=) stays reported as before; only path parts are dropped.
			ownHost := slices.Contains(strings.FieldsFunc(strings.ToLower(string(host)), func(r rune) bool { return r == '.' || r == '-' || r == ':' }), strings.ToLower(f.EntityType))
			inLink = !ownHost && (inHTTPURL(d, s) || !bytes.ContainsAny(link, "?#&="))
		}
		return inLink || digestAt(d, s)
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
	// A path made only of words is never a token, whatever detector read it.
	if classify.IsFilePath(f.raw) && !credentialVetoed(data, f.raw) {
		return true, reasonVendorStructuralCode
	}
	rule, ok := vendorStructuralRules[f.EntityType]
	if !ok {
		return false, ""
	}
	if !rule.match(f.raw) {
		return false, ""
	}
	if rule.vetoable && (credentialVetoed(data, f.raw) || rule.nameShaped && labelledBy(data, f.raw, classify.IsKeyLabel)) {
		return false, ""
	}
	return true, rule.reason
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
	return labelledBy(data, raw, classify.IsCredentialSuffixLabel)
}

// labelledBy reports whether any occurrence of raw follows a label isLabel matches.
func labelledBy(data []byte, raw string, isLabel func(before string) bool) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		lo := pos - credentialContextWindow
		if lo < 0 {
			lo = 0
		}
		if isLabel(string(data[lo:pos])) {
			return true
		}
		off = pos + 1
	}
	return false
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

// dummyLogin reports a login whose whole password is a never-working word and
// whose username is plain (app:unused@...), so nothing in it can be a secret.
// The finding may be the password alone or the whole URL. Every login holding
// the password must qualify, and one followed by a query or a second '@'
// (fake@Real9x@host) is kept, since a real secret can sit there.
func dummyLogin(f analyzeResult, data []byte) bool {
	pw := f.raw
	if i := strings.Index(f.raw, "://"); i >= 0 {
		userinfo, _, ok := strings.Cut(f.raw[i+3:], "@")
		if !ok {
			return false
		}
		if _, pw, ok = strings.Cut(userinfo, ":"); !ok {
			return false
		}
	}
	if !classify.IsUnusedPassword(pw) {
		return false
	}
	if !allOccurrences(data, pw, func(d []byte, s int) bool {
		e := s + len(pw)
		if s > 0 && d[s-1] == ':' && e < len(d) && d[e] == '@' {
			return true
		}
		// Elsewhere only as part of a longer name (unusedHosts); standing alone, after an escape
		// (\nfake, \u003dfake) or a -p flag, it may be another password.
		standsAfter := s < 1 || !isIdentByte(d[s-1]) || s >= 2 && (escapedBreak(d, s-2) || string(d[s-2:s]) == "-p") ||
			s >= 4 && string(d[s-4:s-2]) == `\x` || s >= 6 && string(d[s-6:s-4]) == `\u`
		return !standsAfter || e < len(d) && isIdentByte(d[e])
	}) {
		return false
	}
	slot := []byte(":" + pw + "@")
	found := false
	for off := 0; ; {
		i := bytes.Index(data[off:], slot)
		if i < 0 {
			return found
		}
		end := off + i
		// The user follows the scheme's slashes, raw or JSON-escaped.
		start := bytes.LastIndexByte(data[:end], '/')
		if user := data[start+1 : end]; start < 0 || len(user) > 0 && !classify.IsPlainUsername(string(user)) {
			return false
		}
		// A web link's path can carry a token, so only non-web connection strings qualify.
		if scheme := strings.ToLower(strings.ReplaceAll(string(data[max(0, start-12):start+1]), `\/`, "/")); strings.HasSuffix(scheme, "http://") || strings.HasSuffix(scheme, "https://") {
			return false
		}
		off = end + len(slot)
		// To the end of the connection string: hosts, path, ';' or '?' parameters.
		j := off
		for ; j < len(data) && data[j] > ' ' && strings.IndexByte("\"'`<>", data[j]) < 0; j++ {
			if data[j] == '\\' && j+1 < len(data) && strings.IndexByte("nrt\"'", data[j+1]) >= 0 {
				break // an escaped line break, tab or quote ends it
			}
			if strings.IndexByte("@?;&#,%", data[j]) >= 0 || data[j] == '\\' && (j+1 == len(data) || data[j+1] != '/') {
				// A parameter or second login, or an escape that may encode one (\u003f, %3F).
				return false
			}
		}
		// A database URL has a host and at most one path part (/app), all name-like; a webhook or
		// bot URL carries a token in a longer path.
		host, path, _ := strings.Cut(strings.ReplaceAll(string(data[off:j]), `\/`, "/"), "/")
		if strings.Contains(strings.TrimSuffix(path, "/"), "/") || path != "" && !classify.IsPlainUsername(strings.TrimSuffix(path, "/")) {
			return false
		}
		for _, seg := range strings.FieldsFunc(host, func(r rune) bool { return r == ':' || r == '.' }) {
			if strings.Trim(seg, "0123456789") != "" && !classify.IsPlainUsername(seg) {
				return false
			}
		}
		found = true
	}
}

// escapedBreak reports an escape at i that encodes a line break, space or other link delimiter (\n, \u2003, \x0a),
// or a byte of a UTF-8 sequence or half a UTF-16 pair that may encode one.
func escapedBreak(data []byte, i int) bool {
	if i+1 >= len(data) || data[i] != '\\' {
		return false
	}
	c := data[i+1]
	if c != 'u' && c != 'x' {
		// As in unescapeJSONOnce: any other letter or digit escape (\n, \0, \U) may stand for a separator.
		return c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)))
	}
	n := 4
	if c == 'x' {
		n = 2
	}
	if i+2+n > len(data) {
		return false
	}
	v, err := strconv.ParseUint(string(data[i+2:i+2+n]), 16, 32)
	return err == nil && (isLinkDelimiter(rune(v)) || n == 2 && v >= 0x80 || v >= 0xd800 && v <= 0xdfff)
}

// inUserinfoAt is the credential slot of https://<user>[:<password>]@host, where a leaked clone token sits.
func inUserinfoAt(data []byte, pos, n int) bool {
	for i := pos + n; i < len(data); i++ {
		switch data[i] {
		case '@':
			return true
		case ':':
			continue
		case '\\':
			// An escaped at sign (\u0040, \x40), however many times escaped.
			k := i
			for k < len(data) && data[k] == '\\' {
				k++
			}
			if bytes.HasPrefix(data[k:], []byte("u0040")) || bytes.HasPrefix(data[k:], []byte("x40")) {
				return true
			}
			if i == pos+n {
				return false
			}
			i = k - 1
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

// unescapedAround returns the run of text holding data[pos:pos+n], up to the
// delimiters a link cannot cross, with string escapes decoded (https:\/\/,
// \u0026, \n, \x0a), twice for doubly encoded text, so a link inside tool output
// reads the same as a plain one. It also returns where the value starts in that
// text. ok is false when the value begins inside an escape, so its first bytes
// are not what the text says.
func unescapedAround(data []byte, pos, n int) (out []byte, at int, ok bool) {
	lo, hi := pos, pos+n
	for lo > 0 && pos-lo < maxLinkRun && !isLinkDelimiterByte(data[lo-1]) {
		lo--
	}
	for hi < len(data) && hi-pos < maxLinkRun && !isLinkDelimiterByte(data[hi]) {
		hi++
	}
	before, after := data[lo:pos], data[pos+n:hi]
	escBefore, escAfter := bytes.IndexByte(before, '\\') >= 0, bytes.IndexByte(after, '\\') >= 0
	// cut: the run reached maxLinkRun without a delimiter, so a scheme may lie further back.
	cut := lo > 0 && !isLinkDelimiterByte(data[lo-1])
	scheme := bytes.Contains(bytes.ToLower(before), []byte("http"))
	switch {
	case bytes.IndexByte(data[pos:pos+n], '\\') >= 0, !escBefore && !escAfter:
		return data, pos, true
	case !escBefore && (cut || !scheme):
		// The text before the value is plain; the plain scan handles the rest.
		return data, pos, true
	case !cut && !scheme:
		// No link within reach.
		return data, pos, true
	}
	for range 2 {
		if endsInEscape(before) {
			return nil, 0, false
		}
		before, after = unescapeJSONOnce(before), unescapeJSONOnce(after)
	}
	if endsInEscape(before) {
		return nil, 0, false
	}
	if cut && bytes.IndexFunc(before, isLinkDelimiter) < 0 && !bytes.Contains(bytes.ToLower(before), []byte("http")) {
		// The decoded run is one unbroken stretch of link whose scheme lies
		// further back: fall back to the plain scan.
		return data, pos, true
	}
	out = make([]byte, 0, len(before)+n+len(after))
	out = append(append(append(out, before...), data[pos:pos+n]...), after...)
	return out, len(before), true
}

// endsInEscape reports text cut off inside an escape: an unpaired trailing
// backslash, or \u or \x still short of its hex digits.
func endsInEscape(b []byte) bool {
	run := 0
	for i := len(b) - 1; i >= 0 && b[i] == '\\'; i-- {
		run++
	}
	if run%2 == 1 {
		return true
	}
	for k := 1; k <= 4 && k < len(b); k++ {
		switch b[len(b)-k] {
		case 'u':
			return b[len(b)-k-1] == '\\' && isHex(b[len(b)-k+1:])
		case 'x':
			return k < 3 && b[len(b)-k-1] == '\\' && isHex(b[len(b)-k+1:])
		}
	}
	return false
}

func isHex(b []byte) bool {
	for _, c := range b {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(c)) {
			return false
		}
	}
	return true
}

func unescapeJSONOnce(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' || i+1 == len(data) {
			out = append(out, data[i])
			continue
		}
		switch c := data[i+1]; c {
		case '/', '\\', '"':
			out = append(out, c)
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'u', 'x':
			w := 4
			if c == 'x' {
				w = 2
			}
			if i+2+w > len(data) || !isHex(data[i+2:i+2+w]) {
				out = append(out, data[i], c)
				i++
				continue
			}
			cp, _ := strconv.ParseUint(string(data[i+2:i+2+w]), 16, 32)
			if c == 'x' && cp >= 0x80 || cp >= 0xd800 && cp <= 0xdfff {
				// A byte of an escaped UTF-8 sequence or half a UTF-16 pair, which may encode a separator.
				out = append(out, 0)
			} else {
				out = utf8.AppendRune(out, rune(cp))
			}
			i += w
		default:
			// An unknown letter or digit escape (\v, \0, \U...) may stand for a
			// separator, so it ends a link; an escaped symbol (\? \&) is that symbol.
			if c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))) {
				out = append(out, 0)
			} else {
				out = append(out, c)
			}
		}
		i++
	}
	return out
}

// maxLinkRun bounds the text decoded on each side of a value; links are shorter.
const maxLinkRun = 4096

// isLinkDelimiterByte is isLinkDelimiter for a single byte. Only ASCII bytes
// count: a byte of 0x80 or above is part of a multi-byte character.
func isLinkDelimiterByte(b byte) bool { return b < 0x80 && isLinkDelimiter(rune(b)) }

// isLinkDelimiter is a character a link cannot contain: a control, invisible
// format or space character, a quote, a bracket or separator around it, or
// CJK or full-width punctuation (。，：) that ends a link in CJK text.
func isLinkDelimiter(r rune) bool {
	return r <= 0x20 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("\"'`<>()[]{},;|", r) || r >= 0x80 && unicode.IsSpace(r) ||
		(r >= 0x3000 && r <= 0x303f || r >= 0xff00 && r <= 0xffef) && unicode.IsPunct(r)
}

func inHTTPURL(data []byte, pos int) bool {
	start := pos
	for start > 0 && pos-start < maxLinkRun {
		r, size := utf8.DecodeLastRune(data[:start])
		if isLinkDelimiter(r) || r == '\\' && escapedBreak(data, start-1) {
			// An escaped break (\n, \u2003) is a delimiter left encoded.
			break
		}
		start -= size
	}
	prefix := strings.ToLower(string(data[start:pos]))
	return strings.Contains(prefix, "http://") || strings.Contains(prefix, "https://")
}
