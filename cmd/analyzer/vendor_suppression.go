package main

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode"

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
	// A path made only of words is never a token, whatever detector read it.
	if classify.IsFilePath(f.raw) && !credentialVetoed(data, f.raw) && !keyLabelled(data, f.raw) {
		return true, reasonVendorStructuralCode
	}
	rule, ok := vendorStructuralRules[f.EntityType]
	if !ok {
		return false, ""
	}
	if !rule.match(f.raw) {
		return false, ""
	}
	if rule.vetoable && (credentialVetoed(data, f.raw) || rule.nameShaped && keyLabelled(data, f.raw)) {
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
	return labelledBy(data, raw, credentialContextWindow, classify.IsCredentialSuffixLabel)
}

// keyLabelled reports a value under a key label in any case (tomorrowKey =), read over a wider
// window so a type annotation (: Readonly<string> | undefined =) still shows the label.
func keyLabelled(data []byte, raw string) bool {
	return labelledBy(data, raw, 2*credentialContextWindow, classify.IsKeyLabel)
}

// labelledBy reports whether any occurrence of raw follows, within window bytes, a label isLabel matches.
func labelledBy(data []byte, raw string, window int, isLabel func(before string) bool) bool {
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
		lo := max(0, pos-window)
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
	pw, ok := dummyCandidate(f.raw)
	if !ok {
		return false
	}
	if !allOccurrences(data, pw, func(d []byte, s int) bool {
		e := s + len(pw)
		if s > 0 && d[s-1] == ':' && e < len(d) && d[e] == '@' {
			return true
		}
		// Elsewhere only as part of a longer name (unusedHosts); standing alone, after an escape
		// (\nfake, \u003dfake, %3Dfake), a short flag (-pfake) or a shell fallback (:-fake), it may be another password.
		standsAfter := s < 1 || !isIdentByte(d[s-1]) || d[s-1] == '-' && (s < 2 || !isIdentByte(d[s-2])) ||
			s >= 2 && (escapedBreak(d, s-2) || d[s-2] == '-' && unicode.IsLetter(rune(d[s-1]))) || afterEncodedByte(d, s)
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
		start := bytes.LastIndexByte(data[:end], '/')
		if user := data[start+1 : end]; start < 0 || len(user) > 0 && !classify.IsPlainUsername(string(user)) {
			return false
		}
		// The user must follow a scheme's slashes, raw or JSON-escaped (not a query's password=a/b:fake@),
		// and a web link's path can carry a token, so only non-web connection strings qualify.
		scheme := strings.ToLower(strings.ReplaceAll(string(data[max(0, start-12):start+1]), `\/`, "/"))
		if !strings.HasSuffix(scheme, "://") || slices.ContainsFunc([]string{"http://", "https://", "ws://", "wss://"}, func(w string) bool { return strings.HasSuffix(scheme, w) }) {
			return false
		}
		off = end + len(slot)
		// To the end of the connection string: hosts (a seed list is comma-separated), path, ';' or '?' parameters.
		j, inPath, inHost6 := off, false, false
		for ; j < len(data) && data[j] > ' ' && strings.IndexByte("\"'`<>)", data[j]) < 0; j++ {
			if data[j] == ']' && !inHost6 {
				break // a Markdown or list bracket ends it; an IPv6 host ([::1]) does not
			}
			inHost6 = inHost6 && data[j] != ']' || data[j] == '['
			inPath = inPath || data[j] == '/'
			if data[j] == '\\' && j+1 < len(data) && strings.IndexByte("nrt\"'", data[j+1]) >= 0 {
				break // an escaped line break, tab or quote ends it
			}
			if strings.IndexByte("@?;&#%", data[j]) >= 0 || data[j] == ',' && inPath || data[j] == '\\' && (j+1 == len(data) || data[j+1] != '/') {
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
		numeric := "0123456789"
		if strings.Contains(host, "[") {
			numeric += "abcdefABCDEF" // IPv6 hextets
		}
		for _, seg := range strings.FieldsFunc(host, func(r rune) bool { return strings.ContainsRune(":.,[]-_", r) }) {
			if strings.Trim(seg, numeric) != "" && !classify.IsPlainUsername(seg) {
				return false
			}
		}
		found = true
	}
}

// dummyCandidate returns the never-working password a finding holds: the finding itself, or the
// password of a login URL that ends with its login (a query or parameter in it may set the real one).
func dummyCandidate(raw string) (string, bool) {
	pw := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		// Only a scheme may come first (jdbc:postgresql://); a URL nested in a parameter is not this login.
		if strings.Trim(strings.ToLower(raw[:i]), "abcdefghijklmnopqrstuvwxyz0123456789+.-:") != "" {
			return "", false
		}
		userinfo, tail, ok := strings.Cut(raw[i+3:], "@")
		if !ok {
			return "", false
		}
		hosts, path, _ := strings.Cut(strings.ReplaceAll(tail, `\/`, "/"), "/")
		if _, pw, ok = strings.Cut(userinfo, ":"); !ok || strings.ContainsAny(hosts, "@?;&#%\\") || strings.ContainsAny(path, "@?;&#,%\\") {
			return "", false
		}
	}
	return pw, classify.IsUnusedPassword(pw)
}

// afterEncodedByte reports text just before pos that encodes a byte: hex digits after %, = or \
// (%3D, %253D, =3D, \075) or after \x, \u or \U.
func afterEncodedByte(data []byte, pos int) bool {
	k := pos
	for k > 0 && pos-k < 8 && strings.IndexByte("0123456789abcdefABCDEF", data[k-1]) >= 0 {
		k--
	}
	return k < pos && k > 0 && (strings.IndexByte("%=\\", data[k-1]) >= 0 || k > 1 && data[k-2] == '\\' && strings.IndexByte("xuU", data[k-1]) >= 0)
}

// escapedBreak reports an escape at i that encodes a line break, space or other link delimiter (\n, \u2003, \x0a),
// or a byte of a UTF-8 sequence or half a UTF-16 pair that may encode one.
func escapedBreak(data []byte, i int) bool {
	if i+1 >= len(data) || data[i] != '\\' {
		return false
	}
	c := data[i+1]
	if c != 'u' && c != 'x' {
		// Any other letter or digit escape (\n, \0, \U) may stand for a separator.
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

// isLinkDelimiter is a character a link cannot contain: a control, invisible
// format or space character, a quote, or a bracket or separator around it.
func isLinkDelimiter(r rune) bool {
	return r <= 0x20 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("\"'`<>()[]{},;|", r) || r >= 0x80 && unicode.IsSpace(r)
}
