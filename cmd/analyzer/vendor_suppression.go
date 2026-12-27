package main

import (
	"bytes"
	"net"
	"net/url"
	"slices"
	"strings"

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
	// anyLabel widens the veto to camelCase, bare license: and escaped-JSON labels (IsCredentialLabel); kept off the
	// older rules, where field names such as nextPageToken would undo their suppression.
	anyLabel bool
}

var vendorStructuralRules = map[string]vendorRule{
	"JiraToken":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Atlassian":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Box":                                  {match: classify.IsWordConcat, reason: reasonVendorStructuralNoise, vetoable: true},
	"TomorrowIO":                           {match: classify.IsIdentifierName, reason: reasonVendorStructuralNoise, vetoable: true, anyLabel: true},
	"MaxMindLicense":                       {match: classify.IsIdentifierName, reason: reasonVendorStructuralNoise, vetoable: true, anyLabel: true},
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
	rule, ok := vendorStructuralRules[f.EntityType]
	if !ok {
		return false, ""
	}
	if !rule.match(f.raw) {
		return false, ""
	}
	label := classify.IsCredentialSuffixLabel
	if rule.anyLabel {
		label = classify.IsCredentialLabel
	}
	if rule.vetoable && credentialVetoed(data, f.raw, label) {
		return false, ""
	}
	return true, rule.reason
}

// wordOnlyPath reports a path made only of words, which is never a token whatever detector read it, unless the
// detector pairs it with a key ID (an AWS secret may contain '/') or a credential label introduces it.
func wordOnlyPath(f analyzeResult, data []byte) bool {
	path := f.raw
	if !strings.HasPrefix(path, "/") && bytes.Contains(data, []byte("/"+path)) {
		path = "/" + path // a match that starts after the path's leading '/'
	}
	_, paired := secretPartsByEntity[f.EntityType]
	// a label before either form keeps it: the bare value can be assigned apart from a slash-led copy
	return !paired && classify.IsFilePath(path) && !credentialVetoed(data, path, classify.IsCredentialLabel) &&
		!credentialVetoed(data, f.raw, classify.IsCredentialLabel)
}

// credentialVetoed reports a value that sits in a credential context or after a
// credential label, where a shape rule that can overlap a real key must not apply.
func credentialVetoed(data []byte, raw string, label func(before string) bool) bool {
	return !contextSuppressed(data, raw, alwaysBenignAt) || labelledBefore(data, raw, label)
}

// credentialSuffixLabeled reports whether any occurrence of raw is preceded by a
// credential-suffix label (privacy_key=, lithic_token:) that the standalone-word
// credential checks miss. Used to keep vendor UUID findings that are labelled as
// a real key.
func credentialSuffixLabeled(data []byte, raw string) bool {
	return labelledBefore(data, raw, classify.IsCredentialSuffixLabel)
}

// labelledBefore reports whether label holds for the text before any occurrence of raw.
func labelledBefore(data []byte, raw string, label func(before string) bool) bool {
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
		if label(string(data[lo:pos])) {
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

// dummyLogin reports a finding whose password is a never-working word (unused, fake, invalid) where every login in
// the text with that password is to this machine (postgresql://app:unused@127.0.0.1/none): it opens nothing a leak
// could expose. The word in a login to any other host, or one that cannot be read, keeps the finding.
func dummyLogin(f analyzeResult, data []byte) bool {
	pw, ok := dummyCandidate(f.raw)
	// a bare word is a login's password only when a detector read it from a URL (not PGPASSWORD=fake)
	if !ok || pw == f.raw && f.EntityType != customdetectors.URLLoginCredentialName && f.EntityType != customdetectors.DBConnectionURIName {
		return false
	}
	n := 0
	for _, m := range loginURL.FindAllSubmatchIndex(data, -1) {
		if string(data[m[2]:m[3]]) != pw {
			continue
		}
		if _, local, ok := parseLogin(string(data[m[0]:m[1]])); !ok || !local || hostContinues(data[m[1]:]) {
			return false
		}
		n++
	}
	return n > 0 && n == bytes.Count(data, []byte(":"+pw+"@"))
}

// loginURL is a URL login, scheme://user:password@host[/path], JSON-escaped slashes included; group 1 is the password.
var loginURL = regexp.MustCompile(`[A-Za-z][\w+.-]*:(?:\\?/){2}[^\s"'\x60<>@/:\\]*:([^\s"'\x60<>@/\\]*)@(?:[^\s"'\x60<>\\]|\\/)*`)

// hostContinues reports text right after a login that may add to its host: a character escape (localhost\u002e,
// \.) or a join after the closing quote (+, ., $, ||, &, ~, an adjacent literal or a word glued on). An escaped newline, or a quote
// followed by a full stop and a space, ends the login like plain text does.
func hostContinues(rest []byte) bool {
	e := 0
	for e < len(rest) && rest[e] == '\\' {
		e++
	}
	if e >= len(rest) {
		return false
	}
	if strings.IndexByte("\"'`", rest[e]) < 0 {
		return e > 0 && strings.IndexByte("nrt", rest[e]) < 0
	}
	after := rest[e+1:]
	join := bytes.TrimLeft(after, " \t\r\n")
	if len(join) == 0 {
		return false
	}
	if join[0] == '.' { // a join when spaced (" . $host") or glued to what follows (".$host"), else a full stop
		return len(join) < len(after) || len(join) > 1 && strings.IndexByte(" \t\r\n", join[1]) < 0
	}
	if strings.IndexByte("+$|&~", join[0]) >= 0 ||
		len(join) == len(after) && strings.IndexByte(",;:)]}>\\\"'`", join[0]) < 0 { // a word glued on, as shell does
		return true
	}
	// an adjacent literal opens with a quote escaped like the closing one; a less escaped quote ends an outer string
	k := 0
	for k < len(join) && join[k] == '\\' {
		k++
	}
	return k == e && k < len(join) && strings.IndexByte("\"'", join[k]) >= 0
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
	raw = strings.TrimRight(strings.ReplaceAll(raw, `\/`, "/"), ".;,)\\") // a sentence's full stop, a statement's ;, a list's , a link's ) or an escaped quote's \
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

// isLoopback reports a host on this machine.
func isLoopback(host string) bool {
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
