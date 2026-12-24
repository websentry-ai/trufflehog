package main

import (
	"bytes"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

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
	// A path made only of words is never a token, whatever detector read it, unless the detector paired
	// it with a key ID (an AWS secret may contain '/').
	path := f.raw
	if !strings.HasPrefix(path, "/") && bytes.Contains(data, []byte("/"+path)) {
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

// keyLabelled reports a value with a key or password label in any case shortly before it (tomorrowKey =,
// CURLOPT_USERPWD, a YAML block, a type annotation or a CSV header), where a name-shaped value may still be the key.
func keyLabelled(data []byte, raw string) bool {
	return labelledBy(data, raw, 2*credentialContextWindow, classify.IsPasswordHint)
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

// dummyLogin reports a finding whose password is a never-working word (unused, fake, invalid) in a
// connection string to this machine (app:unused@127.0.0.1/none), which reaches nothing a leak could expose
// (accepted limits: a loopback tunnel to a remote database whose real password is one of these words, and a
// host override on another config line, such as a sibling YAML host: key).
// Elsewhere the word may stand in prose (invalid input) or start a longer name (unusedHosts), but not
// follow a password label or flag or be glued to other text.
func dummyLogin(f analyzeResult, data []byte) bool {
	pw, ok := dummyCandidate(f.raw)
	if !ok {
		return false
	}
	found := false
	for off := 0; ; {
		i := bytes.Index(data[off:], []byte(pw))
		if i < 0 {
			return found
		}
		s, e := off+i, off+i+len(pw)
		off = e
		if s > 0 && data[s-1] == ':' && e < len(data) && data[e] == '@' {
			u, joined := urlAround(data, s-1)
			if p, local, ok := parseLogin(u); !ok || !local || joined || p != pw {
				return false
			}
			found = true
			off = s - 1 - strings.Index(u, ":"+pw+"@") + len(u) // its own path may repeat the word (/fake)
		} else if s > 0 && data[s-1] == '/' && bytes.HasPrefix(data[e:], []byte(":"+pw+"@")) {
			continue // the same word as this login's username (fake:fake@)
		} else if s > 0 && (isIdentByte(data[s-1]) || strings.IndexByte(":/=", data[s-1]) >= 0) && (e == len(data) || !isIdentByte(data[e])) ||
			e < len(data) && data[e] == '@' {
			return false // glued after other text, an assignment or into a login (-pfake, X=fake, app:fake, app/fake@db), it may be another password
		} else if (e == len(data) || !isIdentByte(data[e])) && classify.IsPasswordHint(string(data[max(0, s-2*credentialContextWindow):s])) {
			return false // a word after a password label or flag (PASSWORD=fake, -p fake) may be another password
		}
	}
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
	raw = strings.ReplaceAll(raw, `\/`, "/")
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
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	return pw, host == "localhost" || ip != nil && ip.IsLoopback(), true
}

// hostKeyPat finds a key or keyword argument naming a host (host=, "db_host":, serverName=, addr=).
var hostKeyPat = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:host|server|addr)\w*["']?\s*[:=]`)

// urlAround returns the URL containing data[at], from its scheme to the first character a URL
// cannot hold: a space, quote or closing bracket, or an escaped line break or quote. It starts after KEY=,
// a comma or an opening bracket; a template inside it (localhost{suffix}, localhost<%= x %>) stays in, so the
// host is not local. joined reports a URL that may run on: a string whose statement does not end after its
// closing quote (" + x, " ".acme.io", ", ".acme"]) or a closing bracket followed by more URL text.
func urlAround(data []byte, at int) (login string, joined bool) {
	stop := func(i int, also string) bool {
		escape := func(j int) bool {
			return j >= 0 && j+1 < len(data) && data[j] == '\\' && strings.IndexByte("nrt\"'", data[j+1]) >= 0
		}
		return data[i] <= ' ' || strings.IndexByte("\"'`>)"+also, data[i]) >= 0 || escape(i) || escape(i-1)
	}
	lo, hi := at, at
	for lo > 0 && !stop(lo-1, "=,(<[") {
		lo--
	}
	// ] ends it unless it closes an IPv6 host.
	for host6 := false; hi < len(data) && !stop(hi, "") && (data[hi] != ']' || host6); hi++ {
		host6 = data[hi] == '[' || host6 && data[hi] != ']'
	}
	if hi+1 < len(data) && (data[hi] == ')' || data[hi] == ']') && data[hi+1] > ' ' && strings.IndexByte("\"'`,;)]}>\\", data[hi+1]) < 0 {
		joined = true // the bracket is part of the URL (/app)blue?x=, /db)~x?host=), which runs on
	}
	j, escaped := hi, hi < len(data) && data[hi] == '\\'
	if escaped {
		j++
	}
	quote := func(i int) bool { return i < len(data) && strings.IndexByte("\"'`", data[i]) >= 0 }
	if quote(j) {
		newline := false
		skip := func(k int) int { // spaces, line breaks, their JSON escapes, and comments after a space up to the line end or a quote
			for k < len(data) {
				if (data[k] == '#' || bytes.HasPrefix(data[k:], []byte("//"))) && data[k-1] <= ' ' {
					for k < len(data) && data[k] != '\n' && data[k] != '\r' && !quote(k) && (data[k] != '\\' || k+1 == len(data) || strings.IndexByte("nr\"'", data[k+1]) < 0) {
						k++
					}
					continue
				}
				if data[k] > ' ' && (data[k] != '\\' || k+1 == len(data) || strings.IndexByte("nrt", data[k+1]) < 0) {
					break
				}
				if data[k] == '\\' {
					k++
				}
				newline = newline || data[k] == '\n' || data[k] == '\r' || data[k-1] == '\\' && data[k] != 't'
				k++
			}
			return k
		}
		nextItem := func(k int) bool { // a new key, keyword argument or URL, which cannot extend a host: "name":, echo=, "redis://…"
			if escaped && k < len(data) && data[k] == '\\' {
				k++
			}
			if !quote(k) {
				w := k
				for w < len(data) && isIdentByte(data[w]) {
					w++
				}
				return w > k && w+1 < len(data) && data[w] == '=' && data[w+1] != '='
			}
			end := bytes.IndexByte(data[k+1:], data[k])
			if end < 0 {
				return false
			}
			item, rest := data[k+1:k+1+end], bytes.TrimLeft(data[k+2+end:], " ")
			c := bytes.IndexByte(item, ':')
			scheme := c > 0 && len(bytes.TrimLeft(item[:c], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")) == 0 &&
				(bytes.HasPrefix(item[c+1:], []byte("//")) || bytes.HasPrefix(item[c+1:], []byte(`\/\/`)))
			return scheme || len(rest) > 0 && rest[0] == ':'
		}
		k := skip(j + 1)
		for k < len(data) && strings.IndexByte(")]}", data[k]) >= 0 {
			k = skip(k + 1)
		}
		w := k
		for w < len(data) && isIdentByte(data[w]) {
			w++
		}
		name := assignedName(data, lo)
		reused := len(name) > 0 && string(data[k:w]) == name
		for w < len(data) && (data[w] == ' ' || data[w] == '\t') {
			w++
		}
		if reused && w+1 < len(data) && data[w] == '=' && data[w+1] != '=' {
			// a plain reassignment replaces the string unless it reads it again (url = url + ".acme.io")
			line := data[w+1:]
			if n := bytes.IndexAny(line, "\r\n\\"); n >= 0 {
				line = line[:n]
			}
			reused = wordIn(line, name)
		}
		// A literal (f".acme.io"), a bare name ending the statement (a macro: DOMAIN_SUFFIX;) or the string's
		// own name again may extend the host.
		value := reused || quote(w) || w == len(data) || strings.IndexByte(";),]}\r\n\\", data[w]) >= 0
		// Only the end of the statement may follow the string: anything else (an operator, another
		// literal, a join's comma) may extend the host. A new line ends it unless it opens with one or with a value.
		ends := k == len(data) || data[k] == ';' || data[k] == '-' && data[k-1] == ' ' && k+1 < len(data) && isIdentByte(data[k+1]) || escaped && data[k] == '"' || data[k] == ',' && nextItem(skip(k+1)) ||
			newline && (isIdentByte(data[k]) && !value || strings.IndexByte("<{[*", data[k]) >= 0)
		joined = joined || !ends
	}
	return strings.TrimRight(string(data[lo:hi]), ";,"), joined || hostKeyNear(data, lo, hi) // a shell statement's ; or a flow list's ,
}

// assignedName is the name a string starting at data[lo] is assigned to (url = "…", u := "…"), or "".
func assignedName(data []byte, lo int) string {
	i := lo - 1
	for i >= 0 && strings.IndexByte("\"'`\\ \t", data[i]) >= 0 {
		i--
	}
	if i < 1 || data[i] != '=' || strings.IndexByte("=!<>", data[i-1]) >= 0 {
		return ""
	}
	for i--; i >= 0 && strings.IndexByte(": \t", data[i]) >= 0; i-- {
	}
	end := i + 1
	for i >= 0 && isIdentByte(data[i]) {
		i--
	}
	return string(data[i+1 : end])
}

// wordIn reports whether name occurs in b as a whole identifier.
func wordIn(b []byte, name string) bool {
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte(name))
		if i < 0 {
			return false
		}
		s, e := off+i, off+i+len(name)
		if (s == 0 || !isIdentByte(b[s-1])) && (e == len(b) || !isIdentByte(b[e])) {
			return true
		}
		off = e
	}
}

// hostKeyNear reports a host key (host=, "server":) in the call, object or line around data[lo:hi], which may
// send the connection elsewhere. At most 256 bytes each way are read.
func hostKeyNear(data []byte, lo, hi int) bool {
	before, after := data[max(0, lo-256):lo], data[hi:min(len(data), hi+256)]
	inner := func(b []byte, open, close string, step int) []byte {
		i, end := 0, len(b)
		if step < 0 {
			i, end = len(b)-1, -1
		}
		for depth := 0; i != end; i += step {
			if strings.IndexByte(close, b[i]) >= 0 {
				depth++
			} else if strings.IndexByte(open, b[i]) >= 0 {
				if depth == 0 {
					if step < 0 {
						return b[i+1:]
					}
					return b[:i]
				}
				depth--
			}
		}
		// no enclosing bracket: only the same line, since other config lines (DB_HOST=) name other things
		if step < 0 {
			return b[bytes.LastIndexAny(b, "\r\n")+1:]
		}
		if n := bytes.IndexAny(b, "\r\n"); n >= 0 {
			return b[:n]
		}
		return b
	}
	return hostKeyPat.Match(inner(before, "([{", ")]}", -1)) || hostKeyPat.Match(inner(after, ")]}", "([{", 1))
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
