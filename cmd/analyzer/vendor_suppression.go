package main

import (
	"bytes"
	"context"
	"log"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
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
	reasonVendorUnlabelled           = "vendor_unlabelled_value"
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
}

var vendorStructuralRules = map[string]vendorRule{
	"JiraToken":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Atlassian":                            {match: classify.IsAtlassianNoise, reason: reasonVendorStructuralNoise, vetoable: true},
	"Box":                                  {match: classify.IsWordConcat, reason: reasonVendorStructuralNoise, vetoable: true},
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
	if isLoginPassword(f.EntityType) {
		// "secret" on a live database host is a real, weak password.
		placeholder := classify.IsPlaceholderPassword
		if f.EntityType == customdetectors.DBConnectionURIName {
			placeholder = classify.SaysPlaceholder
		}
		if placeholder(f.raw) || f.localDummy {
			return true, reasonVendorStructuralNoise
		}
		return false, ""
	}
	if accountEmailVendors[f.EntityType] || classify.IsDummyLogin(f.raw) {
		return true, reasonVendorStructuralNoise
	}
	if f.vendorWordOnly && !f.labelled {
		return true, reasonVendorUnlabelled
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
	if rule, ok := vendorStructuralRules[f.EntityType]; ok && rule.match(f.raw) &&
		(!rule.vetoable || (contextSuppressed(data, f.raw, alwaysBenignAt) && !credentialSuffixLabeled(data, f.raw))) {
		return true, rule.reason
	}
	return false, ""
}

// credentialLabelWindow reaches the heading of a long list of keys.
const credentialLabelWindow = 2000

// idLikeToken is the shape that hashes, commit ids and document ids share with real
// keys: a bare run, no longer than ids get unless it is all hex. A URL, a key block
// or a long mixed run (an Azure account key) is not one.
var idLikeToken = regexp.MustCompile(`^(?:[A-Za-z0-9_=.+/-]{1,48}|[0-9a-fA-F]+)$`)

// keyFormat is a format that no hash or id has: two hex runs around a dot (Fibery),
// hex in groups of 4, 4, 6, 6 and 8 (Everhour), four groups of 7 or 8 capitals and
// digits (Mailmodo, Ayrshare), or 27 characters, "_" and 20 or 21 more (ngrok).
var keyFormat = regexp.MustCompile(`^(?:[0-9a-f]{8,}\.[0-9a-f]{8,}|[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{6}-[0-9a-f]{6}-[0-9a-f]{8}|(?:[A-Z0-9]{7,8}-){3}[A-Z0-9]{7,8}|[A-Za-z0-9]{27}_[A-Za-z0-9]{20,21})$`)

// isGroupedKey reports a value in four or more random groups ("WUQE768P-OQPR9EKP-…"),
// a format that keys have. A UUID is an id, and a slug's groups are words.
func isGroupedKey(raw string) bool {
	groups, random := strings.Split(raw, "-"), 0
	for _, g := range groups {
		if strings.ContainsFunc(g, unicode.IsLetter) && strings.ContainsFunc(g, unicode.IsDigit) {
			random++
		}
	}
	return len(groups) >= 4 && random >= 3 && !classify.IsUUIDish(raw)
}

// accountEmailVendors report the email address of a login, which is no secret, and
// take any word near the vendor's name for its password.
var accountEmailVendors = map[string]bool{"Mrticktock": true, "Onedesk": true, "ZipBooks": true}

// isLoginPassword reports whether a detector reports the password of a URL login.
func isLoginPassword(entity string) bool {
	return entity == customdetectors.URLLoginCredentialName || entity == customdetectors.DBConnectionURIName
}

// loginSlot is the user and password of a URL login, and the rest of the URL.
var loginSlot = regexp.MustCompile("//([^:/@\\s]*):([^@\\s\"'/]+)@([^\\s@\"'<>\\\\`]*)")

// joinedURL is the start of the next URL in a list: "…/app,postgres://".
var joinedURL = regexp.MustCompile(`[,;|]([a-zA-Z][\w+.-]*://)`)

// loginStart is the start of a URL's login: "https://", "https://x-token:".
var loginStart = regexp.MustCompile(`//(?:[^\s/@:]*:)?$`)

// markLocalDummies sets localDummy on each login password that the text uses only in
// throwaway logins on a local host ("://app:app@localhost").
func markLocalDummies(data []byte, findings []analyzeResult) {
	if !slices.ContainsFunc(findings, func(f analyzeResult) bool { return isLoginPassword(f.EntityType) }) {
		return
	}
	dummy := map[string]bool{}
	for _, m := range loginSlot.FindAllStringSubmatch(joinedURL.ReplaceAllString(string(data), " $1"), -1) {
		only, seen := dummy[m[2]]
		dummy[m[2]] = (only || !seen) && classify.IsLocalDummyLogin(m[1], m[2], m[3])
	}
	for i, f := range findings {
		findings[i].localDummy = isLoginPassword(f.EntityType) && dummy[f.raw]
	}
}

// scramble replaces each letter and digit with the next one of its kind, so a value
// keeps its length, punctuation and character set (hex stays hex) but loses any
// letters its detector asks for ("NF-", "sk_live_").
func scramble(raw string) string {
	next := func(r, from, to rune) rune {
		if r == to {
			return from
		}
		return r + 1
	}
	return strings.Map(func(r rune) rune {
		for _, c := range [][2]rune{{'0', '9'}, {'a', 'f'}, {'g', 'z'}, {'A', 'F'}, {'G', 'Z'}} {
			if c[0] <= r && r <= c[1] {
				return next(r, c[0], c[1])
			}
		}
		return r
	}, raw)
}

// vendorWordOnly returns the id-like values among found that their detector accepts
// only for the vendor's name beside them: it takes a scrambled value in the same
// place just as well, so any hash or id there would match. A key with a format of
// its own does not survive the scrambling.
func vendorWordOnly(ctx context.Context, d detectors.Detector, data []byte, found []detectors.Result) map[string]bool {
	candidates := map[string]string{}
	var swaps []string
	for _, res := range found {
		raw := string(res.Raw)
		// A detector that reads a whole connection string asks for more than a word.
		isPartOfMatch := len(res.RawV2) > len(res.Raw) && bytes.Contains(res.RawV2, res.Raw) && bytes.Contains(data, res.RawV2)
		if _, seen := candidates[raw]; seen || isPartOfMatch || !idLikeToken.MatchString(raw) || keyFormat.MatchString(raw) || isGroupedKey(raw) {
			continue
		}
		candidates[raw] = scramble(raw)
	}
	// The longest first: a log can hold a trace id and the start of it.
	for _, raw := range slices.SortedFunc(maps.Keys(candidates), func(a, b string) int { return len(b) - len(a) }) {
		swaps = append(swaps, raw, candidates[raw])
	}
	if len(candidates) == 0 {
		return nil
	}
	again, err := d.FromData(ctx, false, []byte(strings.NewReplacer(swaps...).Replace(string(data))))
	if err != nil {
		// Without the second run nothing is known about these values, so they are kept.
		log.Printf("scan vendor_word_check_error detector=%s bytes=%d err=%v", d.Type().String(), len(data), err)
		return nil
	}
	accepted := map[string]bool{}
	for _, res := range again {
		accepted[string(res.Raw)] = true
	}
	only := map[string]bool{}
	for raw, s := range candidates {
		// Scrambling "mockaroo.go" loses the keyword itself, but a name is no key.
		// An AWS id can lack digits too, but it is all capitals.
		only[raw] = accepted[s] || (!strings.ContainsAny(raw, "0123456789") && raw != strings.ToUpper(raw) && holdsKeyword(d, raw))
	}
	return only
}

func holdsKeyword(d detectors.Detector, raw string) bool {
	return slices.ContainsFunc(d.Keywords(), func(k string) bool {
		// A key's own prefix ("hf_", "BBFF-") is not a vendor's name.
		return !strings.ContainsAny(k, "_-+") && strings.Contains(strings.ToLower(raw), strings.ToLower(k))
	})
}

// clientSecretName is the name of an OAuth client's secret, right before its value.
var clientSecretName = regexp.MustCompile(`(?i)client[\s_-]*secret\w*[\s"':=]*$`)

// hashName names a commit, a checksum or a deploy, right before its value: GITHUB_HEAD_SHA=.
var (
	hashName = regexp.MustCompile(`(?i)(?:sha\d*|commit|hash|revision|slug|digest|ref|(?:trace|request|run|build|deploy(?:ment)?|install(?:ation)?)[\s_-]?id)[\s"':=]*$`)
	// annotation is a note in brackets after a value: "- <key> (staging)".
	annotation = regexp.MustCompile(`\([^()]*\)`)
)

// clientIDName and clientSecretValue find an OAuth pair whose detector reports the id alone
// (Instamojo). Both names start the same: INSTAMOJO_CLIENT_ID, INSTAMOJO_CLIENT_SECRET.
var (
	clientIDName      = regexp.MustCompile(`(?i)(\w*?)client[\s_-]*id(?:_(?:prod|live|test|stag|dev|qa|uat)[a-z]*)?[\s"':=]*$`)
	clientSecretValue = regexp.MustCompile(`(?i)(\w*?)client[\s_-]*secret(?:_(?:prod|live|test|stag|dev|qa|uat)[a-z]*)?[\s"':=]+[a-z0-9_-]{16}`)
)

// markLabelled sets labelled on each vendor-word finding where some occurrence of its
// value follows a label naming it a credential, or the secret it is paired with does. One pass over the text serves every
// finding, because a log can hold thousands of ids.
func markLabelled(data []byte, findings []analyzeResult) {
	seen, labelled, isClientSecret, isPart, isHash := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	names := map[string]string{}        // the line up to a labelled value, and the line that heads it
	wanted := map[string]map[int]bool{} // the first bytes of each value, and the lengths of the values they start
	start := func(v string) string { return v[:min(len(v), 8)] }
	want := func(v string) {
		if wanted[start(v)] == nil {
			wanted[start(v)] = map[int]bool{}
		}
		wanted[start(v)][len(v)] = true
	}
	entityOf := map[string]string{} // the detector that reports a value on its own
	for _, f := range findings {
		entityOf[f.raw] = f.EntityType
		if !f.vendorWordOnly {
			continue
		}
		seen[f.raw] = false
		want(f.raw)
		for _, part := range f.parts {
			// A server's address is no secret, and each has a length of its own.
			if part != "" && !strings.Contains(part, "://") {
				seen[part], isPart[part] = false, true
				want(part)
			}
		}
	}
	text := string(data)
	hasClientSecret := map[string]bool{}
	for _, m := range clientSecretValue.FindAllStringSubmatch(text, -1) {
		hasClientSecret[strings.ToLower(m[1])] = true
	}
	starts := map[int]bool{}
	for v := range wanted {
		starts[len(v)] = true
	}
	for s := range len(text) {
		// A piece of a longer value is another value.
		if s > 0 && isAlnumByte(text[s-1]) && !strings.HasSuffix(text[:s-1], `\`) {
			continue
		}
		for _, n := range lengthsAt(text[s:], starts, wanted) {
			if s+n > len(text) || (s+n < len(text) && isAlnumByte(text[s+n])) {
				continue
			}
			v := text[s : s+n]
			if _, isWanted := seen[v]; !isWanted || (labelled[v] && !isPart[v]) {
				continue
			}
			seen[v] = true
			before := text[max(s-credentialLabelWindow, 0):s]
			// "https://<key>:X@acme.freshdesk.com" logs in with the key.
			isLabel := classify.HasCredentialLabel(before) || (loginStart.MatchString(before) && inUserinfoAt(data, s, n))
			if id := clientIDName.FindStringSubmatch(before); id != nil && len(hasClientSecret) > 0 {
				isLabel = isLabel || hasClientSecret[strings.ToLower(id[1])]
			}
			isHash[v] = isHash[v] || hashName.MatchString(before)
			if !isLabel || (startsLine(before) && hasWords(text[s+n:])) {
				continue
			}
			labelled[v] = true
			isClientSecret[v] = isClientSecret[v] || clientSecretName.MatchString(before)
			if name := strings.ToLower(classify.NameAndHeading(before)); isPart[v] && len(names[v]) < credentialLabelWindow && !strings.Contains(names[v], name) {
				names[v] += name + "\n"
			}
		}
	}
	for i, f := range findings {
		// A value that is not in the text was decoded or rebuilt by its detector, so
		// there is no label to read.
		findings[i].labelled = f.vendorWordOnly && (labelled[f.raw] || (!seen[f.raw] && !strings.Contains(text, f.raw)))
		for _, part := range f.parts {
			// PUSHER_APP_SECRET is the secret of a Pusher app id; SESSION_SECRET, GITHUB_WEBHOOK_SECRET and a
			// GITHUB_API_TOKEN that is a finding of its own are not.
			ofVendor := !strings.Contains(names[part], "webhook") && (entityOf[part] == "" || entityOf[part] == f.EntityType) && slices.ContainsFunc(f.keywords, func(k string) bool { return strings.Contains(names[part], strings.ToLower(k)) })
			findings[i].labelled = findings[i].labelled || (f.vendorWordOnly && !isHash[f.raw] && (isClientSecret[part] || ofVendor))
		}
	}
}

// lengthsAt is the lengths of the wanted values that text may start with.
func lengthsAt(text string, starts map[int]bool, wanted map[string]map[int]bool) []int {
	var lengths []int
	for n := range starts {
		if n <= len(text) {
			lengths = slices.AppendSeq(lengths, maps.Keys(wanted[text[:n]]))
		}
	}
	return lengths
}

// startsLine and hasWords find a line of its own, such as "<commit> fix the login" in
// a list of commits: the line above it does not name its first word, unless it ends in
// ":" or goes on ("--api-key \").
func startsLine(before string) bool {
	line := strings.TrimRight(before, " \t-*+|`[") // a list or "git log --graph"
	return strings.HasSuffix(line, "\n") && !strings.HasSuffix(strings.TrimRight(line, " \t\r\n"), ":") &&
		!strings.HasSuffix(strings.TrimRight(line, " \t\r\n"), `\`)
}

func hasWords(after string) bool {
	line, _, _ := strings.Cut(after[:min(len(after), 80)], "\n")
	line, _, _ = strings.Cut(line, " # ") // a comment, not "#123"
	return strings.ContainsFunc(annotation.ReplaceAllString(line, ""), unicode.IsLetter)
}

// credentialSuffixLabeled reports whether any occurrence of raw is preceded by a
// credential-suffix label (privacy_key=, lithic_token:) that the standalone-word
// credential checks miss. Used to keep vendor UUID findings that are labelled as
// a real key.
func credentialSuffixLabeled(data []byte, raw string) bool {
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
		if classify.IsCredentialSuffixLabel(string(data[lo:pos])) {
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
