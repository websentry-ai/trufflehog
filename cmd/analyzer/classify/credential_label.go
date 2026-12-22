package classify

import (
	"slices"
	"strings"
	"unicode"

	regexp "github.com/wasilibs/go-re2"
)

var (
	// labelToken is a name or word, or one of the characters that end a clause.
	labelToken = regexp.MustCompile(`[A-Za-z0-9_$./-]*[A-Za-z0-9_]|[,;|{}]|\. `)
	// stringPrefix is glued to a quoted value: Python's b"…", or "box_token=app-…".
	stringPrefix = regexp.MustCompile(`(?:(?:^|[\s(=\[,])[bfruBFRU]["']|[=:"'\s][A-Za-z0-9]{1,12}-)$`)
	// quotedKey is a JSON or dict key right before the value: `"team": "`.
	quotedKey = regexp.MustCompile(`["']\\*\s*:[\s\\"'\[(]*$`)
	// assigned is a name set to the value with "=": `DEPLOY_REF="`.
	assigned = regexp.MustCompile(`[^:=]==?>?[\s\\"'\[({]*$`)
	// curlUser is the login slot of curl: `-u jo@acme.io:`.
	curlUser = regexp.MustCompile(`(?:^|\s)(?:-u|--user)[\s=]*["']?[^\s:"']+:$`)

	labelMarkup = strings.NewReplacer(`\n`, "\n", `\t`, " ", "*", "", "`", "")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

var (
	credentialWords = wordSet(`key apikey token secret password passwd pwd passphrase pass login
		credential credentials cred creds auth authorization bearer pat`)
	// Names that run their words together: "ACRPWD", "storageaccountkey".
	fusedLabelEndings = []string{"apikey", "writekey", "accesskey", "accountkey", "storagekey", "secretkey", "token", "secret", "password", "passwd", "pwd"}
	// Names of a value that is no secret: "trace_id", "cache key", "token count".
	identifierWords = wordSet(`id ids identifier uuid guid hash hashed digest checksum fingerprint sha sha1 sha256 md5 etag
		commit revision rev ref branch build run job trace span request session page cursor index row map count max min
		file image version dedup dedupe cache idempotency public publishable primary foreign partition sort object lookup
		issue project ticket next continuation encoded csrf name type`)
	// Of those, the ones that say nothing about a token or a secret, which can belong
	// to a project or a session ("CODACY_PROJECT_TOKEN").
	scopeWords = wordSet("project session object issue ticket page build run job image")
	// These are ordinary words too, so "the key ABC" names nothing.
	weakWords = wordSet("key auth pass")
	articles  = wordSet("the a an this that each every same whose which with")
	// Words between a name and its value: `"value": `, `--body `, `: string =`, "should be".
	linkWords = wordSet(`value values default body string str text plaintext secure securestring type parameter literal from data
		var let const set to is be was are now should will old new current`)
	// Request headers that carry a vendor's key without saying so.
	vendorKeyHeaders = wordSet("x-honeycomb-team x-jfrog-art-api x-metabase-session")
)

// maxLabelDistance is how many plain words may stand between a label and its value
// ("here is the token to use with honeycomb: ABC").
const maxLabelDistance = 5

type nameKind int

const (
	plainName nameKind = iota
	linkName
	credentialName
	identifierName
)

// HasCredentialLabel reports whether the text right before a value names it as a
// credential: "JIRA_API_TOKEN=", "virustotal api key ", "Authorization: Bearer ".
// It reads back from the value and lets the nearest telling name decide, so
// "cache_key=" and "the token failed in trace " are not labels.
func HasCredentialLabel(before string) bool {
	before = labelMarkup.Replace(before)
	if loc := stringPrefix.FindStringIndex(before); loc != nil {
		before = before[:loc[0]+1]
	}
	if curlUser.MatchString(before) {
		return true
	}
	line, above := lastLine(before)
	tokens := labelToken.FindAllString(line, -1)
	// A line that only links ("  default = ", "  - ") continues the one above it, and
	// so does an entry of a list ("api_keys:\n  honeycomb: ").
	above = strings.TrimSpace(above)
	if strings.HasSuffix(above, ":") || !slices.ContainsFunc(tokens, func(t string) bool { return kindOf(t, "", false) != linkName }) {
		line, _ = lastLine(above)
		tokens = append(labelToken.FindAllString(line, -1), tokens...)
	}
	// headers.set("X-Api-Key", "…"), | API key | … |, env.API_KEY || "…"
	for n := len(tokens); n > 0 && (tokens[n-1] == "," || tokens[n-1] == "|"); n-- {
		tokens = tokens[:n-1]
	}
	joined := strings.TrimRight(before, " \t") == "" || strings.ContainsAny(lastRune(before), "=:(,>[|\n→–—\"'")
	// A name set directly to the value speaks for it; earlier ones do not.
	named := quotedKey.MatchString(before) || assigned.MatchString(before)
	linked, distance := false, 0
	for i := len(tokens) - 1; i >= 0; i-- {
		token := tokens[i]
		if strings.ContainsAny(token, ",;|{}") || token == ". " {
			if !linked {
				return false
			}
			continue
		}
		if token == "-p" || (token == "p" && strings.Contains(line, " -p")) {
			return slices.ContainsFunc(tokens, func(t string) bool { return strings.EqualFold(t, "login") })
		}
		if joined && vendorKeyHeaders[strings.ToLower(token)] {
			return true
		}
		previous := ""
		if i > 0 {
			previous = tokens[i-1]
		}
		switch kindOf(token, previous, joined && distance == 0) {
		case credentialName:
			return true
		case identifierName:
			return false
		case linkName:
			linked = true
		default:
			if distance++; (named && !linked) || distance > maxLabelDistance {
				return false
			}
		}
	}
	return false
}

func lastLine(s string) (line, above string) {
	s = strings.TrimRight(s, " \t\r\n")
	i := strings.LastIndexAny(s, "\r\n")
	return s[i+1:], s[:i+1]
}

func lastRune(s string) string {
	s = strings.TrimRight(s, " \t")
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	return string(r[len(r)-1])
}

// kindOf reads a name by its last word that tells: "GITLAB_TOKEN_PROD" is a
// credential, "token_id" an identifier. previous is the word before a name that is
// a single word ("api key"); joined is true when an operator ties the name to a value.
func kindOf(token, previous string, joined bool) nameKind {
	words := labelWords(token)
	if len(words) == 0 {
		return linkName
	}
	if !slices.ContainsFunc(words, func(w string) bool { return !linkWords[w] }) {
		return linkName
	}
	words = cutSuffix(words, token)
	last := singular(words[len(words)-1])
	if !credentialWords[last] {
		if prefix, ok := cutFusedLabel(last); ok && !identifierWords[prefix] {
			return credentialName
		}
		if identifierWords[last] {
			return identifierName
		}
		return plainName
	}
	qualifier := ""
	if len(words) > 1 {
		qualifier = words[len(words)-2]
	} else if p := labelWords(previous); len(p) > 0 {
		qualifier = p[len(p)-1]
	}
	if identifierWords[qualifier] && (last == "key" || !scopeWords[qualifier]) {
		return identifierName
	}
	if weakWords[last] && !joined && (qualifier == "" || articles[qualifier] || last == "pass") {
		return plainName
	}
	return credentialName
}

// cutSuffix drops the words after the last telling one: "GITLAB_TOKEN_PROD" and
// "API_KEY_1" name a token and a key. A name that starts with that word is something
// else ("token_bucket"), unless it is a constant ("TOKEN_PROD").
func cutSuffix(words []string, token string) []string {
	if strings.ContainsAny(token, "./") {
		return words
	}
	first := 1
	if token == strings.ToUpper(token) {
		first = 0
	}
	for i := len(words) - 1; i >= first; i-- {
		if _, fused := cutFusedLabel(words[i]); fused || credentialWords[singular(words[i])] || identifierWords[words[i]] {
			return words[:i+1]
		}
	}
	return words
}

func singular(word string) string {
	if s := strings.TrimSuffix(word, "s"); credentialWords[s] {
		return s
	}
	return word
}

func cutFusedLabel(word string) (string, bool) {
	for _, e := range fusedLabelEndings {
		if prefix, ok := strings.CutSuffix(word, e); ok {
			return prefix, true
		}
	}
	return "", false
}

// labelWords splits a name into lower-case words, without trailing counters:
// "X-Api-Key", "clientSecret", "DD_API_KEY", "token1".
func labelWords(name string) []string {
	var words []string
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		for _, w := range splitCamel(part) {
			if w = strings.ToLower(w); strings.TrimRight(w, "0123456789") != "" && !identifierWords[w] {
				w = strings.TrimRight(w, "0123456789")
			}
			words = append(words, w)
		}
	}
	return words
}
