package classify

import (
	"strings"
	"unicode"

	regexp "github.com/wasilibs/go-re2"
)

var (
	// labelBeforeValue splits the text before a value into the label words and what
	// joins them to it: an operator, brackets, an auth scheme, a short prefix
	// ("box_token=app-<value>"). Quotes and backslashes are stripped first.
	labelBeforeValue = regexp.MustCompile(
		`(?i)((?:[a-z0-9_$.-]+[ \t]+){0,7}[a-z0-9_$.-]+)[\])]*[ \t]*` +
			`(=>|:=|==?|:|,|\||>|\(|\bis\b)?[ \t(<\[{]*((?:bearer|basic|token|apikey)[ \t]+)?(?:[a-z0-9]{1,12}-)?$`)
	// namedValue is the name in a {"name": "DD_API_KEY", "value": "..."} pair.
	namedValue = regexp.MustCompile(`(?i)\b(?:name|key)\s*[:=]\s*([a-z0-9_.-]+)[\s,;-]*value$`)

	labelQuotes = strings.NewReplacer(`\n`, "\n", `\t`, " ", `\`, "", `"`, "", "'", "", "`", "")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

var (
	credentialLabelWords = wordSet(`key apikey token secret password passwd pwd passphrase login
		credential credentials creds auth authorization bearer pat`)
	// Names that run their words together: "ACRPWD", "storageaccountkey".
	fusedLabelEndings = []string{"apikey", "accesskey", "accountkey", "storagekey", "secretkey", "token", "secret", "password", "passwd", "pwd"}
	// "key" and "auth" are ordinary words, so without an operator ("the jira key ABC")
	// they need a word that makes them a credential ("jira api key ABC").
	weakLabelWords    = wordSet("key auth")
	strongQualifiers  = wordSet("api secret access private admin auth license signing service client account write read server rest personal app")
	nonSecretKeyWords = wordSet(`id ids identifier uuid cache dedup dedupe public publishable primary foreign idempotency
		partition sort object row lookup map issue project ticket hash digest checksum fingerprint sha md5 csrf etag index
		commit revision trace span session page cursor next continuation encoded count max min`)
	// Words that may follow the credential word inside one name: GITLAB_TOKEN_PROD=.
	labelSuffixWords = wordSet("prod production staging stage dev development test live value new old current default v1 v2 v3")
)

// HasCredentialLabel reports whether the text right before a value names it as a
// credential: "JIRA_API_TOKEN=", "virustotal api key ", "Authorization: Bearer ".
// A name that is an identifier or a hash ("cache_key=", "token_id:") is not one.
func HasCredentialLabel(before string) bool {
	before = strings.TrimSpace(labelQuotes.Replace(before))
	if m := namedValue.FindStringSubmatch(strings.TrimRight(before, " :=")); m != nil {
		return namesCredential([]string{m[1]}, true)
	}
	if i := strings.LastIndexAny(before, "\r\n"); i >= 0 {
		before = before[i+1:]
	}
	m := labelBeforeValue.FindStringSubmatch(before)
	if m == nil {
		return false
	}
	if m[3] != "" {
		return true
	}
	fields, operator := strings.Fields(m[1]), m[2]
	if n := len(fields); n > 1 && strings.EqualFold(fields[n-1], "is") {
		fields, operator = fields[:n-1], "is"
	}
	last := fields[len(fields)-1]
	if last == "-p" {
		return true // docker login -u <user> -p <password>
	}
	if len(fields) > 1 && strings.EqualFold(last, "string") {
		fields = fields[:len(fields)-1] // a typed declaration: apiKey string = "..."
	}
	if namesCredential(fields, operator != "") {
		return true
	}
	// "the token to test the Jira API: <value>"
	return (operator == ":" || operator == "is") && sentenceNamesCredential(fields)
}

// namesCredential reports whether the last field is a credential's name, reading
// the field before it when it is a single word ("api key").
func namesCredential(fields []string, joined bool) bool {
	name := labelWords(fields[len(fields)-1])
	for len(name) > 1 && labelSuffixWords[name[len(name)-1]] {
		name = name[:len(name)-1]
	}
	if len(name) == 0 {
		return false
	}
	last, qualifiers := name[len(name)-1], name[:len(name)-1]
	if !credentialLabelWords[last] {
		prefix, ok := cutFusedLabel(last)
		return ok && !nonSecretKeyWords[prefix]
	}
	if len(qualifiers) == 0 && len(fields) > 1 {
		qualifiers = labelWords(fields[len(fields)-2])
	}
	qualified := false
	for _, q := range qualifiers {
		if nonSecretKeyWords[q] {
			return false
		}
		qualified = qualified || strongQualifiers[q]
	}
	return joined || qualified || !weakLabelWords[last]
}

// sentenceNamesCredential reports whether a phrase before a value holds a
// credential word and nothing that makes the value an identifier.
func sentenceNamesCredential(fields []string) bool {
	found := false
	for i := len(fields) - 2; i >= 0; i-- {
		if strings.HasSuffix(fields[i], ".") {
			fields = fields[i+1:]
			break
		}
	}
	for i, f := range fields {
		for _, w := range labelWords(f) {
			if nonSecretKeyWords[w] {
				return false
			}
		}
		found = found || namesCredential(fields[:i+1], false)
	}
	return found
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
			if w = strings.ToLower(w); strings.TrimRight(w, "0123456789") != "" && !labelSuffixWords[w] {
				w = strings.TrimRight(w, "0123456789")
			}
			words = append(words, w)
		}
	}
	return words
}
