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
	// inlineEntry is an entry of a YAML map on one line: "{honeycomb: ", "{a: b, honeycomb: ".
	inlineEntry = regexp.MustCompile(`\{(?:[^{}]*,)?\s*[\w.-]+:\s+["']?$`)
	// assigned is a name set to the value with "=": `DEPLOY_REF="`.
	assigned = regexp.MustCompile(`[^:=]==?>?[\s\\"'\[({]*$`)
	// curlUser is the login slot of curl, where a key is the user or its password:
	// `-u `, `-u jo@acme.io:`, `-u jo:"`.
	curlUser = regexp.MustCompile(`\bcurl\s(?:(?:[^\n]|\\\n)*\s)?(?:-u|--user)[\s=]*["']?(?:[^\s:"']+["']?:["']?)?$`)
	// basicAuth is the password slot of an HTTP client: `auth=(user, "<key>")`, `HTTPBasicAuth(user, "<key>")`.
	basicAuth = regexp.MustCompile(`(?i)\b(?:auth\s*=\s*|\w*BasicAuth)\([^()\n,]+,\s*["']$`)
	// purpose says what a key is for: "the api key for my project: ", "the key for honeycomb is ".
	purpose = regexp.MustCompile(`(?i)\sfor (?:(?:the|this|my|our|your) )?[\w -]{1,30}(?::| is| =)\s*["']?$`)
	// earlierEntries stand between a list's name and one of its values: `"api_keys": ["env", "`, "api_keys: [vault, ".
	earlierEntries = regexp.MustCompile(`\[(?:\s*(?:"[^"\]]*"|'[^'\]]*'|[\w.-]+)\s*,)+\s*["']?$`)
	// callHead is the function that a named argument belongs to: `fastly.purge(key="`.
	callHead = regexp.MustCompile(`[\w.]+\([ \t]*([\w-]+\s*=[\s"']*)$`)
	// optional is the empty half of a type, or the accessors of a property: `key: str | None = "`, `ApiKey { get; set; } = "`.
	optional = regexp.MustCompile(`\s*\|\s*(?:None|null|undefined)\b|\s*\{\s*get;[^{}]*\}`)
	// closedMap is a finished entry of a map: `{"api_keys": {"grafana": {"on": true}, "honeycomb": "`.
	closedMap = regexp.MustCompile(`\{[^{}]*\}`)
	// inPath is a value that ends a path: "GET /api/keys/".
	inPath = regexp.MustCompile(`\w/$`)
	// pinned is a path right before the version it is pinned to: "uses: docker/login-action@".
	pinned = regexp.MustCompile(`(?:^|[\s"'=])[\w.-]+/[\w./-]+[:@]$`)
	// tagged is the name right before an image's tag: "docker build -t auth:", "Successfully tagged auth:".
	tagged = regexp.MustCompile(`(?:\s-t|--tag|\btagged)[\s=]+["']?[\w./-]+:$`)
	// cacheEntry is a key that names a cache entry: "cache miss, key=", "Cache not found for input keys: linux-".
	cacheEntry = regexp.MustCompile(`(?i)\bcached?\b[\w ]{0,30}[ ,:]+keys?[\s"'=:]*(?:[\w.]+-)*$`)
	apiKey     = regexp.MustCompile(`(?i)\b(?:api|access|secret)[ _-]?key[\s"'=:]*$`)
	// reference ends at a commit or a user, not at a value: "token expired for ", "auth fix landed in ".
	reference = regexp.MustCompile(`(?i)\s(?:in|for|from|by|after|user|uid|client|team)\s+\[?$`)
	// inBrackets is the word before a bracket: "fix token refresh (".
	inBrackets = regexp.MustCompile(`([\w-]+)\s+\($`)
	// cacheStep and bareKey find the key of a CI cache: "- restore_cache:\n    key: ".
	cacheStep = regexp.MustCompile(`(?i)(?:actions/cache|(?:restore|save)_cache)[^\n]*\n(?:[^\n]*\n){0,6}[^\n]*$`)
	bareKey   = regexp.MustCompile(`(?i)(?:^|\n)\s*(?:keys?|restore-keys):[^\n]*(?:\n\s*-[^\n]*)*$`)
	// mapEntry is one entry of a collection, named on the same line: `API_KEYS["honeycomb"] = "`,
	// "config.apiKeys.honeycomb = ".
	mapEntry = regexp.MustCompile(`(?i)(?:key|token|secret|password|credential)s?(\[["'][\w.-]+["']\]|\.[\w-]+)\s*=\s*["']?$`)
	// otherField is an entry of a credential map that holds no credential: "created_by: ".
	otherField = regexp.MustCompile(`(?i)(?:^|[\s"'{,_-])(?:team|user|account|realm|issuer|iss|audience|aud|org|arn|zone|app|by)["']?\s*[:=]+[\s"']*$`)
	// authMap holds settings of a login, such as its issuer, as often as a credential.
	authMap = regexp.MustCompile(`(?i)(?:^|[\s"'_-])(?:auth|login)["']?\s*[:=]*$`)
	// loginFlag is the password of "docker login -p ".
	loginFlag = regexp.MustCompile(`\blogin\b[^;&|]*\s-p\s*["']?$`)
	// lineComment ends a line of YAML or TOML: "api_keys:  # production".
	lineComment = regexp.MustCompile(`\s#.*$`)
	// codeBlock is a line that opens a block of code, not a list: "if token:".
	codeBlock = regexp.MustCompile(`^\s*(?:if|elif|else|for|while|with|def|class|case|try|except)\b`)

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
	credentialWords = wordSet(`key apikey token secret password passwd pwd pw passphrase pass login
		credential credentials cred creds auth authorization bearer pat`)
	// Names that run their words together: "ACRPWD", "storageaccountkey".
	fusedLabelEndings = []string{"key", "token", "secret", "password", "passwd", "pwd"}
	// Words that only end like one ("SurveyMonkey").
	notFused = wordSet("monkey turkey donkey hockey jockey whiskey hotkey")
	// Names of a value that is no secret: "trace_id", "cache key", "token count".
	identifierWords = wordSet(`id ids identifier uuid guid hash hashed digest checksum fingerprint sha sha1 sha256 md5 etag
		commit revision rev ref branch build run job trace span request session page cursor index row count max min
		file image version dedup dedupe cache idempotency public publishable primary foreign partition sort object lookup
		issue ticket next continuation encoded csrf xsrf name type
		owner tenant alias prefix bucket dataset surrogate purge restore restored redis folder`)
	// Of those, the ones that make a token or a password no secret too: "next token",
	// "hashed password". Any other names what the token is for: "PURGE_TOKEN", "REDIS_PASSWORD".
	noSecretWords = wordSet(`id ids hash hashed digest checksum fingerprint etag count max min index row
		next continuation cursor page csrf xsrf encoded public publishable request dedup dedupe idempotency`)
	// Keys that are no secret: "storage key", "gpg: using EDDSA key".
	keyKinds = wordSet(`s3 storage blob record message event group lock kafka kms rsa eddsa gpg ssh host node
		query correlation natural unique duplicate composite document artifact missing`)
	// These are ordinary words too, so "the key ABC" names nothing.
	weakWords = wordSet("key auth pass")
	ages      = wordSet("new old current")
	whichKey  = wordSet("primary build")
	articles  = wordSet("the a an this that each every same whose which with")
	// Words between a name and its value: `"value": `, `--body `, `: string =`, "should be".
	linkWords = wordSet(`name type value values default body string str text plaintext secure securestring parameter literal from data
		var let const set to is be was are now should will old new current
		sensitive enabled required true false`)
	// Request headers and parameters that carry a vendor's key without saying so. OpenWeather's is "appid".
	vendorKeyHeaders = wordSet("x-honeycomb-team x-jfrog-art-api x-metabase-session appid openweather_appid openweathermap_appid")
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
	if curlUser.MatchString(before) || basicAuth.MatchString(before) {
		return true
	}
	if inPath.MatchString(before) || pinned.MatchString(before) || tagged.MatchString(before) || (cacheEntry.MatchString(before) && !apiKey.MatchString(before)) {
		return false
	}
	if reference.MatchString(before) || (bareKey.MatchString(before) && cacheStep.MatchString(before)) {
		return false
	}
	if m := inBrackets.FindStringSubmatch(before); m != nil && kindOf(m[1], "", true) != credentialName {
		return false
	}
	// "for the openweather call the api key is" holds the label itself.
	if m := purpose.FindString(before); !slices.ContainsFunc(labelWords(m), func(w string) bool { return credentialWords[singular(w)] }) {
		before = purpose.ReplaceAllString(before, ":")
	}
	before = callHead.ReplaceAllString(before, "($1")
	before = optional.ReplaceAllString(earlierEntries.ReplaceAllString(before, "["), "")
	if m := mapEntry.FindStringSubmatchIndex(before); m != nil {
		entry := before[m[2]:m[3]]
		if kindOf(strings.Trim(entry, `."'[]`), "", true) == plainName && !otherField.MatchString(" "+strings.Trim(entry, `."'[]`)+"=") {
			before = before[:m[2]] + before[m[3]:]
		}
	}
	line, above := lastLine(before)
	tokens := labelToken.FindAllString(line, -1)
	// A line that only links ("  default = ", "  - ") continues the one above it.
	for strings.TrimSpace(above) != "" && !slices.ContainsFunc(tokens, func(t string) bool { return kindOf(t, "", false) != linkName }) {
		line, above = lastLine(strings.TrimRight(above, " \t\r\n"))
		tokens = append(labelToken.FindAllString(line, -1), tokens...)
	}
	// headers.set("X-Api-Key", "…"), | API key | … |, env.API_KEY || "…", apiKeys := []string{"…"}
	for n := len(tokens); n > 0 && (tokens[n-1] == "," || tokens[n-1] == "|" || tokens[n-1] == "{"); n-- {
		tokens = tokens[:n-1]
	}
	joined := strings.TrimRight(before, " \t") == "" || strings.ContainsAny(lastRune(before), "=:(,>[|\n→–—\"'")
	// A name set directly to the value speaks for it; earlier ones do not.
	named := quotedKey.MatchString(before) || assigned.MatchString(before) || inlineEntry.MatchString(before)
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
			return loginFlag.MatchString(line)
		}
		if joined && vendorKeyHeaders[strings.ToLower(token)] {
			return true
		}
		if joined && i == len(tokens)-1 && (strings.EqualFold(token, "name") || strings.EqualFold(token, "type")) {
			return false // `"token": "***", "name": "`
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
			joined = joined || token == "is" // "the key is "
		default:
			if distance++; named && !linked {
				return headedAsCredential(line, above)
			}
			if distance > maxLabelDistance {
				return false
			}
		}
	}
	return headedAsCredential(line, above)
}

// headedAsCredential reports whether a "name: value" entry sits in a list or a map
// that is named a credential ("api_keys:\n  honeycomb: ", `"api_keys": {"honeycomb": "`).
func headedAsCredential(line, above string) bool {
	heading, outer := listHeading(line, above)
	for closedMap.MatchString(line) {
		line = closedMap.ReplaceAllString(line, "")
	}
	if i := strings.LastIndex(line, "{"); i >= 0 && !strings.Contains(line[i:], "}") {
		heading, outer = strings.TrimSpace(line[:i]), ""
	}
	if otherField.MatchString(line) {
		return false
	}
	// The heading may be an entry of another list: "api_keys:\n  honeycomb:\n    production: ".
	if heading != "" && !authMap.MatchString(heading) && !codeBlock.MatchString(heading) && HasCredentialLabel(outer+heading) {
		return true
	}
	return titledAsCredential(above)
}

// titledAsCredential reports whether the line above an entry is a short title or comment
// that ends by naming a credential: "# Honeycomb API key", "here are the api keys".
func titledAsCredential(above string) bool {
	title, _ := lastLine(above)
	words := strings.Fields(strings.Trim(title, " \t#/*-<>!."))
	if len(words) < 2 || len(words) > 6 || codeBlock.MatchString(title) {
		return false
	}
	return kindOf(words[len(words)-1], words[len(words)-2], false) == credentialName
}

// listHeading is the line that a "name: value" line is listed under: the nearest one
// above it with less indentation, or as much, that ends in ":" ("api_keys:\n  grafana: …\n
// honeycomb: ") or opens a map ("api_keys = {"), or a "[section]". outer is the text above it.
func listHeading(line, above string) (heading, outer string) {
	lines := strings.Split(above, "\n")
	flat := true           // no line in between is indented deeper, so an equal indent can still be the heading
	closed, below := 0, "" // maps that end between lines[i] and the line
	for i := len(lines) - 1; i >= 0; i-- {
		// A comment on a line of its own says nothing of where the list ends.
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "#") {
			continue
		}
		closed += strings.Count(below, "}") - strings.Count(below, "{")
		below = lines[i]
		uncommented := strings.TrimRight(lineComment.ReplaceAllString(lines[i], ""), " \t\r")
		l := strings.TrimRight(uncommented, " \t{[(")
		// "var apiKeys = map[string]string{", "'api_keys' => array(".
		if at := strings.Index(l, "="); at > 0 && l != uncommented && !strings.HasSuffix(l, "=") {
			l = strings.TrimRight(l[:at], ": \t") + " ="
		}
		if section, ok := strings.CutSuffix(strings.TrimSpace(l), "]"); ok && strings.HasPrefix(section, "[") {
			return strings.ReplaceAll(section[1:], ".", " ") + ":", "" // "[api_keys.honeycomb]"
		}
		isMap := l != uncommented
		opens := strings.HasSuffix(l, ":") || (strings.HasSuffix(l, "=") && isMap)
		if l != "" && (indentOf(l) < indentOf(line) || (opens && (!isMap || closed <= 0) && flat && indentOf(l) == indentOf(line))) {
			if opens && (!isMap || closed <= 0) {
				return l, strings.Join(lines[:i], "\n") + "\n"
			}
			return "", ""
		}
		flat = flat && (l == "" || indentOf(l) <= indentOf(line))
	}
	return "", ""
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t-")) }

// NameAndHeading is the line right before a value, and the line it is listed under.
func NameAndHeading(before string) string {
	line, above := lastLine(before)
	heading, _ := listHeading(line, above)
	if heading == "" {
		// The call that a named argument belongs to: "pusher.Pusher(\n  secret=".
		lines := strings.Split(above, "\n")
		for i := len(lines) - 1; i >= 0 && heading == ""; i-- {
			if strings.TrimSpace(lines[i]) != "" && indentOf(lines[i]) < indentOf(line) {
				heading = lines[i]
			}
		}
	}
	return line + "\n" + heading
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
	// The annotation that restarts a pod: "checksum/secret: ".
	if strings.HasPrefix(token, "checksum/") {
		return identifierName
	}
	if strings.HasPrefix(token, "--") {
		joined, previous = true, "" // "honeycomb run --key "
	}
	// "process.env.API_KEY" is named by its last part.
	words := labelWords(token[strings.LastIndexAny(token, "./")+1:])
	if len(words) == 0 {
		return linkName
	}
	if !slices.ContainsFunc(words, func(w string) bool { return !linkWords[w] }) {
		return linkName
	}
	words = cutSuffix(words)
	last := singular(words[len(words)-1])
	if !credentialWords[last] {
		if prefix, ok := cutFusedLabel(last); ok && !identifierWords[prefix] && !keyKinds[prefix] {
			return credentialName
		}
		// "primary" alone is an entry of a map of keys, not the name of an id.
		if identifierWords[last] && last != "primary" {
			return identifierName
		}
		return plainName
	}
	qualifier := ""
	if len(words) > 1 {
		qualifier = words[len(words)-2]
	} else if p := labelWords(previous); len(p) > 0 && (!linkWords[p[len(p)-1]] || ages[p[len(p)-1]]) &&
		(p[len(p)-1] != "public" || last == "key") { // "public $token = " is no public token
		qualifier = p[len(p)-1]
	}
	if last == "key" && keyKinds[qualifier] {
		return identifierName
	}
	if identifierWords[qualifier] && (last == "key" || noSecretWords[qualifier]) {
		return identifierName
	}
	if weakWords[last] && !joined && (qualifier == "" || articles[qualifier] || last != "key") {
		return plainName
	}
	return credentialName
}

// cutSuffix drops the words after the last telling one: "GITLAB_TOKEN_PROD" and
// "API_KEY_1" name a token and a key.
func cutSuffix(words []string) []string {
	for i := len(words) - 1; i >= 0; i-- {
		// "API_KEY_PRIMARY" and "API_KEY_BUILD" are keys, unlike "PRIMARY_KEY" and "KEY_ID".
		if i > 0 && whichKey[words[i]] && credentialWords[singular(words[i-1])] {
			continue
		}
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
		if notFused[word] {
			break
		}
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
			if w = strings.ToLower(w); strings.TrimRight(w, "0123456789") != "" && !identifierWords[w] && !keyKinds[w] {
				w = strings.TrimRight(w, "0123456789")
			}
			words = append(words, w)
		}
	}
	return words
}
