package classify

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"

	regexp "github.com/wasilibs/go-re2"
)

type Recognizer struct {
	Name string
	pat  *regexp.Regexp
}

func (r Recognizer) Match(v string) bool { return r.pat.MatchString(v) }

var maskPatternStrings = []string{
	`^[\*x•]+$`,
	`^[A-Za-z]{1,4}-?x{8,}$`,
	`^.{0,4}(x{8,}|\*{8,}|0{8,}|\.{8,})$`,
}

var envRefPatternStrings = []string{
	`^\$\{.*\}$`,
	`^\$[A-Za-z_][A-Za-z0-9_]*$`,
	`^\$\(.*\)$`,
	`^\{\{.*\}\}$`,
	`^<.*>$`,
}

const fileExtGroup = `py|js|ts|jsx|tsx|mjs|cjs|go|rs|rb|java|kt|kts|c|h|hpp|hh|cc|cpp|cxx|cs|php|sh|bash|zsh|ps1|json|yaml|yml|toml|ini|cfg|conf|xml|html|htm|css|scss|sass|less|md|mdx|rst|txt|sql|graphql|proto|tf|tfvars|lock|mod|sum|gradle|swift|scala|clj|cljs|ex|exs|erl|vue|svelte|env|properties|csv|tsv|log|pdf|doc|docx|xls|xlsx|ppt|pptx|odt|ods|odp|rtf|png|jpg|jpeg|gif|bmp|svg|webp|ico|tiff|heic|mp3|mp4|mov|avi|mkv|wav|flac|ogg|webm|zip|tar|gz|tgz|bz2|xz|7z|rar|jar|war|dll|so|dylib|exe|pkg|dmg|iso|woff|woff2|ttf|otf|eot|bin|dat|bak`

var (
	uuidPat        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{1,12})?$`)
	uuidSuffixPat  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:[/_:.-][A-Za-z0-9._~%@-]{1,12})+$`)
	ulidPat        = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
	modelIDPat     = regexp.MustCompile(`^[a-z]{2,}(?:[.-][a-z0-9]{1,8})*[.-](?:20\d{2}-\d{2}-\d{2}|20\d{6})$`)
	hexLiteralPat  = regexp.MustCompile(`^0[xX][0-9a-fA-F]{8,}$`)
	bech32Pat      = regexp.MustCompile(`^(?:bc1|tb1|bcrt1|ltc1|tltc1)[ac-hj-np-z02-9]{20,87}$`)
	traceparentPat = regexp.MustCompile(`^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	hexHashPat     = regexp.MustCompile(`^[0-9a-fA-F]{24}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$`)
	hex32Pat       = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	uuidishPat     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{0,12}$`)
	decimalPat     = regexp.MustCompile(`^[0-9][0-9.\-]*$`)
	hostPathPat    = regexp.MustCompile(`^[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(/.*)?$`)
	urlPathPat     = regexp.MustCompile(`^/[A-Za-z0-9._~%-]+(/[A-Za-z0-9._~%-]+)*/?$`)
	relPathPat     = regexp.MustCompile(`^(?:[A-Za-z0-9._~%@-]+/)+[A-Za-z0-9._~%@-]*\.(?:` + fileExtGroup + `)$|^(?:[a-z0-9._-]+/){2,}$`)
	npmScopedPat   = regexp.MustCompile(`^@[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*$`)
	urlishPat      = regexp.MustCompile(`^//|://`)
	orgIDPat       = regexp.MustCompile(`^org-[A-Za-z0-9]+$`)
	datetimePat    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$`)
	datePrefixPat  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}(?::\d{2}){0,2})?$`)
	schemePat      = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.\-]*://`)
	maskPat        = regexp.MustCompile(strings.Join(maskPatternStrings, "|"))
	stripeObjPat   = regexp.MustCompile(`^(?:du|dp|pi|ch|in|re|txn|cus|sub|evt|po|tr|seti|price|prod|card|ba|src|tok|il|inv|cs|qt|cn|cr|or|py|ipi|rcpt|acct|we|pm|si)_[A-Za-z0-9]{12,}$`)
	svixEpPat      = regexp.MustCompile(`^ep_[A-Za-z0-9]{27}$`)
	secretCharPat  = regexp.MustCompile(`^[A-Za-z0-9._\-+/=~@]+$`)
	codeDelimPat   = regexp.MustCompile("[\\s\\\\(){}<>,\"'" + "`" + "]")
	// The optional trailing ":" or "-" is the grep -A/-B line prefix
	// ("<file>:" on a match line, "<file>-" on a context line), which the
	// whitespace tokenizer leaves glued to the filename.
	filenamePat         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.(?:` + fileExtGroup + `)[:-]?$`)
	lowerPathPat        = regexp.MustCompile(`^(?:[a-z0-9._~@-]+/){2,}[a-z0-9._~@-]*$`)
	oktaIDPat           = regexp.MustCompile(`^(?:0[0o][a-z]|aus|fwf)[a-zA-Z0-9]{17}$`)
	aiObjectIDPat       = regexp.MustCompile(`^(?:chatcmpl|cmpl|asst|assistant|thread|run|step|msg|message|toolu|call|resp|file|ftjob|batch|vs|proj)[-_][A-Za-z0-9]{6,}$`)
	anthropicIDPat      = regexp.MustCompile(`^(?:toolu|msg)_(?:bdrk|vrtx)_[A-Za-z0-9]{6,}$`)
	prefixedUUIDPat     = regexp.MustCompile(`^(?:pj|pt|proj|req|run|job|task|ws)[-_][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{1,12}$`)
	snakeIdentPat       = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$`)
	connParamKeyPat     = regexp.MustCompile(`(?i)[;?&:]\s*([a-z][a-z0-9_.\-]*)\s*=`)
	credentialFormatPat = regexp.MustCompile(credentialArms(false))
	credentialPrefixPat = regexp.MustCompile(credentialArms(true))
	// What a driver option actually holds: a flag, a count, or a named mode.
	flagValuePat = regexp.MustCompile(`^(?i:true|false|null)$`)
	// jdbc:<driver>:<host>[:port][/db]. The host segment must look like a host, so
	// a driver-specific payload cannot pass as a location.
	jdbcDriverHostPat = regexp.MustCompile(`(?i)^jdbc:[a-z0-9]{2,20}:[a-z0-9._-]+(:\d{1,5})?([/?][^\s]*)?$`)
	dottedIdentPat    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)

	emailPat        = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	modelAtVerPat   = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[.\-][a-z0-9]+)*@20\d{6}$`)
	pkgVersionPat   = regexp.MustCompile(`^@?[a-z0-9][a-z0-9._\-]*@\d+\.\d+\.\d+(?:[.\-+][A-Za-z0-9.]+)?$`)
	cliDateFlagPat  = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9\-]*=\d{4}-\d{2}-\d{2}$`)
	pkLangfusePat   = regexp.MustCompile(`^pk-lf-[A-Za-z0-9\-]{8,}$`)
	cuidPat         = regexp.MustCompile(`^c[a-z0-9]{24}$`)
	affixedUUIDPat  = regexp.MustCompile(`^[A-Za-z0-9]{1,4}[-_][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	orgDigestPat    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z]*[.\-]+(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
	uuidFragmentPat = regexp.MustCompile(`^-?[0-9a-fA-F]{2,8}(?:-[0-9a-fA-F]{1,12}){1,4}-?$`)

	// 2026-09-15 log batch.
	// Google Analytics client-id cookie value: GA1.<n>.<random>.<unix ts>.
	gaClientIDPat = regexp.MustCompile(`^GA1\.\d\.\d{6,}\.\d{6,}$`)
	// Twilio resource SIDs: two-letter type prefix + 32 lowercase hex. Only the
	// non-credential resource types are listed. AC (account) and SK (API key)
	// are deliberately absent: each pairs with a secret and the paired Twilio
	// detectors need them visible.
	twilioResourceSIDPat = regexp.MustCompile(`^(?:AP|MG|PN|CA|SM|MM|CH|IS|WS)[0-9a-f]{32}$`)
	// gpg import/list output labels every key id and fingerprint with
	// "gpg: key <hex>:"; the word "key" there is the log format, not a
	// credential assignment.
	gpgKeyLabelPat = regexp.MustCompile(`(?i)gpg:\s+key\s+$`)
)

var genericStructuralRecognizers = []Recognizer{
	{"uuid", uuidPat},
	{"date", datePrefixPat},
	{"decimal", decimalPat},
	{"host_path", hostPathPat},
	{"url_path", urlPathPat},
	{"rel_path", relPathPat},
	{"npm_pkg", npmScopedPat},
	{"urlish", urlishPat},
	{"org_id", orgIDPat},
	{"scheme", schemePat},
	{"mask", maskPat},
}

var entropyExclusionRecognizers = []Recognizer{
	{"uuid", uuidPat},
	{"uuid_suffix", uuidSuffixPat},
	{"ulid", ulidPat},
	{"model_id", modelIDPat},
	{"hex_literal", hexLiteralPat},
	{"bech32_address", bech32Pat},
	{"traceparent", traceparentPat},
	{"hex_hash", hexHashPat},
	{"decimal", decimalPat},
	{"host_path", hostPathPat},
	{"url_path", urlPathPat},
	{"rel_path", relPathPat},
	{"npm_pkg", npmScopedPat},
	{"urlish", urlishPat},
	{"org_id", orgIDPat},
	{"datetime", datetimePat},
	{"scheme", schemePat},
	{"mask", maskPat},
	{"filename", filenamePat},
	{"lower_path", lowerPathPat},
	{"okta_id", oktaIDPat},
	{"ai_object_id", aiObjectIDPat},
	{"anthropic_provider_id", anthropicIDPat},
	{"prefixed_uuid", prefixedUUIDPat},
	{"email", emailPat},
	{"model_id_at_version", modelAtVerPat},
	{"pkg_version", pkgVersionPat},
	{"cli_date_flag", cliDateFlagPat},
	{"langfuse_public_key", pkLangfusePat},
	{"ga_client_id", gaClientIDPat},
	{"twilio_resource_sid", twilioResourceSIDPat},
}

func MaskPatterns() []string { return copyOf(maskPatternStrings) }

func EnvRefPatterns() []string { return copyOf(envRefPatternStrings) }

func EntropyExclusionRecognizers() []Recognizer {
	out := make([]Recognizer, len(entropyExclusionRecognizers))
	copy(out, entropyExclusionRecognizers)
	return out
}

func IsExcludedEntropyValue(v string) bool {
	return isExcludedEntropyValue(v, false)
}

// IsExcludedEntropyValueInContext is IsExcludedEntropyValue with one guard:
// when credentialAssigned is true (the value is the RHS of an api_key/secret/
// token/... assignment), a value that is excluded ONLY because it is filename-
// shaped is NOT excluded. A real high-entropy secret can coincidentally end in
// a known extension plus a grep separator (e.g. "<secret>.md-"), and the
// value-only filename shape must never silently drop a credential-assigned
// secret before proximity analysis. All other exclusions (paths, uuids, etc.)
// still apply: the carve-out is the filename rule alone.
func IsExcludedEntropyValueInContext(v string, credentialAssigned bool) bool {
	return isExcludedEntropyValue(v, credentialAssigned)
}

func isExcludedEntropyValue(v string, credentialAssigned bool) bool {
	for _, r := range entropyExclusionRecognizers {
		if r.Match(v) {
			if credentialAssigned && r.Name == "filename" {
				continue
			}
			return true
		}
	}
	if IsSnakeCaseIdentifier(v) || IsWordyIdentifier(v) || strings.Contains(v, "..") {
		return true
	}
	return IsCompositeIdentifier(v) || IsDatetimePrefixedID(v) || IsJWTComponent(v) || IsPaddedHexDigest(v) || IsBase64EncodedText(v)
}

func IsCompositeIdentifier(v string) bool {
	segs := strings.FieldsFunc(v, isIdentDelimiter)
	if len(segs) < 3 {
		return false
	}
	hasWord, hasStructural := false, false
	for _, s := range segs {
		switch {
		case isWordSegment(s):
			hasWord = true
		case isAllDigits(s), isShortStructuralSegment(s), isHexSegment(s):
			hasStructural = true
		default:
			return false
		}
	}
	return hasWord && hasStructural
}

func isIdentDelimiter(r rune) bool {
	switch r {
	case '-', '_', '/', '.', ':', '+':
		return true
	}
	return false
}

func isWordSegment(s string) bool {
	if len(s) < 3 {
		return false
	}
	var letters, vowels, digits, run, maxRun int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' ||
			c == 'A' || c == 'E' || c == 'I' || c == 'O' || c == 'U':
			letters++
			vowels++
			run = 0
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letters++
			run++
			if run > maxRun {
				maxRun = run
			}
		case c >= '0' && c <= '9':
			digits++
			run = 0
		default:
			run = 0
		}
	}
	if letters < 4 || vowels == 0 || maxRun > 4 {
		return false
	}
	if vowels*4 < letters {
		return false
	}
	return digits*2 <= letters
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isShortStructuralSegment(s string) bool {
	if len(s) == 0 || len(s) > 6 {
		return false
	}
	var upper, lower, digit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return !upper || !lower || !digit
}

func isHexSegment(s string) bool {
	if len(s) == 0 || len(s) > 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

var datetimeIDAnchorPat = regexp.MustCompile(`^\d{4}-(?:0\d|1[0-2])-(?:[0-2]\d|3[01])(?:[T ]|[-_/]|$)`)

func isDatetimeIshSegment(s string) bool {
	if s == "" {
		return false
	}
	onlyDigitsAndISO, hasDigit := true, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == 'T' || c == 'Z':
		default:
			onlyDigitsAndISO = false
		}
	}
	if onlyDigitsAndISO && hasDigit {
		return true
	}
	return isHexSegment(s) || isShortStructuralSegment(s)
}

func IsDatetimePrefixedID(v string) bool {
	if !datetimeIDAnchorPat.MatchString(v) {
		return false
	}
	segs := strings.FieldsFunc(v, isIdentDelimiter)
	if len(segs) < 3 {
		return false
	}
	for _, s := range segs {
		if !isDatetimeIshSegment(s) {
			return false
		}
	}
	return true
}

func IsJWTComponent(v string) bool {
	if !strings.HasPrefix(v, "eyJ") {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return false
	}
	return len(decoded) > 0 && decoded[0] == '{' && json.Valid(decoded) &&
		!hasLongToken(decoded) && !jsonHasCredentialValue(decoded)
}

var jsonCredentialFieldPat = regexp.MustCompile(`(?i)"(?:api[_-]?key|apikey|secret|token|password|passwd|passphrase|credential|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|bearer)"\s*:\s*"([^"]{8,})"`)

func jsonHasCredentialValue(b []byte) bool {
	for _, m := range jsonCredentialFieldPat.FindAllSubmatch(b, -1) {
		v := m[1]
		var letter, digit bool
		for _, c := range v {
			switch {
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				letter = true
			case c >= '0' && c <= '9':
				digit = true
			}
		}
		if (letter && digit) || len(v) >= 16 {
			return true
		}
	}
	return false
}

func IsBase64EncodedText(v string) bool {
	if len(v) < 16 {
		return false
	}
	decoded := decodeBase64Best(v)
	if len(decoded) == 0 {
		return false
	}
	if decoded[0] != '{' && decoded[0] != '[' {
		return false
	}
	return json.Valid(decoded) && !hasLongToken(decoded) && !jsonHasCredentialValue(decoded)
}

func hasLongToken(b []byte) bool {
	run := 0
	for _, c := range b {
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '_' || c == '=':
			run++
			if run >= 20 {
				return true
			}
		default:
			run = 0
		}
	}
	return false
}

func decodeBase64Best(v string) []byte {
	for _, enc := range []*base64.Encoding{
		base64.RawStdEncoding, base64.StdEncoding,
		base64.RawURLEncoding, base64.URLEncoding,
	} {
		if d, err := enc.DecodeString(v); err == nil {
			return d
		}
	}
	return nil
}

func IsPaddedHexDigest(v string) bool {
	trimmed := strings.TrimRight(v, "=")
	if trimmed == v {
		return false
	}
	return hexHashPat.MatchString(trimmed)
}

var hexDigestLabelPat = regexp.MustCompile(`(?i)(md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3-?224|sha3-?256|sha3-?384|sha3-?512|sha3|blake2b|blake2s|blake3|ripemd-?160)[:=-] ?$`)

var digestHexLen = map[string]int{
	"md5": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128,
	"sha3224": 56, "sha3256": 64, "sha3384": 96, "sha3512": 128,
	"blake2b": 128, "blake2s": 64, "blake3": 64, "ripemd160": 40,
}

// revisionSlotPat is where a repository URL or pin holds a commit: a path
// segment such as /blob/ or /-/tree/, or the revision after repo.git@.
var revisionSlotPat = regexp.MustCompile(`(?i)(?:/(?:blob|tree|commit|commits|raw|blame|compare|archive)/|\.git@|\b(?:(?:head|base|commit|merge)[_-]?)?sha\s*[:=]\s*|\bcommit\s*[:=]\s*)$`)

func IsHexDigestInContext(value, before string) bool {
	if len(value) < 16 || !isAllHex(value) {
		return false
	}
	// A git commit (sha1 or sha256) in a repository URL is a revision, not a key.
	if (len(value) == 40 || len(value) == 64) && revisionSlotPat.MatchString(before) {
		return true
	}
	m := hexDigestLabelPat.FindStringSubmatch(before)
	if m == nil {
		return false
	}
	algo := strings.ReplaceAll(strings.ToLower(m[1]), "-", "")
	want, known := digestHexLen[algo]
	if !known {
		return true
	}
	return len(value) == want
}

var hexIDLabelPat = regexp.MustCompile(`(?i)(?:span[_-]?id|trace(?:parent|state)?|trace[_-]?id|parent[_-]?id|segment[_-]?id|correlation[_-]?id|event[_-]?id|session[_-]?id|request[_-]?id|x-?ray|x-amzn-trace(?:[_-]?id)?|build ?hash|content[_-]?hash|debug[_-]?id)[\s=:@/-]*$|(?i)(?:self|root)\s*=\s*$`)

// The last alternative is a bare quoted JSON key "id" (or 'id'): an object's own
// identifier slot. Unquoted `id =` is not matched, and neither is any *_id key
// outside the listed prefixes (client_id pairs with a secret).
var benignIDContextPat = regexp.MustCompile("(?i)(?:parent|file|folder|document|object|resource|artifact|message|thread|node|commit|request|record|entity|upload|blob|trace|span|correlation|segment|event|debug)[_-]?id[\"'`]?\\s*[:=]\\s*[\"'`]?\\s*$|/(?:files|folders|documents|drive|d|uploads|objects|blobs|records)/[\\s\"'`+]*$|[\"']id[\"']\\s*:\\s*[\"']?\\s*$")

func IsBenignIDContext(before string) bool {
	return benignIDContextPat.MatchString(before)
}

// IsGPGKeyIDInContext reports whether value is a gpg key id (16 hex) or
// fingerprint (40 hex) sitting right after gpg's own "gpg: key " log label.
// This is checked separately from the other context rules because that label
// contains the word "key", which the credential-context veto would otherwise
// treat as evidence of a credential.
func IsGPGKeyIDInContext(value, before string) bool {
	if (len(value) != 16 && len(value) != 40) || !isAllHex(value) {
		return false
	}
	return gpgKeyLabelPat.MatchString(before)
}

// Labels arrive glued (appsecret=, clientSecret=) as often as delimited
// (signing_key=), so only the bare "key" alternative carries \b -- that is
// the one that would otherwise match inside monkey= or turkey=.
var credentialAssignPat = regexp.MustCompile("(?i)(?:api[_-]?key|[a-z0-9]*[_-]key|\\bkey|secret|passwd|pwd|password|token|credentials?|authorization|bearer)[\"'`\\] ]*[:=]\\s*[\"'`]?\\s*$")

func IsCredentialAssignment(before string) bool {
	return credentialAssignPat.MatchString(before)
}

// credSuffixLabelPat matches a field whose delimited tail is a credential word
// (privacy_key=, lithicApiToken:, client-secret:), which "\bkeys?\b" style checks
// miss because the word is embedded. Used to keep vendor UUID findings that are
// labelled as a real key; a benign "Jira Cloud ID:" tail (ends in id) does not match.
var credSuffixLabelPat = regexp.MustCompile("(?i)[a-z0-9]+[_-](?:api[_-]?key|key|token|secret|credential|password|passwd)[\"'`\\] ]*[:=]\\s*[\"'`]?\\s*$")

// keyLabelPat finds a credential word starting a word or camel part, or glued to a vendor name (tomorrowiokey), in the
// text before a value (tomorrowKey =, TOMORROW_KEYS:, maxmind license, tomorrowkey=, Secret access key),
// whatever the syntax between them, and may be followed by another camel part (tomorrowApiKeyValue, tokenValue); a word
// that merely contains one (monkey, tomorrowKeyboard, KEYBOARD) does not count. The password slot of
// curl's --user account: also counts.
var keyLabelPat = regexp.MustCompile("(?:Key|License|Token|Secret|Password|Credential|Auth)s?(?:[^a-z]|$)|(?:[a-z0-9](?:KEY|LICENSE|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)|(?:^|[^A-Za-z])(?i:key|license|token|secret|password|credential|auth)|(?i:(?:license|api|secret|access|auth|app|client|private|user|tomorrow|maxmind|geoip)(?:io|api|license)?(?:key|token|license|secret|password)))(?i:s)?(?:[^A-Za-z]|$)|(?:(?:^|[^A-Za-z])(?:key|license|token|secret|password|credential|auth)|(?:license|api|secret|access|auth|app|client|private|user|tomorrow|maxmind|geoip)(?:io|api|license)?(?:key|token|license|secret|password))s?[A-Z]|(?:^|\\s)(?:-[A-Za-z]*u|-?-?user)[\\s=]*['\"]?[^\\s'\":]*['\"]?:['\"]?$")

func IsCredentialSuffixLabel(before string) bool {
	return credSuffixLabelPat.MatchString(before)
}

func IsKeyLabel(before string) bool {
	return keyLabelPat.MatchString(lineJoiner.Replace(before))
}

// lineJoiner reads a shell line continuation (backslash, newline) as the space it stands for.
var lineJoiner = strings.NewReplacer("\\\r\n", " ", "\\\n", " ")

// loginAssignmentPat is code that only assigns a URL to a name: KEY = "<url>", const KEY = '<url>', "key": "<url>", KEY=<url>;.
var loginAssignmentPat = regexp.MustCompile(`^\s*(?:(?:export|const|let|var)\s+)?` + quotedOrBare(`([A-Za-z_](?:[\w.-]*\w)?)`) +
	`\s*(?::=|[:=])\s*` + quotedOrBare(`([A-Za-z][\w+.:-]*://[^\s"'\\]+)`) + `\s*;?\s*$`)

// quotedOrBare matches group in matching quotes (escaped, double or single) or bare, as four alternative groups.
func quotedOrBare(group string) string {
	return `(?:\\"` + group + `\\"|"` + group + `"|'` + group + `'|` + group + `)`
}

// LoginAssignment returns the name and URL that text only assigns.
func LoginAssignment(text string) (name, url string, ok bool) {
	m := loginAssignmentPat.FindStringSubmatch(text)
	if m == nil {
		return "", "", false
	}
	return strings.Join(m[1:5], ""), strings.Join(m[5:9], ""), true
}

// hostValuePat finds the hosts a key, keyword argument or flag names (DB_HOST=, dbHost:, PGHOSTADDR=, DB_ADDRESS=, HOST_NAME=,
// MONGO_HOSTS=, BOOTSTRAP_SERVERS=, server_name=, DB_IP=, endpoint:, env["PGHOST"] =, putenv("PGHOST", …), name: PGHOST + value: or valueFrom:, -h, -S, --host, --server, --ip), with its value on the same
// line or the next indented one, as a YAML list item, as a list ([a, b], [::1],db.acme.io), or as a template ({{ .Values.dbHost }}).
var hostValuePat = regexp.MustCompile(`(?:(?:^|[^\w.@/-])((?i)[\w.-]*(?:(?:host|server)(?:s|name|_name)?|addr(?:ess)?|endpoints?|brokers?|[_.-]ip)(?:[_.-][a-z0-9]+)?|ip)(?:\\?["']\]?[ \t]*[:=,]|\]?[ \t]*[:=]|["']?[ \t]*(?:,|\r?\n)[ \t]*value(?:From)?[ \t]*:)|(?:^|[\s"'\[,(])(?:-h|-S|--host|--server|--ip)(?:\\?["']?[ \t]*,[ \t]*|[ \t]+|=)?|(?:^|[\s"'\[,(])--(?:[\w-]*[_-])?(?:host(?:name)?|server|ip|addr(?:ess)?|endpoints?|brokers?)(?:\\?["']?[ \t]*,[ \t]*|[ \t]+|=))` +
	`[ \t]*(?:(?:\r?\n[ \t]*)+(?:-[ \t]+)?)?(?:\(\s*)?(?:\\?["']){0,3}(\{[^\r\n]*?\}+|\[(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\]])*\][^\s"'` + "`" + `\\;(){}]*|[^\s"'` + "`" + `\\;(){}\[\]]+)`)

// yamlItem marks a host value taken from a YAML block list; nextYamlItem reads that list's following items, at its indent.
var yamlItem = regexp.MustCompile(`\n([ \t]*)-[ \t]`)
var nextYamlItem = regexp.MustCompile(`^["']?(?:[ \t]*\r?\n)+([ \t]*)-[ \t]+["']?([^\s"',#]+)`)

// stripLineComments drops YAML and shell comments: a # at a line's start or after a blank, outside quotes, to its end.
func stripLineComments(text string) string {
	if !strings.Contains(text, "#") {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		var quote byte
		for j := 0; j < len(l); j++ {
			switch c := l[j]; {
			case quote != 0:
				if c == '\\' {
					j++ // an escaped character
				} else if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '#' && (j == 0 || l[j-1] == ' ' || l[j-1] == '\t'):
				lines[i], j = l[:j], len(l)
			}
		}
	}
	return strings.Join(lines, "\n")
}

// jsonEscape is a JSON \u escape of a printable ASCII character.
var jsonEscape = regexp.MustCompile(`\\u00[2-7][0-9a-fA-F]`)

// localhostLabel is a localhost: or localhost= label, dropped so the host key it introduces is read (localhost:\n  db_host: x).
var localhostLabel = regexp.MustCompile(`(?i)\b[\w.-]*localhost[ \t]*(?::(\s)|=)`)

// escapedBreaks reads a JSON-escaped line break or quote as the character it stands for.
var escapedBreaks = strings.NewReplacer(`\r\n`, "\n", `\n`, "\n", `\"`, `"`)

// dockerEnv is a Dockerfile's space-separated ENV KEY value, read as KEY=value.
var dockerEnv = regexp.MustCompile(`(?m)^([ \t]*ENV[ \t]+[\w.-]+)[ \t]+`)

// HostValues returns every host that a key, keyword argument, flag or loopback rewrite in text names. A URL's own
// localhost:port is not one.
func HostValues(text string) []string {
	text = jsonEscape.ReplaceAllStringFunc(text, func(e string) string { // {"host":"\u0064b.acme.io"}
		b, _ := strconv.ParseUint(e[2:], 16, 8)
		return string(rune(b))
	})
	text = dockerEnv.ReplaceAllString(lineJoiner.Replace(escapedBreaks.Replace(text)), "$1=")
	text = localhostLabel.ReplaceAllString(text, "$1")
	hosts := hostsIn(text) // a # may be an issue number (#97) rather than a comment, so the text is read both ways
	if stripped := stripLineComments(text); stripped != text {
		hosts = append(hosts, hostsIn(stripped)...)
	}
	return hosts
}

// hostsIn returns the hosts that host keys, YAML lists, env entries and loopback rewrites name in text.
func hostsIn(text string) []string {
	var hosts []string
	read := 0 // the end of the last YAML list read, so a list is walked once
	for _, i := range hostValuePat.FindAllStringSubmatchIndex(text, -1) {
		if i[0] < read {
			continue
		}
		m := []string{text[i[0]:i[1]], text[max(i[2], 0):max(i[3], 0)], text[i[4]:i[5]]}
		if !strings.HasSuffix(strings.ToLower(m[1]), "localhost") {
			v := m[2]
			if len(v) > 1 && v[0] == '[' && v[len(v)-1] == ']' {
				v = v[1 : len(v)-1] // a list's own brackets ([localhost, "[::1]"])
			}
			values := []string{v}
			if item := yamlItem.FindStringSubmatch(m[0]); item != nil { // the rest of a YAML block list
				for read = i[1]; ; {
					n := nextYamlItem.FindStringSubmatch(text[read:min(read+4096, len(text))])
					if n == nil || n[1] != item[1] {
						break
					}
					values, read = append(values, n[2]), read+len(n[0])
				}
			}
			for _, h := range strings.Split(strings.Join(values, ","), ",") {
				if h = strings.Trim(h, " \t\r\n\"'"); !strings.Contains(h, "]:") {
					h = strings.Trim(strings.Trim(h, "[]"), " \t\r\n\"'") // a list bracket, not [::1]:5432
				}
				if h != "" {
					hosts = append(hosts, h)
				}
			}
			if joined.MatchString(text[i[1]:min(i[1]+64, len(text))]) {
				hosts = append(hosts, m[2]+"+") // "localhost" ".acme.io" or "localhost" + suffix: a longer host
			}
		}
	}
	for _, m := range envHostName.FindAllStringSubmatch(text, -1) {
		hosts = append(hosts, m[1]) // its value may come before or after it, so the entry itself counts
	}
	for _, i := range loopbackRewrite.FindAllStringSubmatchIndex(text, -1) {
		h := text[max(i[2], 0):max(i[3], 0)] + text[max(i[4], 0):max(i[5], 0)]
		if rest := strings.TrimLeft(text[i[1]:], " \t\r\n"); rest == "" || rest[0] != ',' && rest[0] != ')' {
			h += "+" // the replacement goes on past its literal ('localhost' + x, 'localhost' if t else x)
		}
		hosts = append(hosts, h)
	}
	return hosts
}

// joined is a quoted value carried on by an adjacent literal or a +, on the same line or the next.
var joined = regexp.MustCompile(`^["']\s*(?:\+|[A-Za-z]{0,2}["'])`)

// envHostName is a Kubernetes or compose env entry naming a host or IP variable (name: PGHOSTADDR, name: DB_IP), whatever its field order.
var envHostName = regexp.MustCompile(`(?:^|\s|[{,])\\?["']?name\\?["']?[ \t]*:[ \t]*["']?([A-Z0-9_]*(?:HOST|ADDR|SERVER)[A-Z0-9_]*|(?:[A-Z0-9_]*_)?IP(?:_[A-Z0-9_]*)?)\b`)

// loopbackRewrite finds a replace call whose quoted or /regex/ pattern names a loopback address (\blocalhost\b, @localhost:5432) for
// something else: a literal, f-string or variable (.replace('localhost', host), re.sub("127.0.0.1", f"db.{r}", s),
// strings.Replace(dsn, "@localhost:5432", remote, 1)).
var loopbackRewrite = regexp.MustCompile(`(?i:replace\w*|sub)\s*\(\s*(?:[\w.]+,\s*)?(?:\w+\s*=\s*)?(?:[rRbBuU]{0,2}\\?["'][^"'\r\n]*?|/[^/\r\n]*?)(?:(?i:localhost)|127(?:\\?\.\d+){3}|::1)[^"'/\r\n]*?(?:\\?["']|/[a-z]*)\s*,\s*(?:\w+\s*=\s*)?(?:[A-Za-z]{0,2}\\?["']([^"'\\\r\n]+)\\?["']|([A-Za-z_][\w.]*))`)

// passwordHintPat finds a password label or flag (pass, passcode, pwd, DB_PW, rootpw, PSW, PIN, CREDS, masterauth, IDENTIFIED BY, mysql -p, ldapsearch -w, redis-cli -a).
var passwordHintPat = regexp.MustCompile(`(?i)pass(?:w|phrase|code|key|[ \t]*[=:]|[^a-z]*$)|pwd|identified\s+by|pw(?:[^a-z]|$)|psw|(?:^|[^a-z])(?:pin|creds?)(?:[^a-z]|$)|auth(?:[^a-z]|$)|(?:^|\s)--?[pwa](?:\s|$|['"])`)

// IsPasswordHint reports text that may introduce a password: a key label or a password label or flag.
func IsPasswordHint(before string) bool {
	before = lineJoiner.Replace(before)
	return keyLabelPat.MatchString(before) || passwordHintPat.MatchString(before)
}

var credentialContextPat = regexp.MustCompile("(?i)\\b(?:secret|api[_-]?key|apikey|password|passwd|private[_-]?key|signing|credential|access[_-]?key|auth[_-]?token|bearer|keys?)\\b")

func IsCredentialContext(before string) bool {
	return credentialContextPat.MatchString(before)
}

func IsHexIDInContext(value, before string) bool {
	if len(value) < 16 || !isAllHex(value) {
		return false
	}
	return hexIDLabelPat.MatchString(before)
}

func IsAllHex(s string) bool {
	return isAllHex(s)
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func IsWordyIdentifier(v string) bool {
	var letters, vowels, digits, run, maxRun int
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' ||
			c == 'A' || c == 'E' || c == 'I' || c == 'O' || c == 'U':
			letters++
			vowels++
			run = 0
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letters++
			run++
			if run > maxRun {
				maxRun = run
			}
		case c >= '0' && c <= '9':
			digits++
			run = 0
		default:
			run = 0
		}
	}
	if digits == 0 || letters < 18 {
		return false
	}
	if digits*4 > letters {
		return false
	}
	if maxRun > 4 {
		return false
	}
	return vowels*10 >= letters*3
}

func IsSnakeCaseIdentifier(v string) bool {
	if !snakeIdentPat.MatchString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			return true
		}
	}
	return false
}

var connBenignKeys = map[string]bool{
	"databasename": true, "applicationname": true, "encrypt": true,
	"trustservercertificate": true, "hostnameincertificate": true,
	"integratedsecurity": true, "instancename": true, "servername": true,
	"portnumber": true, "applicationintent": true, "multisubnetfailover": true,
	"logintimeout": true, "connecttimeout": true, "sockettimeout": true,
	"ssl": true, "sslmode": true, "usessl": true, "requiressl": true,
	"verifyservercertificate": true, "tlsversion": true, "tcpkeepalive": true,
	"servertimezone": true, "timezone": true, "characterencoding": true,
	"charset": true, "encoding": true, "useunicode": true,
	"autoreconnect": true, "allowpublickeyretrieval": true, "readonly": true,
	"targetservertype": true, "currentschema": true, "schema": true,
	"user": true, "username": true, "uid": true, "host": true, "port": true,
	"database": true, "db": true, "protocol": true, "driver": true,

	// Aerospike. An unknown key counts as secret-bearing, so each is listed.
	"timeout": true, "totaltimeout": true, "recordsettimeoutms": true,
	"sendkey": true, "refusescan": true, "useboolbin": true,
	"useservicesalternate": true, "authmode": true,
}

// The keys above that were not benign before. Benign-listing them widens both
// shapes, so their values are checked on both rather than only on the new one.
var connNewlyBenignKeys = map[string]bool{
	"timeout": true, "totaltimeout": true, "recordsettimeoutms": true,
	"sendkey": true, "refusescan": true, "useboolbin": true,
	"useservicesalternate": true, "authmode": true,
}

// What each option accepts, for the driver-host form. 123456 is a plausible
// count and a plausible password, so the key decides, not the shape. An option
// missing here has no checkable value and is reported.
var connOptionKinds = map[string]string{
	"timeout": "count", "totaltimeout": "count", "recordsettimeoutms": "count",
	"logintimeout": "count", "connecttimeout": "count", "sockettimeout": "count",
	"port": "port", "portnumber": "port",

	"sendkey": "flag", "refusescan": "flag", "useboolbin": "flag",
	"useservicesalternate": "flag", "encrypt": "flag", "ssl": "flag",
	"usessl": "flag", "requiressl": "flag", "tcpkeepalive": "flag",
	"readonly": "flag", "autoreconnect": "flag", "useunicode": "flag",
	"allowpublickeyretrieval": "flag", "integratedsecurity": "flag",
	"trustservercertificate": "flag", "multisubnetfailover": "flag",
	"verifyservercertificate": "flag",

	"authmode": "mode",
}

// The modes those options name, listed because no word shape separates a mode
// from a passphrase.
var connModeValues = map[string]bool{
	"internal": true, "external": true, "external_insecure": true, "pki": true,
}

// connParams splits a connection string into its key/value parameters. A
// delimiter opens a new one only when a key and "=" follow it, so DB2's
// /db:prop=val; is read while a colon inside a value (GMT+00:00) is not a
// boundary and stays part of it.
func connParams(v string) [][2]string {
	at := connParamKeyPat.FindAllStringSubmatchIndex(v, -1)
	out := make([][2]string, 0, len(at))
	for i, m := range at {
		end := len(v)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		val := strings.TrimLeft(v[m[1]:end], " \t")
		if j := strings.IndexAny(val, " \t\r\n"); j >= 0 {
			val = val[:j]
		}
		// The last value runs to the end of the string, so a closing ";" or "&"
		// would otherwise stay on it and no setting would match exactly.
		out = append(out, [2]string{v[m[2]:m[3]], strings.TrimRight(val, ";&?")})
	}
	return out
}

// Whether a rune can appear inside a vendor credential. Anything else in a value
// separates a token from what is stuck to it.
func isConnTokenChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r >= '0' && r <= '9' || r == '_' || r == '-'
}

// Vendor credential shapes. prefixSafe marks the ones whose prefix no service
// name would use, so a token with something glued to its end is still one; plain
// "sk-" is not, since sk-<twenty alphanumerics>-worker must stay a name.
var credentialFormats = []struct {
	pat        string
	prefixSafe bool
}{
	{`(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`, true}, // AWS access-key id
	{`gh[pousr]_[A-Za-z0-9]{20,}`, true},          // GitHub token
	{`github_pat_[A-Za-z0-9_]{40,}`, true},        // GitHub fine-grained
	{`sk-[A-Za-z0-9]{20,}`, false},                // OpenAI
	{`sk-(?:proj|ant|admin|svcacct)-[A-Za-z0-9_-]{40,}`, false},
	{`(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`, true}, // Stripe
	{`xox[bpaser]-[A-Za-z0-9-]{10,}`, true},               // Slack
	{`glpat-[A-Za-z0-9_-]{16,}`, true},                    // GitLab
	{`AIza[A-Za-z0-9_-]{35}`, true},                       // Google api key
	{`dop_v1_[a-f0-9]{64}`, true},                         // DigitalOcean
	{`shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}`, true},          // Shopify
}

// One list builds both patterns, so a vendor added above cannot be missed by the
// prefix one. Anchored at both ends for a whole value, at the start for a piece.
func credentialArms(prefixOnly bool) string {
	arms := make([]string, 0, len(credentialFormats))
	for _, f := range credentialFormats {
		switch {
		case !prefixOnly:
			arms = append(arms, "^"+f.pat+"$")
		case f.prefixSafe:
			arms = append(arms, "^"+f.pat)
		}
	}
	return strings.Join(arms, "|")
}

func IsNonSecretConnString(v string) bool {
	if !strings.HasPrefix(strings.ToLower(v), "jdbc:") {
		return false
	}
	// jdbc:driver:host:port/db is the form aerospike, oracle thin and h2 use.
	// Being new here, its values are held to the stricter check below.
	authority := strings.Contains(v, "://")
	if !authority && !jdbcDriverHostPat.MatchString(v) {
		return false
	}
	// Credentials ride in front of the host.
	if strings.Contains(v, "@") {
		return false
	}
	for _, kv := range connParams(v) {
		key, val := strings.ToLower(kv[0]), kv[1]
		if !connBenignKeys[key] {
			return false
		}
		// A credential shape on a benign key means the name is carrying one. The
		// format is anchored, so the pieces are checked too.
		if credentialFormatPat.MatchString(val) {
			return false
		}
		notToken := func(r rune) bool { return !isConnTokenChar(r) }
		for _, piece := range strings.FieldsFunc(val, notToken) {
			if credentialFormatPat.MatchString(piece) ||
				credentialPrefixPat.MatchString(piece) {
				return false
			}
		}
		// The driver-host form has no prior behaviour to preserve, so its values
		// must look like settings rather than merely not look like tokens. A key
		// this rule newly made benign has none either, on whichever shape.
		if (!authority || connNewlyBenignKeys[key]) && !isPlainSettingValue(key, val) {
			return false
		}
	}
	return true
}

// Whether this option's value is the kind of value the option takes.
func isPlainSettingValue(key, val string) bool {
	switch connOptionKinds[strings.ToLower(key)] {
	case "flag":
		return flagValuePat.MatchString(val)
	case "count":
		// A Java int in every driver, which is the bound; no digit length is.
		n, err := strconv.ParseInt(val, 10, 32)
		return err == nil && n >= 0
	case "port":
		n, err := strconv.Atoi(val)
		return err == nil && n >= 1 && n <= 65535
	case "mode":
		return connModeValues[strings.ToLower(val)]
	}
	return false
}

// IsFilePath matches an absolute or home-relative path whose every name is a
// word (/Users/jdoe/projects/frontend-app). Random key text fails the word test.
func IsFilePath(v string) bool {
	rest := strings.TrimPrefix(v, "~")
	if !strings.HasPrefix(rest, "/") || strings.Count(rest, "/") < 3 {
		return false
	}
	for _, w := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune("/._-", r) }) {
		if !isPronounceableSeg(w) || strings.ToLower(w[1:]) != w[1:] {
			return false
		}
	}
	return true
}

func IsCodeLike(v string) bool {
	return codeDelimPat.MatchString(v) || dottedIdentPat.MatchString(v)
}

func IsStructuralNonSecret(v string) bool {
	for _, r := range genericStructuralRecognizers {
		if r.Match(v) {
			return true
		}
	}
	return false
}

func IsStripeObjectID(s string) bool { return stripeObjPat.MatchString(s) }

func IsSvixEndpointID(s string) bool { return svixEpPat.MatchString(s) }

func IsHex32(s string) bool { return hex32Pat.MatchString(s) }

func IsUUIDish(s string) bool { return uuidishPat.MatchString(s) }

func IsSecretAlphabet(s string) bool { return secretCharPat.MatchString(s) }

func IsVetoableStructural(v string) bool {
	return cuidPat.MatchString(v) || orgDigestPat.MatchString(v) ||
		affixedUUIDPat.MatchString(v) || IsHyphenatedLabel(v)
}

func isAlnumASCII(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// IsHyphenatedLabel matches lowercase, short-segment resource labels
// (eks-use1-dev-gen-a, grc-audit-LEAA720) that carry at least one dictionary
// word. Every segment must be <=8 chars so a real key with a long random
// segment never matches, and the dictionary-word requirement keeps random
// dash-delimited tokens (Xk9-Qm2-Lr7) out.
func IsHyphenatedLabel(v string) bool {
	if len(v) < 5 || v[0] < 'a' || v[0] > 'z' {
		return false
	}
	segs := strings.Split(v, "-")
	if len(segs) < 3 {
		return false
	}
	hasWord := false
	for _, s := range segs {
		if len(s) == 0 || len(s) > 8 {
			return false
		}
		for i := 0; i < len(s); i++ {
			if !isAlnumASCII(s[i]) {
				return false
			}
		}
		if isLowerWordSeg(s) {
			hasWord = true
		}
	}
	return hasWord
}

func isLowerWordSeg(s string) bool {
	if len(s) < 3 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return isPronounceableSeg(s)
}

// IsPlaceholderURI matches basic-auth URIs whose userinfo is a well-known dummy
// credential pair (user:pass@host). It keys ONLY on the userinfo — never the host —
// so real credentials embedded on a local/example host are not suppressed.
func IsPlaceholderURI(v string) bool {
	i := strings.Index(v, "://")
	if i < 0 {
		return false
	}
	rest := v[i+3:]
	at := strings.Index(rest, "@")
	if at < 0 {
		return false
	}
	return placeholderUserinfo[strings.ToLower(rest[:at])]
}

var placeholderUserinfo = map[string]bool{
	"user:pass": true, "user:password": true, "username:password": true,
	"user:secret": true, "admin:admin": true, "admin:password": true,
	"user:pass123": true, "username:pass": true, "root:root": true,
}

// IsPlaceholderPassword matches a URL-login password that is a well-known dummy
// value, for detectors that report the password alone rather than the URI. Like
// IsPlaceholderURI it keys only on the credential, never the host.
// BasicAuthPassword returns the password of a base64 "user:password" value, or
// "" when v is not one.
func BasicAuthPassword(v string) string {
	decoded, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return ""
	}
	_, pw, _ := strings.Cut(string(decoded), ":")
	return pw
}

// IsPlaceholderBasicAuth reports whether a base64 "user:password" value holds a
// placeholder password, as example registry configs do.
func IsPlaceholderBasicAuth(v string) bool {
	pw := BasicAuthPassword(v)
	return pw != "" && IsPlaceholderPassword(pw)
}

func IsPlaceholderPassword(v string) bool {
	lower := strings.ToLower(v)
	if placeholderPasswords[lower] {
		return true
	}
	for _, m := range []string{"your_", "your-", "change-me", "change_me", "do-not-use", "do_not_use"} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	// Single-word markers count only as a whole word, so a real password that
	// happens to contain one ("Xexample9Kq2") is still reported.
	for _, w := range strings.FieldsFunc(lower, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if placeholderWords[w] {
			return true
		}
	}
	return false
}

var placeholderWords = map[string]bool{
	"example": true, "redacted": true, "placeholder": true, "dummy": true, "sample": true, "changeme": true,
	"replace": true, "yourkey": true, "yourtoken": true, "yourpassword": true, "xxxx": true,
}

// The password halves of placeholderUserinfo, plus the defaults of local brokers,
// database images and anonymous FTP, and the Oracle and ClickHouse tutorial ones.
var placeholderPasswords = map[string]bool{
	"pass": true, "password": true, "passwd": true, "secret": true, "pass123": true,
	"admin": true, "root": true, "guest": true, "changeme": true,
	"postgres": true, "mysql": true, "anonymous": true, "tiger": true, "default": true, "test": true,
}

// unusedPasswords are words people write as a login's password when it is not
// meant to work. They count only as the whole password of a URL login with a
// plain username; elsewhere a short word can be a real password.
var unusedPasswords = map[string]bool{"unused": true, "fake": true, "invalid": true}

func IsUnusedPassword(v string) bool { return unusedPasswords[strings.ToLower(v)] }

// IsPlainUsername matches a short lowercase account name (app, svc, studio,
// deploy-bot, user1) rather than a token: at most twelve characters, at most
// two digits and only at the end, and every letter run longer than four reads as a word.
func IsPlainUsername(v string) bool {
	if v == "" || len(v) > 12 {
		return false
	}
	digits := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case (c < 'a' || c > 'z') && c != '_' && c != '-' && c != '.':
			return false
		}
	}
	if digits > 2 || strings.ContainsAny(strings.TrimRight(v, "0123456789"), "0123456789") || len(v) > 8 && strings.Trim(v, "0123456789abcdef") == "" {
		return false
	}
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return r < 'a' || r > 'z' }) {
		if len(w) > 4 && !isPronounceableSeg(w) {
			return false
		}
	}
	return true
}

// IsAtlassianNoise matches only non-credential shapes for the Atlassian/JiraToken
// built-in detectors: UUIDs and UUID fragments, mongo/hex object ids, all-lowercase
// dictionary kebab keys, and dictionary camelCase identifiers. Real Atlassian tokens
// (base64url, mixed case + digits, may contain '-'/'_') do not match any of these,
// so they are never suppressed.
func IsAtlassianNoise(v string) bool {
	if uuidFragmentPat.MatchString(v) {
		return true
	}
	if len(v) >= 20 && isAllHex(v) {
		return true
	}
	return isKebabDictionary(v) || isWordConcatToken(v)
}

// IsWordConcat reports a camelCase identifier made of dictionary-like words.
func IsWordConcat(v string) bool { return isWordConcatToken(v) }

// IsIdentifierName is a stricter IsWordConcat for detectors whose keys can be
// letters only: every camel segment must read as a word, with at most one of
// two letters. About 3 in 100,000 random 16-character keys pass; IsWordConcat
// passes about 2 in 100.
func IsIdentifierName(v string) bool {
	if !isWordConcatToken(v) {
		return false
	}
	short := 0
	for _, s := range splitCamel(v) {
		if !isPronounceableSeg(s) || strings.ToLower(s[1:]) != s[1:] {
			return false
		}
		run := 0
		for i := 0; i < len(s); i++ {
			if strings.IndexByte("aeiouy", s[i]|0x20) >= 0 {
				run = 0
			} else if run++; run > 3 {
				return false
			}
		}
		if len(s) < 3 {
			short++
		}
	}
	return short <= 1
}

func isKebabDictionary(v string) bool {
	if !strings.Contains(v, "-") {
		return false
	}
	segs := strings.Split(v, "-")
	if len(segs) < 2 {
		return false
	}
	for _, s := range segs {
		if !isLowerWordSeg(s) {
			return false
		}
	}
	return true
}

func isWordConcatToken(v string) bool {
	if len(v) < 8 {
		return false
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		default:
			return false
		}
	}
	if !hasLower || !hasUpper {
		return false
	}
	segs := splitCamel(v)
	if len(segs) < 3 {
		return false
	}
	good := 0
	for _, s := range segs {
		if isPronounceableSeg(s) {
			good++
		}
	}
	return good*5 >= len(segs)*3
}

func splitCamel(v string) []string {
	var segs []string
	start := 0
	for i := 1; i < len(v); i++ {
		prev, cur := v[i-1], v[i]
		if prev >= 'a' && prev <= 'z' && cur >= 'A' && cur <= 'Z' {
			segs = append(segs, v[start:i])
			start = i
		}
	}
	return append(segs, v[start:])
}

func isPronounceableSeg(s string) bool {
	if len(s) < 2 {
		return false
	}
	run := 0
	vowel := false
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if c < 'a' || c > 'z' {
			return false
		}
		switch c {
		case 'a', 'e', 'i', 'o', 'u', 'y':
			vowel = true
			run = 0
		default:
			run++
			if run > 4 {
				return false
			}
		}
	}
	return vowel
}
