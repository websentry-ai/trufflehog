package customdetectors

import (
	"slices"
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors/tokenizer"
)

const dealBreakerWindow = 2

var nonSecretLabelRoots = wordSet("cache primary idempotency public csrf")

var dealBreakerRoots = wordSet(`
		id identifier uid uuid guid
		hash digest checksum fingerprint thumbprint etag
		commit revision trace span correlation
		name alias label type length size count version format index expiry
		url uri endpoint path file slug permalink ref
		public publishable csrf
		primary foreign bucket schema sequence partition cache idempotency`)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

func hasRoot(word string, roots map[string]bool) bool {
	for _, suffix := range []string{"", "s", "es", "d", "ed", "ing"} {
		if root, ok := strings.CutSuffix(word, suffix); ok && roots[root] {
			return true
		}
	}
	return false
}

func hasDealBreakerNear(tokens []tokenizer.Token, trigger, value int) bool {
	lo, hi := trigger, trigger
	for lo > max(trigger-dealBreakerWindow, 0) && !isConjunction(tokens[lo-1]) {
		lo--
	}
	for hi < min(trigger+dealBreakerWindow, len(tokens)-1) && !isConjunction(tokens[hi+1]) {
		hi++
	}
	var words []string
	for j := lo; j <= hi; j++ {
		if j == value && !tokens[j].KeywordFromIdent {
			continue
		}
		words = append(words, splitIdentifier(tokens[j].Raw)...)
	}
	for i, w := range words {
		sessionID := i > 0 && words[i-1] == "session" && strings.TrimSuffix(w, "s") == "id"
		if !sessionID && hasRoot(w, dealBreakerRoots) {
			return true
		}
	}
	return false
}

func isConjunction(token tokenizer.Token) bool {
	return token.Keyword == "and" || token.Keyword == "or"
}

func isLabelledCredential(tokens []tokenizer.Token, idx int) bool {
	label := tokens[max(idx-1, 0)]
	if tokens[idx].KeywordFromIdent {
		label = tokens[idx]
	}
	return !strings.Contains(label.Raw, "(") && isDirectlyAssigned(tokens, idx)
}

func isDirectlyAssigned(tokens []tokenizer.Token, idx int) bool {
	if tokens[idx].KeywordFromIdent {
		return endsInCredentialWord(tokens[idx].Raw) && !isNonSecretLabel(splitIdentifier(tokens[idx].Raw))
	}
	for j := idx - 1; j >= 0 && j >= idx-2; j-- {
		label := splitIdentifier(tokens[j].Raw)
		if len(label) == 0 {
			continue
		}
		if len(label) == 1 && j > 0 {
			label = append(splitIdentifier(tokens[j-1].Raw), label...)
		}
		return endsInCredentialWord(tokens[j].Raw) && !isNonSecretLabel(label)
	}
	return false
}

func isNonSecretLabel(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return hasRoot(w, nonSecretLabelRoots) })
}

func endsInCredentialWord(label string) bool {
	words := splitIdentifier(label)
	return len(words) > 0 && matchingStem(words[len(words)-1]) != ""
}
