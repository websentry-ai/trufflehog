package customdetectors

import (
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors/tokenizer"
)

const dealBreakerWindow = 2

var dealBreakerRoots = func() map[string]bool {
	roots := map[string]bool{}
	for _, w := range strings.Fields(`
		id identifier uid uuid guid
		hash digest checksum fingerprint thumbprint etag
		commit revision trace span correlation
		name alias label type length size count version format index expiry
		url uri endpoint path file slug permalink ref
		public publishable csrf
		primary foreign bucket schema sequence partition cache idempotency`) {
		roots[w] = true
	}
	return roots
}()

func isDealBreaker(word string) bool {
	for _, suffix := range []string{"", "s", "es", "d", "ed", "ing"} {
		if root, ok := strings.CutSuffix(word, suffix); ok && dealBreakerRoots[root] {
			return true
		}
	}
	return false
}

func hasDealBreakerNear(tokens []tokenizer.Token, trigger, value int) bool {
	var words []string
	for j := max(trigger-dealBreakerWindow, 0); j <= min(trigger+dealBreakerWindow, len(tokens)-1); j++ {
		if j == value && !tokens[j].KeywordFromIdent {
			continue
		}
		words = append(words, splitIdentifier(tokens[j].Raw)...)
	}
	for i, w := range words {
		sessionID := i > 0 && words[i-1] == "session" && strings.TrimSuffix(w, "s") == "id"
		if !sessionID && isDealBreaker(w) {
			return true
		}
	}
	return false
}

func isDirectlyAssigned(tokens []tokenizer.Token, idx int) bool {
	if tokens[idx].KeywordFromIdent {
		return endsInCredentialWord(tokens[idx].Raw)
	}
	for j := idx - 1; j >= 0 && j >= idx-2; j-- {
		if len(splitIdentifier(tokens[j].Raw)) > 0 {
			return endsInCredentialWord(tokens[j].Raw)
		}
	}
	return false
}

func endsInCredentialWord(label string) bool {
	words := splitIdentifier(label)
	return len(words) > 0 && matchingStem(words[len(words)-1]) != ""
}
