package main

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
)

const reasonVendorStructuralLocalLogin = "vendor_structural_local_login"

var (
	loginHostAfterPassword  = regexp.MustCompile(`^@(\[[^\]\s]*\]|[A-Za-z0-9.-]+)`)
	loginUserBeforePassword = regexp.MustCompile(`://([A-Za-z0-9\-._~%]*):$`)
)

const loginUserLookbehind = 80

func isWordPasswordOnLocalHost(data []byte, raw string) bool {
	rb := []byte(raw)
	logins := 0
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		off = pos + 1
		user := loginUserBeforePassword.FindSubmatch(data[max(0, pos-loginUserLookbehind):pos])
		host := loginHostAfterPassword.FindSubmatch(data[pos+len(rb):])
		if user == nil || host == nil {
			continue
		}
		if !classify.IsNonRoutableHost(string(host[1])) ||
			!classify.IsNaturalWordsOr(raw, loginUserWords(string(user[1]))) {
			return false
		}
		logins++
	}
	return logins > 0
}

func loginUserWords(user string) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(user), classify.IsWordSeparator) {
		words[w] = true
	}
	return words
}
