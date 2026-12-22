package main

import (
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

const reasonVendorStructuralLocalLogin = "vendor_structural_local_login"

type localLogins struct {
	data       []byte
	byPassword map[string]bool
}

func (l *localLogins) allLocalPlaceholders(password string) bool {
	if l.byPassword == nil {
		l.byPassword = localPlaceholderPasswords(customdetectors.FindURLLogins(l.data))
	}
	return l.byPassword[password]
}

func localPlaceholderPasswords(logins []customdetectors.URLLogin) map[string]bool {
	byPassword := map[string]bool{}
	for _, login := range logins {
		placeholder := isLocalPlaceholderLogin(login)
		if seen, ok := byPassword[login.Password]; ok {
			placeholder = placeholder && seen
		}
		byPassword[login.Password] = placeholder
	}
	return byPassword
}

func isLocalPlaceholderLogin(login customdetectors.URLLogin) bool {
	return classify.IsNonRoutableHost(login.Host) &&
		classify.IsNaturalWordsOr(login.Password, loginUserWords(login.User))
}

func isLocalPlaceholderLoginURL(raw string) bool {
	logins := customdetectors.FindURLLogins([]byte(raw))
	if len(logins) == 0 {
		return false
	}
	for _, login := range logins {
		if !isLocalPlaceholderLogin(login) {
			return false
		}
	}
	return true
}

func loginUserWords(user string) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(user), classify.IsWordSeparator) {
		words[w] = true
	}
	return words
}
