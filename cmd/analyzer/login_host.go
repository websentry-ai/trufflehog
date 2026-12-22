package main

import (
	"strings"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

const reasonVendorStructuralLocalLogin = "vendor_structural_local_login"

type documentFacts struct {
	data         []byte
	byPassword   map[string]bool
	lower        []byte
	wholeKeyword map[string]bool
}

func (d *documentFacts) allLocalPlaceholders(password string) bool {
	if d.byPassword == nil {
		d.byPassword = localPlaceholderPasswords(customdetectors.FindURLLogins(d.data))
	}
	return d.byPassword[password]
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
	return allNonRoutable(login.Hosts) &&
		classify.IsNaturalWordsOr(login.Password, loginUserWords(login.User))
}

func allNonRoutable(hosts []string) bool {
	for _, host := range hosts {
		if !classify.IsNonRoutableHost(host) {
			return false
		}
	}
	return len(hosts) > 0
}

func isLocalPlaceholderLoginURL(raw string) bool {
	_, rest, found := strings.Cut(strings.TrimSpace(raw), "://")
	if !found {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return false
	}
	user, password, _ := strings.Cut(authority[:at], ":")
	hosts, _, _ := strings.Cut(authority[at+1:], "?")
	return (user == "" || classify.IsWordSegments(user)) &&
		isLocalPlaceholderLogin(customdetectors.URLLogin{
			User:     user,
			Password: password,
			Hosts:    customdetectors.SplitHosts(hosts),
		})
}

func loginUserWords(user string) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(user), classify.IsWordSeparator) {
		words[w] = true
	}
	return words
}
