package customdetectors

import regexp "github.com/wasilibs/go-re2"

type URLLogin struct{ User, Password, Host string }

var urlLoginHost = regexp.MustCompile(`^(?:\[[^\]\s]*\]|[A-Za-z0-9.-]+)`)

func FindURLLogins(data []byte) []URLLogin {
	var logins []URLLogin
	for _, m := range urlLoginRegex.FindAllSubmatchIndex(data, -1) {
		logins = append(logins, URLLogin{
			User:     string(data[m[2]:m[3]]),
			Password: string(data[m[4]:m[5]]),
			Host:     string(urlLoginHost.Find(data[m[1]:])),
		})
	}
	return logins
}
