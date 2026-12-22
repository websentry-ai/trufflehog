package customdetectors

import (
	"strings"

	regexp "github.com/wasilibs/go-re2"
)

type URLLogin struct {
	User, Password string
	Hosts          []string
}

var urlLoginHosts = regexp.MustCompile(`^(?:\[[^\]\s]*\]|[A-Za-z0-9.-]+)(?::\d+)?(?:,(?:\[[^\]\s]*\]|[A-Za-z0-9.-]+)(?::\d+)?)*`)

func FindURLLogins(data []byte) []URLLogin {
	var logins []URLLogin
	for _, m := range urlLoginRegex.FindAllSubmatchIndex(data, -1) {
		logins = append(logins, URLLogin{
			User:     string(data[m[2]:m[3]]),
			Password: string(data[m[4]:m[5]]),
			Hosts:    SplitHosts(string(urlLoginHosts.Find(data[m[1]:]))),
		})
	}
	return logins
}

func SplitHosts(hostList string) []string {
	var hosts []string
	for _, member := range strings.Split(hostList, ",") {
		hosts = append(hosts, hostWithoutPort(member))
	}
	return hosts
}

func hostWithoutPort(member string) string {
	if end := strings.LastIndex(member, "]"); end >= 0 {
		return member[:end+1]
	}
	host, _, _ := strings.Cut(member, ":")
	return host
}
