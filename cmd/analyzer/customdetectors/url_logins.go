package customdetectors

import (
	"bytes"
	"strings"

	regexp "github.com/wasilibs/go-re2"
)

type URLLogin struct {
	User, Password string
	Hosts          []string
}

const (
	hostListEnders   = "/?#)]}"
	urlTokenEnders   = " \t\r\n\"'`"
	maxURLTokenBytes = 2048
)

var (
	hostOverrides     = [][]byte{[]byte("host="), []byte("hostaddr="), []byte("hosts="), []byte("addr="), []byte("server=")}
	templateFragments = [][]byte{[]byte("#{"), []byte("<%"), []byte("${"), []byte("{{")}
)

var urlLoginHosts = regexp.MustCompile(`^(?:\[[^\]\s]*\]|[A-Za-z0-9.-]+)(?::\d+)?(?:,(?:\[[^\]\s]*\]|[A-Za-z0-9.-]+)(?::\d+)?)*`)

func FindURLLogins(data []byte) []URLLogin {
	var logins []URLLogin
	for _, m := range urlLoginRegex.FindAllSubmatchIndex(data, -1) {
		logins = append(logins, URLLogin{
			User:     string(data[m[2]:m[3]]),
			Password: string(data[m[4]:m[5]]),
			Hosts:    hostsAfterLogin(data[m[1]:]),
		})
	}
	return logins
}

func hostsAfterLogin(rest []byte) []string {
	end := bytes.IndexAny(rest[:min(len(rest), maxURLTokenBytes)], urlTokenEnders)
	if end < 0 && len(rest) > maxURLTokenBytes {
		return nil
	}
	if end >= 0 {
		if bytes.HasPrefix(rest[end+1:], []byte("$")) {
			return nil
		}
		quoted := rest[end] == '"' || rest[end] == '\''
		if rest = rest[:end]; quoted {
			rest = bytes.TrimSuffix(rest, []byte(`\`))
		}
	}
	hostList := urlLoginHosts.Find(rest)
	after := rest[len(hostList):]
	if len(hostList) == 0 || bytes.HasSuffix(hostList, []byte("-")) ||
		(len(after) == 0 && bytes.HasSuffix(hostList, []byte("."))) ||
		bytes.ContainsRune(after, '@') ||
		containsAny(bytes.ToLower(after), hostOverrides) || containsAny(after, templateFragments) ||
		(len(after) > 0 && !strings.ContainsRune(hostListEnders, rune(after[0]))) {
		return nil
	}
	return SplitHosts(string(hostList))
}

func containsAny(text []byte, parts [][]byte) bool {
	for _, part := range parts {
		if bytes.Contains(text, part) {
			return true
		}
	}
	return false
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
