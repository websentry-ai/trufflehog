package classify

import (
	"net/netip"
	"strings"
)

var reservedHostSuffixes = []string{
	"localhost", "test", "invalid", "example",
	"example.com", "example.net", "example.org",
}

func IsNonRoutableHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	for _, suffix := range reservedHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
