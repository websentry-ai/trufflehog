package classify

import (
	"net/netip"
	"slices"
	"strings"
)

const localhostName = "localhost"

var reservedHostSuffixes = []string{
	localhostName, "test", "invalid", "example",
	"example.com", "example.net", "example.org",
}

var reservedHostNames = []string{localhostName, "example.com", "example.net", "example.org"}

func IsNonRoutableHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	for _, suffix := range reservedHostSuffixes {
		if strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return slices.Contains(reservedHostNames, host)
}
