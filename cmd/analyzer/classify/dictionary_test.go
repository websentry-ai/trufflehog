package classify

import "testing"

func TestIsNaturalWords(t *testing.T) {
	for v, want := range map[string]bool{
		"unused":              true,
		"not-a-real-password": true,
		"sample_token":        true,
		"Nothing":             true,
		"ignored":             true,
		"passwords":           true,
		"testing":             true,
		"a-b":                 false,
		"winter2024":          false,
		"qzxvkw":              false,
		"notsecret":           false,
		"pa$$word":            false,
		"":                    false,
		"---":                 false,
	} {
		if got := IsNaturalWords(v); got != want {
			t.Errorf("IsNaturalWords(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestIsNonRoutableHost(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1":        true,
		"127.8.9.10":       true,
		"[::1]":            true,
		"0.0.0.0":          true,
		"localhost":        true,
		"LOCALHOST":        true,
		"localhost.":       true,
		"api.example.com.": true,
		"db.acme.io.":      false,
		"db.localhost":     true,
		"api.example.com":  true,
		"broker.test":      true,
		"10.4.2.17":        false,
		"192.168.1.5":      false,
		"db.internal":      false,
		"cache.local":      false,
		"myexample.com":    false,
		"contest":          false,
		"db":               false,
	} {
		if got := IsNonRoutableHost(host); got != want {
			t.Errorf("IsNonRoutableHost(%q) = %v, want %v", host, got, want)
		}
	}
}
