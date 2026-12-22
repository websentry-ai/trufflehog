package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	hex32 = "9c1f04be72d35a68e0b47f19c62da385"
	hex40 = "4fd1b7a09c3e5286d1f0a7b3c49e6825d07fb13a"
	mix32 = "aB3xKp9Qm2Lr7TzWqDvNcEd1Ff5Gg6Hh"
)

// A vendor's name near a hash, commit or id is not a credential: many detectors ask
// for nothing more than the name and a run of the right length.
func TestVendorNameNearAnIDIsNotReported(t *testing.T) {
	for _, doc := range []string{
		"honeycomb trace " + hex32 + " took 41 ms",
		"virustotal report for sample.dll " + hex32 + hex32,
		"datadog dashboard cache_key=" + hex32,
		`{"service":"datadog","trace_id":"` + hex32 + `"}`,
		"commit " + hex40 + " fixes the sentry upload",
		"parseur\n\ncommit " + hex40 + "\nAuthor: Jo",
		"dropbox file id " + mix32,
		"pkg/detectors/mockaroo/mockaroo.go | 4 +-",
		"zipbooks: password rotation notes\nCo-authored-by: Jo Doe <jo.doe@acme.io>",
	} {
		require.Empty(t, scanProd(t, doc), doc)
	}
}

// The same values are reported once something names them a credential.
func TestLabelledVendorValueIsReported(t *testing.T) {
	for _, doc := range []string{
		"HONEYCOMB_API_KEY=" + hex32,
		`{"honeycombApiKey": "` + hex32 + `"}`,
		"my honeycomb api key is " + hex32,
		"here is the token to use with honeycomb: " + hex32,
		"honeycomb token\n" + hex32,
		"env:\n- name: HONEYCOMB_KEY\n  value: " + hex32,
		"honeycomb_token1 = '" + hex32 + "'",
		"box_token=" + mix32,
		"curl https://api.box.com -H 'Authorization: Bearer " + mix32 + "'",
	} {
		require.NotEmpty(t, scanProd(t, doc), doc)
	}
}

// Dummy database passwords, in the words the false-positive reviews held.
func TestDummyLoginPasswordsAreNotReported(t *testing.T) {
	for _, pw := range []string{"unused", "not-a-real-password", "fake-pw", "localdev", "test1234", "insecure-dev", "app"} {
		for _, doc := range []string{
			"DATABASE_URL=postgres://app:" + pw + "@localhost:5432/app",
			"mongodb://app:" + pw + "@db.acme.io:27017/app",
		} {
			require.Empty(t, scanProd(t, doc), doc)
		}
	}
	for _, pw := range []string{"Xunused9Kq2Lm", "testK7qRvZ2p", "app9"} {
		require.NotEmpty(t, scanProd(t, "postgres://app:"+pw+"@db.acme.io:5432/app"), pw)
	}
}
