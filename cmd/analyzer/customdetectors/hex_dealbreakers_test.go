package customdetectors

import (
	"context"
	"testing"
)

func TestHexDealBreakers(t *testing.T) {
	const hex = "f3b83c8e592aef14c2204ee437d40785"
	cases := map[string]int{
		"| localStorage `" + hex + "` equals the encoded token id |": 0,
		"the token hashes include " + hex:                            0,
		"the token slug is " + hex:                                   0,
		"CLAUDE_CODE_MESSAGING_TOKEN=" + hex:                         1,
		"CLAUDE_CODE_MESSAGING_TOKEN=" + hex + " md5":                1,
		`Rb(token, "` + hex + `") compares the token's MD5`:          0,
		"primary_key=" + hex:                                         0,
		"cache key: " + hex:                                          0,
		"api_key=" + hex:                                             1,
		"api_key: " + hex + " # sha256":                              1,
		"client id and secret are " + hex:                            1,
		"the token is " + hex:                                        1,
		"the session id token is " + hex:                             1,
	}
	d := NewEntropyProximity(DefaultEntropyThreshold)
	for in, want := range cases {
		got, err := d.FromData(context.Background(), false, []byte(in))
		if err != nil || len(got) != want {
			t.Errorf("%q: got %d findings, want %d (err %v)", in, len(got), want, err)
		}
	}
}
